use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CpuSimdIsa {
    Avx512,
    Avx2,
    Sse2,
    Neon,
    Scalar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IoPath {
    IoUring,
    Posix,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub core_count: usize,
    pub simd: CpuSimdIsa,
    pub io_path: IoPath,
    pub page_size: usize,
}

pub fn boot_probe() -> HardwareProfile {
    let core_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1);
    let simd = probe_simd();
    let io_path = if probe_io_uring_support() {
        IoPath::IoUring
    } else {
        IoPath::Posix
    };
    // SAFETY: sysconf(_SC_PAGESIZE) is thread-safe and has no preconditions.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = if ps > 0 { ps as usize } else { 4096 };
    HardwareProfile {
        core_count,
        simd,
        io_path,
        page_size,
    }
}

fn probe_simd() -> CpuSimdIsa {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            return CpuSimdIsa::Avx512;
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            return CpuSimdIsa::Avx2;
        }
        CpuSimdIsa::Sse2
    }
    #[cfg(target_arch = "aarch64")]
    {
        CpuSimdIsa::Neon
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        CpuSimdIsa::Scalar
    }
}

fn probe_io_uring_support() -> bool {
    #[cfg(target_os = "linux")]
    {
        let mut params = [0u8; 120];
        // SAFETY: SYS_io_uring_setup expects a zeroed 120-byte io_uring_params struct.
        let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 4u32, params.as_mut_ptr()) };
        if fd >= 0 {
            // SAFETY: Valid fd returned by SYS_io_uring_setup.
            unsafe { libc::close(fd as libc::c_int) };
            return true;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub fn pin_thread_to_core(core_id: usize) -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: Valid zeroed cpu_set_t passed to pthread_setaffinity_np.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_ZERO(&mut set);
            libc::CPU_SET(core_id % libc::CPU_SETSIZE as usize, &mut set);
            libc::pthread_setaffinity_np(
                libc::pthread_self(),
                std::mem::size_of::<libc::cpu_set_t>(),
                &set,
            ) == 0
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = core_id;
        false
    }
}

pub fn configure_frontline_thread(core_id: usize) {
    let _ = pin_thread_to_core(core_id);
}

pub fn configure_logistics_thread(core_id: usize) {
    let _ = pin_thread_to_core(core_id);
    #[cfg(target_os = "linux")]
    {
        let param = libc::sched_param { sched_priority: 0 };
        // SAFETY: Valid zeroed sched_param for SCHED_IDLE on current thread (tid=0).
        unsafe {
            let _ = libc::sched_setscheduler(0, libc::SCHED_IDLE, &param);
        }
    }
}

#[inline]
pub fn coarse_clock_ns() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: Valid pointer to local timespec.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut ts) };
        if rc == 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64);
        }
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[inline]
pub fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline]
pub fn epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy)]
pub struct CoreClock {
    boot_ns: u64,
    cached_ms: u64,
    manual_mode: bool,
}

impl Default for CoreClock {
    fn default() -> Self {
        Self::new()
    }
}

impl CoreClock {
    pub fn new() -> Self {
        let boot_ns = coarse_clock_ns();
        Self {
            boot_ns,
            cached_ms: 0,
            manual_mode: false,
        }
    }

    pub const fn new_manual(start_ms: u64) -> Self {
        Self {
            boot_ns: 0,
            cached_ms: start_ms,
            manual_mode: true,
        }
    }

    #[inline]
    pub fn refresh_ms(&mut self) -> u64 {
        if self.manual_mode {
            return self.cached_ms;
        }
        let elapsed_ns = coarse_clock_ns().saturating_sub(self.boot_ns);
        let ms = ns_to_ms_nodiv(elapsed_ns);
        if ms > self.cached_ms {
            self.cached_ms = ms;
        }
        self.cached_ms
    }

    #[inline]
    pub const fn now_ms(&self) -> u64 {
        self.cached_ms
    }

    #[inline]
    pub fn advance_manual(&mut self, delta_ms: u64) -> u64 {
        self.cached_ms = self.cached_ms.saturating_add(delta_ms);
        self.cached_ms
    }
}

// QUIRK: Reciprocal multiplication avoids 64-bit integer division in the 1ms clock path:
// ceil(2^83 / 1_000_000) = 9_671_406_556_917_033_398, exact for all u64 ns < 2^64 (~584 years).
#[inline]
pub const fn ns_to_ms_nodiv(ns: u64) -> u64 {
    const RECIP: u128 = 9_671_406_556_917_033_398;
    (((ns as u128) * RECIP) >> 83) as u64
}
