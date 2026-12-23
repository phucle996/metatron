use std::fmt::Write as _;
use std::time::Instant;

use metatron_core::{MetatronError, Result};
use serde::{Deserialize, Serialize};

pub const ANALYZE_REPORT_WIRE_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum PmuMode {
    #[default]
    Disabled = 0,
    HwPmu = 1,
    RusageFallback = 2,
}

impl PmuMode {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Disabled),
            1 => Ok(Self::HwPmu),
            2 => Ok(Self::RusageFallback),
            _ => Err(MetatronError::CorruptData(format!("unknown pmu mode: {v}"))),
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::HwPmu => "hw_pmu",
            Self::RusageFallback => "rusage_fallback",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AnalyzeReport {
    pub mode_perf: bool,
    pub owner_core: u16,
    pub cross_core_hop: bool,
    pub simd_probe_steps: u32,
    pub slab_alloc_bytes: u32,
    pub cache_admit: bool,
    pub dedup_hit: bool,
    pub wal_commit_us: u64,
    pub total_us: u64,
    pub pmu_cycles: u64,
    pub pmu_instructions: u64,
    pub pmu_cache_misses: u64,
    pub pmu_branch_misses: u64,
    pub pmu_mode: PmuMode,
}

impl AnalyzeReport {
    pub fn encode(&self) -> [u8; ANALYZE_REPORT_WIRE_LEN] {
        let mut buf = [0u8; ANALYZE_REPORT_WIRE_LEN];
        buf[0] = u8::from(self.mode_perf);
        buf[1..3].copy_from_slice(&self.owner_core.to_le_bytes());
        buf[3] = u8::from(self.cross_core_hop);
        buf[4..8].copy_from_slice(&self.simd_probe_steps.to_le_bytes());
        buf[8..12].copy_from_slice(&self.slab_alloc_bytes.to_le_bytes());
        buf[12] = u8::from(self.cache_admit);
        buf[13] = u8::from(self.dedup_hit);
        buf[14] = self.pmu_mode as u8;
        buf[15] = 0;
        buf[16..24].copy_from_slice(&self.wal_commit_us.to_le_bytes());
        buf[24..32].copy_from_slice(&self.total_us.to_le_bytes());
        buf[32..40].copy_from_slice(&self.pmu_cycles.to_le_bytes());
        buf[40..48].copy_from_slice(&self.pmu_instructions.to_le_bytes());
        buf[48..56].copy_from_slice(&self.pmu_cache_misses.to_le_bytes());
        buf[56..64].copy_from_slice(&self.pmu_branch_misses.to_le_bytes());
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < ANALYZE_REPORT_WIRE_LEN {
            return Err(MetatronError::CorruptData(format!(
                "analyze report truncated: {} < {ANALYZE_REPORT_WIRE_LEN}",
                bytes.len()
            )));
        }

        let mode_perf = decode_bool(bytes[0], "mode_perf")?;
        let owner_core = u16::from_le_bytes([bytes[1], bytes[2]]);
        let cross_core_hop = decode_bool(bytes[3], "cross_core_hop")?;
        let simd_probe_steps = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let slab_alloc_bytes = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let cache_admit = decode_bool(bytes[12], "cache_admit")?;
        let dedup_hit = decode_bool(bytes[13], "dedup_hit")?;
        let pmu_mode = PmuMode::from_u8(bytes[14])?;
        let wal_commit_us = u64::from_le_bytes(bytes[16..24].try_into().unwrap_or([0; 8]));
        let total_us = u64::from_le_bytes(bytes[24..32].try_into().unwrap_or([0; 8]));
        let pmu_cycles = u64::from_le_bytes(bytes[32..40].try_into().unwrap_or([0; 8]));
        let pmu_instructions = u64::from_le_bytes(bytes[40..48].try_into().unwrap_or([0; 8]));
        let pmu_cache_misses = u64::from_le_bytes(bytes[48..56].try_into().unwrap_or([0; 8]));
        let pmu_branch_misses = u64::from_le_bytes(bytes[56..64].try_into().unwrap_or([0; 8]));

        Ok(Self {
            mode_perf,
            owner_core,
            cross_core_hop,
            simd_probe_steps,
            slab_alloc_bytes,
            cache_admit,
            dedup_hit,
            wal_commit_us,
            total_us,
            pmu_cycles,
            pmu_instructions,
            pmu_cache_misses,
            pmu_branch_misses,
            pmu_mode,
        })
    }

    pub fn format_text(&self) -> String {
        let mut out = String::with_capacity(256);
        let mode = if self.mode_perf { "PERF" } else { "SHALLOW" };
        let _ = writeln!(
            out,
            "mode={mode} owner_core={} cross_core_hop={} simd_probe_steps={} slab_alloc_bytes={} cache_admit={} dedup_hit={} wal_commit_us={} total_us={}",
            self.owner_core,
            self.cross_core_hop,
            self.simd_probe_steps,
            self.slab_alloc_bytes,
            self.cache_admit,
            self.dedup_hit,
            self.wal_commit_us,
            self.total_us
        );
        let _ = write!(
            out,
            "pmu_mode={} pmu_cycles={} pmu_instructions={} pmu_cache_misses={} pmu_branch_misses={}",
            self.pmu_mode.as_str(),
            self.pmu_cycles,
            self.pmu_instructions,
            self.pmu_cache_misses,
            self.pmu_branch_misses
        );
        out
    }
}

fn decode_bool(v: u8, field: &str) -> Result<bool> {
    match v {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(MetatronError::CorruptData(format!(
            "invalid bool for {field}: {v}"
        ))),
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PmuSample {
    pub mode: PmuMode,
    pub cycles: u64,
    pub instructions: u64,
    pub cache_misses: u64,
    pub branch_misses: u64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct PerfEventAttrVer0 {
    type_: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    config1: u64,
}

#[cfg(target_os = "linux")]
const PERF_TYPE_HARDWARE: u32 = 0;
#[cfg(target_os = "linux")]
const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
#[cfg(target_os = "linux")]
const PERF_COUNT_HW_INSTRUCTIONS: u64 = 1;
#[cfg(target_os = "linux")]
const PERF_COUNT_HW_CACHE_MISSES: u64 = 3;
#[cfg(target_os = "linux")]
const PERF_COUNT_HW_BRANCH_MISSES: u64 = 5;
#[cfg(target_os = "linux")]
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;
#[cfg(target_os = "linux")]
const PERF_ATTR_EXCLUDE_KERNEL_HV: u64 = (1 << 5) | (1 << 6);

#[derive(Clone, Copy, Default)]
struct RusageSnapshot {
    cpu_us: u64,
    faults: u64,
    csw: u64,
}

pub struct PmuSession {
    mode: PmuMode,
    fds: [i32; 4],
    base_hw: [u64; 4],
    base_rusage: RusageSnapshot,
}

impl PmuSession {
    pub fn start() -> Self {
        #[cfg(target_os = "linux")]
        {
            let configs = [
                PERF_COUNT_HW_CPU_CYCLES,
                PERF_COUNT_HW_INSTRUCTIONS,
                PERF_COUNT_HW_CACHE_MISSES,
                PERF_COUNT_HW_BRANCH_MISSES,
            ];
            let cycles_fd = open_hw_counter(configs[0]);
            if cycles_fd >= 0 {
                let mut fds = [-1i32; 4];
                fds[0] = cycles_fd;
                for i in 1..4 {
                    fds[i] = open_hw_counter(configs[i]);
                }
                let mut base_hw = [0u64; 4];
                for i in 0..4 {
                    base_hw[i] = read_counter_fd(fds[i]);
                }
                return Self {
                    mode: PmuMode::HwPmu,
                    fds,
                    base_hw,
                    base_rusage: RusageSnapshot::default(),
                };
            }
        }

        Self {
            mode: PmuMode::RusageFallback,
            fds: [-1; 4],
            base_hw: [0; 4],
            base_rusage: read_thread_rusage(),
        }
    }

    #[inline]
    pub fn mode(&self) -> PmuMode {
        self.mode
    }

    pub fn finish(self) -> PmuSample {
        match self.mode {
            PmuMode::HwPmu => {
                let end = [
                    read_counter_fd(self.fds[0]),
                    read_counter_fd(self.fds[1]),
                    read_counter_fd(self.fds[2]),
                    read_counter_fd(self.fds[3]),
                ];
                PmuSample {
                    mode: PmuMode::HwPmu,
                    cycles: end[0].saturating_sub(self.base_hw[0]),
                    instructions: end[1].saturating_sub(self.base_hw[1]),
                    cache_misses: end[2].saturating_sub(self.base_hw[2]),
                    branch_misses: end[3].saturating_sub(self.base_hw[3]),
                }
            }
            PmuMode::RusageFallback => {
                let end = read_thread_rusage();
                PmuSample {
                    mode: PmuMode::RusageFallback,
                    cycles: end.cpu_us.saturating_sub(self.base_rusage.cpu_us),
                    instructions: 0,
                    cache_misses: end.faults.saturating_sub(self.base_rusage.faults),
                    branch_misses: end.csw.saturating_sub(self.base_rusage.csw),
                }
            }
            PmuMode::Disabled => PmuSample::default(),
        }
    }
}

impl Drop for PmuSession {
    fn drop(&mut self) {
        for fd in &mut self.fds {
            if *fd >= 0 {
                // SAFETY: fd was returned by SYS_perf_event_open and owned exclusively by self.
                unsafe {
                    libc::close(*fd);
                }
                *fd = -1;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn open_hw_counter(config: u64) -> i32 {
    let attr = PerfEventAttrVer0 {
        type_: PERF_TYPE_HARDWARE,
        size: std::mem::size_of::<PerfEventAttrVer0>() as u32,
        config,
        sample_period: 0,
        sample_type: 0,
        read_format: 0,
        flags: PERF_ATTR_EXCLUDE_KERNEL_HV,
        wakeup_events: 0,
        bp_type: 0,
        config1: 0,
    };
    // SAFETY: Valid 64-byte PERF_ATTR_SIZE_VER0 struct passed to SYS_perf_event_open for pid=0.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const PerfEventAttrVer0,
            0 as libc::pid_t,
            -1 as libc::c_int,
            -1 as libc::c_int,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if fd >= 0 { fd as i32 } else { -1 }
}

fn read_counter_fd(fd: i32) -> u64 {
    if fd < 0 {
        return 0;
    }
    let mut val = 0u64;
    // SAFETY: Valid fd and 8-byte aligned destination for single perf counter read.
    let n = unsafe {
        libc::read(
            fd,
            (&mut val as *mut u64).cast::<libc::c_void>(),
            std::mem::size_of::<u64>(),
        )
    };
    if n == std::mem::size_of::<u64>() as isize {
        val
    } else {
        0
    }
}

fn read_thread_rusage() -> RusageSnapshot {
    // SAFETY: rusage is a POD C struct initialized by getrusage on success.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    #[cfg(target_os = "linux")]
    let who = libc::RUSAGE_THREAD;
    #[cfg(not(target_os = "linux"))]
    let who = libc::RUSAGE_SELF;

    // SAFETY: Valid pointer to local rusage struct.
    if unsafe { libc::getrusage(who, &mut ru) } != 0 {
        return RusageSnapshot::default();
    }

    let user_us = (ru.ru_utime.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add(ru.ru_utime.tv_usec.max(0) as u64);
    let sys_us = (ru.ru_stime.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add(ru.ru_stime.tv_usec.max(0) as u64);
    let faults = (ru.ru_minflt.max(0) as u64).saturating_add(ru.ru_majflt.max(0) as u64);
    let csw = (ru.ru_nvcsw.max(0) as u64).saturating_add(ru.ru_nivcsw.max(0) as u64);

    RusageSnapshot {
        cpu_us: user_us.saturating_add(sys_us),
        faults,
        csw,
    }
}

pub trait OpProbe {
    fn set_owner_core(&mut self, core: u16);
    fn mark_cross_core_hop(&mut self);
    fn add_simd_probe_steps(&mut self, steps: u32);
    fn add_slab_alloc_bytes(&mut self, bytes: u32);
    fn set_cache_admit(&mut self, admitted: bool);
    fn set_dedup_hit(&mut self, hit: bool);
    fn add_wal_commit_us(&mut self, us: u64);
    fn finish(self) -> Option<AnalyzeReport>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoopProbe;

impl OpProbe for NoopProbe {
    #[inline(always)]
    fn set_owner_core(&mut self, _core: u16) {}

    #[inline(always)]
    fn mark_cross_core_hop(&mut self) {}

    #[inline(always)]
    fn add_simd_probe_steps(&mut self, _steps: u32) {}

    #[inline(always)]
    fn add_slab_alloc_bytes(&mut self, _bytes: u32) {}

    #[inline(always)]
    fn set_cache_admit(&mut self, _admitted: bool) {}

    #[inline(always)]
    fn set_dedup_hit(&mut self, _hit: bool) {}

    #[inline(always)]
    fn add_wal_commit_us(&mut self, _us: u64) {}

    #[inline(always)]
    fn finish(self) -> Option<AnalyzeReport> {
        None
    }
}

pub struct ActiveOpProbe {
    start: Instant,
    pmu: Option<PmuSession>,
    report: AnalyzeReport,
}

impl ActiveOpProbe {
    pub fn shallow(owner_core: u16) -> Self {
        Self {
            start: Instant::now(),
            pmu: None,
            report: AnalyzeReport {
                mode_perf: false,
                owner_core,
                pmu_mode: PmuMode::Disabled,
                ..AnalyzeReport::default()
            },
        }
    }

    pub fn perf(owner_core: u16) -> Self {
        let pmu = PmuSession::start();
        let pmu_mode = pmu.mode();
        Self {
            start: Instant::now(),
            pmu: Some(pmu),
            report: AnalyzeReport {
                mode_perf: true,
                owner_core,
                pmu_mode,
                ..AnalyzeReport::default()
            },
        }
    }

    pub fn finish_report(mut self) -> AnalyzeReport {
        self.report.total_us = self.start.elapsed().as_micros() as u64;
        if let Some(pmu) = self.pmu.take() {
            let sample = pmu.finish();
            self.report.pmu_mode = sample.mode;
            self.report.pmu_cycles = sample.cycles;
            self.report.pmu_instructions = sample.instructions;
            self.report.pmu_cache_misses = sample.cache_misses;
            self.report.pmu_branch_misses = sample.branch_misses;
        }
        self.report
    }
}

impl OpProbe for ActiveOpProbe {
    #[inline]
    fn set_owner_core(&mut self, core: u16) {
        self.report.owner_core = core;
    }

    #[inline]
    fn mark_cross_core_hop(&mut self) {
        self.report.cross_core_hop = true;
    }

    #[inline]
    fn add_simd_probe_steps(&mut self, steps: u32) {
        self.report.simd_probe_steps = self.report.simd_probe_steps.saturating_add(steps);
    }

    #[inline]
    fn add_slab_alloc_bytes(&mut self, bytes: u32) {
        self.report.slab_alloc_bytes = self.report.slab_alloc_bytes.saturating_add(bytes);
    }

    #[inline]
    fn set_cache_admit(&mut self, admitted: bool) {
        self.report.cache_admit = admitted;
    }

    #[inline]
    fn set_dedup_hit(&mut self, hit: bool) {
        self.report.dedup_hit = hit;
    }

    #[inline]
    fn add_wal_commit_us(&mut self, us: u64) {
        self.report.wal_commit_us = self.report.wal_commit_us.saturating_add(us);
    }

    #[inline]
    fn finish(self) -> Option<AnalyzeReport> {
        Some(self.finish_report())
    }
}
