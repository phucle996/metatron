use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

pub const DEFAULT_HIGH_WATERMARK_PCT: u8 = 90;
pub const DEFAULT_LOW_WATERMARK_PCT: u8 = 85;

pub struct MemoryPressureMonitor {
    cache_admit: AtomicBool,
    used_pct: AtomicU8,
    total_bytes: AtomicU64,
    used_bytes: AtomicU64,
    high_watermark_pct: u8,
    low_watermark_pct: u8,
}

impl Default for MemoryPressureMonitor {
    fn default() -> Self {
        Self::new(DEFAULT_HIGH_WATERMARK_PCT, DEFAULT_LOW_WATERMARK_PCT)
    }
}

impl MemoryPressureMonitor {
    pub fn new(high_watermark_pct: u8, low_watermark_pct: u8) -> Self {
        let high = high_watermark_pct.clamp(1, 100);
        let low = low_watermark_pct.min(high);
        Self {
            cache_admit: AtomicBool::new(true),
            used_pct: AtomicU8::new(0),
            total_bytes: AtomicU64::new(0),
            used_bytes: AtomicU64::new(0),
            high_watermark_pct: high,
            low_watermark_pct: low,
        }
    }

    #[inline]
    pub fn cache_admit(&self) -> bool {
        self.cache_admit.load(Ordering::Acquire)
    }

    #[inline]
    pub fn used_pct(&self) -> u8 {
        self.used_pct.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn used_bytes(&self) -> u64 {
        self.used_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn high_watermark_pct(&self) -> u8 {
        self.high_watermark_pct
    }

    #[inline]
    pub fn low_watermark_pct(&self) -> u8 {
        self.low_watermark_pct
    }

    pub fn apply_sample(&self, used_bytes: u64, total_bytes: u64) -> bool {
        let pct = if total_bytes == 0 {
            0u8
        } else {
            (((used_bytes as u128) * 100) / (total_bytes as u128)).min(100) as u8
        };
        self.used_bytes.store(used_bytes, Ordering::Relaxed);
        self.total_bytes.store(total_bytes, Ordering::Relaxed);
        self.used_pct.store(pct, Ordering::Relaxed);

        if pct >= self.high_watermark_pct {
            self.cache_admit.store(false, Ordering::Release);
            false
        } else if pct <= self.low_watermark_pct {
            self.cache_admit.store(true, Ordering::Release);
            true
        } else {
            self.cache_admit.load(Ordering::Acquire)
        }
    }

    pub fn sample_os(&self) -> (u64, u64, u8) {
        let (used, total) = read_os_memory().unwrap_or((0, 0));
        self.apply_sample(used, total);
        (used, total, self.used_pct.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn queue_reserve_bytes(&self, pct: u8) -> u64 {
        let total = self.total_bytes.load(Ordering::Relaxed);
        (((total as u128) * (pct.min(100) as u128)) / 100) as u64
    }

    #[inline]
    pub fn kernel_commit_bytes(&self, pct: u8) -> u64 {
        let total = self.total_bytes.load(Ordering::Relaxed);
        (((total as u128) * (pct.min(100) as u128)) / 100) as u64
    }
}

pub fn parse_cgroup_v2(current_str: &str, max_str: &str) -> Option<(u64, u64)> {
    let max_trimmed = max_str.trim();
    if max_trimmed == "max" {
        return None;
    }
    let total = max_trimmed.parse::<u64>().ok()?;
    if total == 0 {
        return None;
    }
    let used = current_str.trim().parse::<u64>().ok()?;
    Some((used, total))
}

pub fn parse_proc_meminfo(content: &str) -> Option<(u64, u64)> {
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_avail_kb: Option<u64> = None;
    let mut mem_free_kb: Option<u64> = None;

    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            mem_total_kb = parse_meminfo_kb(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            mem_avail_kb = parse_meminfo_kb(rest);
        } else if let Some(rest) = line.strip_prefix("MemFree:") {
            mem_free_kb = parse_meminfo_kb(rest);
        }
        if mem_total_kb.is_some() && mem_avail_kb.is_some() {
            break;
        }
    }

    let total_bytes = mem_total_kb?.saturating_mul(1024);
    if total_bytes == 0 {
        return None;
    }
    let avail_bytes = mem_avail_kb.or(mem_free_kb)?.saturating_mul(1024);
    let used_bytes = total_bytes.saturating_sub(avail_bytes);
    Some((used_bytes, total_bytes))
}

fn parse_meminfo_kb(rest: &str) -> Option<u64> {
    rest.split_whitespace().next()?.parse::<u64>().ok()
}

fn read_os_memory() -> Option<(u64, u64)> {
    if let (Ok(current), Ok(max)) = (
        fs::read_to_string("/sys/fs/cgroup/memory.current"),
        fs::read_to_string("/sys/fs/cgroup/memory.max"),
    ) && let Some((used, total)) = parse_cgroup_v2(&current, &max)
    {
        return Some((used, total));
    }
    let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
    parse_proc_meminfo(&meminfo)
}
