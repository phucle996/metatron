use std::mem;

use metatron_core::NsId;

const L0_SLOTS: usize = 256;
const L1_SLOTS: usize = 64;
const L2_SLOTS: usize = 64;
const L3_SLOTS: usize = 64;
const L4_SLOTS: usize = 64;

const L0_SPAN: u64 = 1 << 8;
const L1_SPAN: u64 = 1 << 14;
const L2_SPAN: u64 = 1 << 20;
const L3_SPAN: u64 = 1 << 26;
const L4_SPAN: u64 = 1 << 32;

const L0_MASK: u64 = 0xFF;
const L1_MASK: u64 = 0x3FFF;
const L2_MASK: u64 = 0x000F_FFFF;
const L3_MASK: u64 = 0x03FF_FFFF;
const L4_MASK: u64 = 0xFFFF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TimerKind {
    KvExpire = 0,
    QueueDelay = 1,
    QueueLease = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerEntry {
    pub expire_ms: u64,
    pub ns_id: NsId,
    pub kind: TimerKind,
    pub target_id: u64,
    pub aux: u64,
}

pub struct HierarchicalTimingWheel {
    current_ms: u64,
    l0: Box<[Vec<TimerEntry>; L0_SLOTS]>,
    l1: Box<[Vec<TimerEntry>; L1_SLOTS]>,
    l2: Box<[Vec<TimerEntry>; L2_SLOTS]>,
    l3: Box<[Vec<TimerEntry>; L3_SLOTS]>,
    l4: Box<[Vec<TimerEntry>; L4_SLOTS]>,
    overflow: Vec<TimerEntry>,
    due_now: Vec<TimerEntry>,
    cascade_buf: Vec<TimerEntry>,
    l0_count: usize,
    l1_count: usize,
    l2_count: usize,
    l3_count: usize,
    l4_count: usize,
    total_len: usize,
}

fn boxed_buckets<const N: usize>() -> Box<[Vec<TimerEntry>; N]> {
    let mut v = Vec::with_capacity(N);
    for _ in 0..N {
        v.push(Vec::new());
    }
    v.into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

impl HierarchicalTimingWheel {
    pub fn new(start_ms: u64) -> Self {
        Self {
            current_ms: start_ms,
            l0: boxed_buckets::<L0_SLOTS>(),
            l1: boxed_buckets::<L1_SLOTS>(),
            l2: boxed_buckets::<L2_SLOTS>(),
            l3: boxed_buckets::<L3_SLOTS>(),
            l4: boxed_buckets::<L4_SLOTS>(),
            overflow: Vec::new(),
            due_now: Vec::new(),
            cascade_buf: Vec::new(),
            l0_count: 0,
            l1_count: 0,
            l2_count: 0,
            l3_count: 0,
            l4_count: 0,
            total_len: 0,
        }
    }

    #[inline]
    pub fn current_ms(&self) -> u64 {
        self.current_ms
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.total_len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    #[inline]
    pub fn schedule(&mut self, entry: TimerEntry) {
        self.total_len += 1;
        self.insert_internal(entry);
    }

    #[inline]
    fn insert_internal(&mut self, entry: TimerEntry) {
        if entry.expire_ms <= self.current_ms {
            self.due_now.push(entry);
            return;
        }
        let delta = entry.expire_ms - self.current_ms;
        if delta < L0_SPAN {
            let idx = (entry.expire_ms & 0xFF) as usize;
            self.l0[idx].push(entry);
            self.l0_count += 1;
        } else if delta < L1_SPAN {
            let idx = ((entry.expire_ms >> 8) & 0x3F) as usize;
            self.l1[idx].push(entry);
            self.l1_count += 1;
        } else if delta < L2_SPAN {
            let idx = ((entry.expire_ms >> 14) & 0x3F) as usize;
            self.l2[idx].push(entry);
            self.l2_count += 1;
        } else if delta < L3_SPAN {
            let idx = ((entry.expire_ms >> 20) & 0x3F) as usize;
            self.l3[idx].push(entry);
            self.l3_count += 1;
        } else if delta < L4_SPAN {
            let idx = ((entry.expire_ms >> 26) & 0x3F) as usize;
            self.l4[idx].push(entry);
            self.l4_count += 1;
        } else {
            self.overflow.push(entry);
        }
    }

    fn drain_due_now(&mut self, on_fire: &mut impl FnMut(TimerEntry)) -> usize {
        if self.due_now.is_empty() {
            return 0;
        }
        let mut fired = 0usize;
        let mut buf = mem::take(&mut self.due_now);
        for entry in buf.drain(..) {
            self.total_len -= 1;
            fired += 1;
            on_fire(entry);
        }
        self.due_now = buf;
        fired
    }

    fn cascade_bucket(
        &mut self,
        bucket: &mut Vec<TimerEntry>,
        on_fire: &mut impl FnMut(TimerEntry),
    ) -> usize {
        if bucket.is_empty() {
            return 0;
        }
        let mut buf = mem::take(&mut self.cascade_buf);
        buf.clear();
        buf.append(bucket);
        let mut fired = 0usize;
        for entry in buf.drain(..) {
            if entry.expire_ms <= self.current_ms {
                self.total_len -= 1;
                fired += 1;
                on_fire(entry);
            } else {
                self.insert_internal(entry);
            }
        }
        self.cascade_buf = buf;
        fired
    }

    fn cascade_overflow(&mut self, on_fire: &mut impl FnMut(TimerEntry)) -> usize {
        if self.overflow.is_empty() {
            return 0;
        }
        let mut buf = mem::take(&mut self.cascade_buf);
        buf.clear();
        buf.append(&mut self.overflow);
        let mut fired = 0usize;
        for entry in buf.drain(..) {
            if entry.expire_ms <= self.current_ms {
                self.total_len -= 1;
                fired += 1;
                on_fire(entry);
            } else {
                self.insert_internal(entry);
            }
        }
        self.cascade_buf = buf;
        fired
    }

    fn next_step_target(&self, now_ms: u64) -> u64 {
        if self.l0_count > 0 {
            return self.current_ms.saturating_add(1).min(now_ms);
        }
        let shift = if self.l1_count > 0 {
            8
        } else if self.l2_count > 0 {
            14
        } else if self.l3_count > 0 {
            20
        } else if self.l4_count > 0 {
            26
        } else {
            32
        };
        let next_boundary = (self.current_ms >> shift)
            .checked_add(1)
            .and_then(|q| q.checked_shl(shift))
            .unwrap_or(now_ms);
        next_boundary.min(now_ms)
    }

    pub fn advance(&mut self, now_ms: u64, on_fire: &mut impl FnMut(TimerEntry)) -> usize {
        let mut fired = 0usize;
        if now_ms < self.current_ms {
            return 0;
        }
        fired += self.drain_due_now(on_fire);

        while self.current_ms < now_ms {
            if self.total_len == 0 {
                self.current_ms = now_ms;
                break;
            }
            let target = self.next_step_target(now_ms);
            self.current_ms = target;
            let t = self.current_ms;

            if (t & L4_MASK) == 0 {
                fired += self.cascade_overflow(on_fire);
            }
            if (t & L3_MASK) == 0 {
                let idx = ((t >> 26) & 0x3F) as usize;
                let mut bucket = mem::take(&mut self.l4[idx]);
                self.l4_count -= bucket.len();
                fired += self.cascade_bucket(&mut bucket, on_fire);
                self.l4[idx] = bucket;
            }
            if (t & L2_MASK) == 0 {
                let idx = ((t >> 20) & 0x3F) as usize;
                let mut bucket = mem::take(&mut self.l3[idx]);
                self.l3_count -= bucket.len();
                fired += self.cascade_bucket(&mut bucket, on_fire);
                self.l3[idx] = bucket;
            }
            if (t & L1_MASK) == 0 {
                let idx = ((t >> 14) & 0x3F) as usize;
                let mut bucket = mem::take(&mut self.l2[idx]);
                self.l2_count -= bucket.len();
                fired += self.cascade_bucket(&mut bucket, on_fire);
                self.l2[idx] = bucket;
            }
            if (t & L0_MASK) == 0 {
                let idx = ((t >> 8) & 0x3F) as usize;
                let mut bucket = mem::take(&mut self.l1[idx]);
                self.l1_count -= bucket.len();
                fired += self.cascade_bucket(&mut bucket, on_fire);
                self.l1[idx] = bucket;
            }

            let l0_idx = (t & L0_MASK) as usize;
            if !self.l0[l0_idx].is_empty() {
                let mut bucket = mem::take(&mut self.l0[l0_idx]);
                self.l0_count -= bucket.len();
                for entry in bucket.drain(..) {
                    self.total_len -= 1;
                    fired += 1;
                    on_fire(entry);
                }
                self.l0[l0_idx] = bucket;
            }
        }
        fired
    }
}
