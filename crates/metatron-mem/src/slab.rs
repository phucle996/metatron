use std::ptr::{self, NonNull};

use metatron_core::{MetatronError, NsId, Result, align_up};

pub const NUM_SIZE_CLASSES: usize = 15;
pub const SIZE_CLASSES: [usize; NUM_SIZE_CLASSES] = [
    32, 64, 96, 128, 192, 256, 384, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
pub const LARGE_CLASS: u8 = 15;
pub const SLAB_PAGE_SIZE: usize = 65536;
pub const MAX_LARGE_ALLOC: usize = 4 * 1024 * 1024;
const OS_PAGE_SIZE: usize = 4096;
const MAX_PAGES_PER_CLASS: usize = 1 << 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct SlabHandle(pub u64);

impl SlabHandle {
    pub const NULL: Self = Self(0);

    #[inline]
    pub const fn pack(class: u8, page: u32, slot: u16, generation: u16) -> Self {
        let bits = ((class as u64) << 56)
            | (((page as u64) & 0x00FF_FFFF) << 32)
            | ((slot as u64) << 16)
            | (generation as u64);
        Self(bits)
    }

    #[inline]
    pub const fn class(self) -> u8 {
        (self.0 >> 56) as u8
    }

    #[inline]
    pub const fn page(self) -> u32 {
        ((self.0 >> 32) & 0x00FF_FFFF) as u32
    }

    #[inline]
    pub const fn slot(self) -> u16 {
        ((self.0 >> 16) & 0xFFFF) as u16
    }

    #[inline]
    pub const fn generation(self) -> u16 {
        (self.0 & 0xFFFF) as u16
    }

    #[inline]
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

#[inline]
const fn next_generation(current: u16) -> u16 {
    let next = current.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

#[inline]
pub fn size_class_for(total_len: usize) -> Option<u8> {
    if total_len > MAX_LARGE_ALLOC {
        return None;
    }
    if total_len > SLAB_PAGE_SIZE {
        return Some(LARGE_CLASS);
    }
    for (idx, &size) in SIZE_CLASSES.iter().enumerate() {
        if total_len <= size {
            return Some(idx as u8);
        }
    }
    Some(LARGE_CLASS)
}

struct MmapBlock {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: MmapBlock uniquely owns its anonymous memory mapping with no thread-local state.
unsafe impl Send for MmapBlock {}

impl MmapBlock {
    fn alloc(len: usize) -> Result<Self> {
        #[cfg(unix)]
        {
            // SAFETY: Anonymous private mapping with null address hint and fd -1 is safe.
            let raw = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED {
                return Err(MetatronError::MemoryPressure(format!(
                    "mmap failed for {len} bytes"
                )));
            }
            let ptr = NonNull::new(raw.cast::<u8>()).ok_or_else(|| {
                MetatronError::MemoryPressure(format!("mmap returned null for {len} bytes"))
            })?;
            Ok(Self { ptr, len })
        }

        #[cfg(not(unix))]
        {
            let layout = std::alloc::Layout::from_size_align(len, OS_PAGE_SIZE)
                .map_err(|_| MetatronError::InvalidArgument("invalid slab layout".into()))?;
            // SAFETY: layout size > 0 and alignment is power of two.
            let raw = unsafe { std::alloc::alloc_zeroed(layout) };
            let ptr = NonNull::new(raw).ok_or_else(|| {
                MetatronError::MemoryPressure(format!("allocation failed for {len} bytes"))
            })?;
            Ok(Self { ptr, len })
        }
    }

    fn advise_dontneed(&self) {
        #[cfg(unix)]
        // SAFETY: ptr..ptr+len is a valid page-aligned anonymous mapping owned by self.
        unsafe {
            libc::madvise(
                self.ptr.as_ptr().cast::<libc::c_void>(),
                self.len,
                libc::MADV_DONTNEED,
            );
        }
    }

    #[inline]
    fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }
}

impl Drop for MmapBlock {
    fn drop(&mut self) {
        #[cfg(unix)]
        // SAFETY: ptr and len match the exact mmap call in MmapBlock::alloc.
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len);
        }

        #[cfg(not(unix))]
        {
            if let Ok(layout) = std::alloc::Layout::from_size_align(self.len, OS_PAGE_SIZE) {
                // SAFETY: Matches alloc_zeroed layout in MmapBlock::alloc.
                unsafe { std::alloc::dealloc(self.ptr.as_ptr(), layout) };
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct SlotMeta {
    generation: u16,
    key_len: u16,
    total_len: u32,
}

struct SlabPage {
    block: MmapBlock,
    free_bitmap: Box<[u64]>,
    meta: Box<[SlotMeta]>,
    word_mask: u32,
    used_slots: u16,
    cold: bool,
    in_warm_free: bool,
}

impl SlabPage {
    fn new(slot_size: usize) -> Result<Self> {
        let block = MmapBlock::alloc(SLAB_PAGE_SIZE)?;
        let capacity = SLAB_PAGE_SIZE / slot_size;
        let words = capacity.div_ceil(64);
        let mut free_bitmap = vec![u64::MAX; words].into_boxed_slice();
        let rem = capacity % 64;
        if rem != 0 {
            free_bitmap[words - 1] = (1u64 << rem) - 1;
        }
        let word_mask = if words == 32 {
            u32::MAX
        } else {
            (1u32 << words) - 1
        };
        let meta = vec![SlotMeta::default(); capacity].into_boxed_slice();
        Ok(Self {
            block,
            free_bitmap,
            meta,
            word_mask,
            used_slots: 0,
            cold: false,
            in_warm_free: false,
        })
    }

    #[inline]
    fn alloc_slot(&mut self, slot_size: usize, key: &[u8], val: &[u8]) -> Option<(u16, u16)> {
        if self.word_mask == 0 {
            return None;
        }
        let w = self.word_mask.trailing_zeros() as usize;
        let b = self.free_bitmap[w].trailing_zeros() as usize;
        let slot = w * 64 + b;
        self.free_bitmap[w] &= !(1u64 << b);
        if self.free_bitmap[w] == 0 {
            self.word_mask &= !(1u32 << w);
        }
        self.used_slots += 1;
        self.cold = false;

        let total_len = key.len() + val.len();
        let meta = &mut self.meta[slot];
        let generation = next_generation(meta.generation);
        meta.generation = generation;
        meta.key_len = key.len() as u16;
        meta.total_len = total_len as u32;

        let offset = slot * slot_size;
        // SAFETY: offset + key.len() + val.len() <= offset + slot_size <= SLAB_PAGE_SIZE.
        unsafe {
            let dst = self.block.as_mut_ptr().add(offset);
            if !key.is_empty() {
                ptr::copy_nonoverlapping(key.as_ptr(), dst, key.len());
            }
            if !val.is_empty() {
                ptr::copy_nonoverlapping(val.as_ptr(), dst.add(key.len()), val.len());
            }
        }
        Some((slot as u16, generation))
    }

    #[inline]
    fn live_meta(&self, slot: usize, generation: u16) -> Option<SlotMeta> {
        if generation == 0 {
            return None;
        }
        let &meta = self.meta.get(slot)?;
        if meta.generation != generation {
            return None;
        }
        let w = slot >> 6;
        let b = slot & 63;
        let &word = self.free_bitmap.get(w)?;
        if (word & (1u64 << b)) != 0 {
            return None;
        }
        Some(meta)
    }

    #[inline]
    fn is_slot_live(&self, slot: usize, generation: u16) -> bool {
        self.live_meta(slot, generation).is_some()
    }

    #[inline]
    fn free_slot(&mut self, slot: usize, generation: u16) -> bool {
        if !self.is_slot_live(slot, generation) {
            return false;
        }
        let w = slot >> 6;
        let b = slot & 63;
        self.free_bitmap[w] |= 1u64 << b;
        self.word_mask |= 1u32 << w;
        self.used_slots -= 1;
        self.meta[slot].generation = next_generation(self.meta[slot].generation);
        true
    }
}

struct SizeClassPool {
    pages: Vec<SlabPage>,
    warm_free: Vec<u32>,
    cold_pages: Vec<u32>,
}

impl SizeClassPool {
    const fn new() -> Self {
        Self {
            pages: Vec::new(),
            warm_free: Vec::new(),
            cold_pages: Vec::new(),
        }
    }
}

struct LargeSlot {
    block: Option<MmapBlock>,
    generation: u16,
    key_len: u16,
    total_len: u32,
    alloc_bytes: u64,
}

pub struct SlabArena {
    classes: [SizeClassPool; NUM_SIZE_CLASSES],
    large_slots: Vec<LargeSlot>,
    large_free: Vec<u32>,
    ns_used: Vec<(NsId, u64)>,
    total_used_bytes: u64,
    hard_limit_bytes: u64,
    live_count: usize,
}

impl SlabArena {
    pub fn new(hard_limit_bytes: u64) -> Self {
        Self {
            classes: [const { SizeClassPool::new() }; NUM_SIZE_CLASSES],
            large_slots: Vec::new(),
            large_free: Vec::new(),
            ns_used: Vec::new(),
            total_used_bytes: 0,
            hard_limit_bytes,
            live_count: 0,
        }
    }

    #[inline]
    pub fn total_used_bytes(&self) -> u64 {
        self.total_used_bytes
    }

    #[inline]
    pub fn hard_limit_bytes(&self) -> u64 {
        self.hard_limit_bytes
    }

    #[inline]
    pub fn set_hard_limit_bytes(&mut self, hard_limit_bytes: u64) {
        self.hard_limit_bytes = hard_limit_bytes;
    }

    #[inline]
    pub fn live_slots(&self) -> usize {
        self.live_count
    }

    #[inline]
    pub fn ns_used_bytes(&self, ns_id: NsId) -> u64 {
        match self.ns_used.binary_search_by_key(&ns_id, |&(id, _)| id) {
            Ok(idx) => self.ns_used[idx].1,
            Err(_) => 0,
        }
    }

    pub fn alloc(
        &mut self,
        ns_id: NsId,
        ns_limit: u64,
        key: &[u8],
        val: &[u8],
    ) -> Result<SlabHandle> {
        if key.len() > u16::MAX as usize {
            return Err(MetatronError::InvalidArgument(
                "key length exceeds u16::MAX".into(),
            ));
        }
        let total_len = key
            .len()
            .checked_add(val.len())
            .ok_or_else(|| MetatronError::InvalidArgument("payload length overflow".into()))?;
        let class = size_class_for(total_len).ok_or_else(|| {
            MetatronError::InvalidArgument(format!(
                "payload length {total_len} exceeds max {MAX_LARGE_ALLOC}"
            ))
        })?;

        let charge_bytes = if class == LARGE_CLASS {
            align_up(total_len, OS_PAGE_SIZE) as u64
        } else {
            SIZE_CLASSES[class as usize] as u64
        };

        let ns_current = self.ns_used_bytes(ns_id);
        if ns_current.saturating_add(charge_bytes) > ns_limit {
            return Err(MetatronError::QuotaExceeded(format!(
                "namespace {} quota exceeded ({} + {} > {})",
                ns_id.0, ns_current, charge_bytes, ns_limit
            )));
        }
        if self.total_used_bytes.saturating_add(charge_bytes) > self.hard_limit_bytes {
            return Err(MetatronError::MemoryPressure(format!(
                "arena hard limit reached ({} + {} > {})",
                self.total_used_bytes, charge_bytes, self.hard_limit_bytes
            )));
        }

        let handle = if class == LARGE_CLASS {
            self.alloc_large(key, val, charge_bytes)?
        } else {
            self.alloc_fixed(class as usize, key, val)?
        };

        self.total_used_bytes += charge_bytes;
        self.live_count += 1;
        match self.ns_used.binary_search_by_key(&ns_id, |&(id, _)| id) {
            Ok(idx) => self.ns_used[idx].1 += charge_bytes,
            Err(idx) => self.ns_used.insert(idx, (ns_id, charge_bytes)),
        }
        Ok(handle)
    }

    fn alloc_fixed(&mut self, class_idx: usize, key: &[u8], val: &[u8]) -> Result<SlabHandle> {
        let slot_size = SIZE_CLASSES[class_idx];
        let pool = &mut self.classes[class_idx];

        let page_idx = loop {
            if let Some(&idx) = pool.warm_free.last() {
                let page = &pool.pages[idx as usize];
                if page.word_mask != 0 && !page.cold {
                    break idx;
                }
                pool.warm_free.pop();
                pool.pages[idx as usize].in_warm_free = false;
                continue;
            }
            if let Some(idx) = pool.cold_pages.pop() {
                pool.pages[idx as usize].cold = false;
                pool.pages[idx as usize].in_warm_free = true;
                pool.warm_free.push(idx);
                break idx;
            }
            if pool.pages.len() >= MAX_PAGES_PER_CLASS {
                return Err(MetatronError::MemoryPressure(
                    "slab page index space exhausted".into(),
                ));
            }
            let new_idx = pool.pages.len() as u32;
            let mut page = SlabPage::new(slot_size)?;
            page.in_warm_free = true;
            pool.pages.push(page);
            pool.warm_free.push(new_idx);
            break new_idx;
        };

        let page = &mut pool.pages[page_idx as usize];
        let (slot, generation) = page
            .alloc_slot(slot_size, key, val)
            .ok_or_else(|| MetatronError::Internal("free slab page had no free slot".into()))?;
        if page.word_mask == 0 {
            pool.warm_free.pop();
            page.in_warm_free = false;
        }
        Ok(SlabHandle::pack(
            class_idx as u8,
            page_idx,
            slot,
            generation,
        ))
    }

    fn alloc_large(&mut self, key: &[u8], val: &[u8], alloc_bytes: u64) -> Result<SlabHandle> {
        let mut block = MmapBlock::alloc(alloc_bytes as usize)?;
        let total_len = key.len() + val.len();
        // SAFETY: alloc_bytes >= total_len and block owns alloc_bytes writable bytes.
        unsafe {
            let dst = block.as_mut_ptr();
            if !key.is_empty() {
                ptr::copy_nonoverlapping(key.as_ptr(), dst, key.len());
            }
            if !val.is_empty() {
                ptr::copy_nonoverlapping(val.as_ptr(), dst.add(key.len()), val.len());
            }
        }

        if let Some(idx) = self.large_free.pop() {
            let entry = &mut self.large_slots[idx as usize];
            let generation = next_generation(entry.generation);
            entry.block = Some(block);
            entry.generation = generation;
            entry.key_len = key.len() as u16;
            entry.total_len = total_len as u32;
            entry.alloc_bytes = alloc_bytes;
            return Ok(SlabHandle::pack(LARGE_CLASS, idx, 0, generation));
        }

        if self.large_slots.len() >= MAX_PAGES_PER_CLASS {
            return Err(MetatronError::MemoryPressure(
                "large slab index space exhausted".into(),
            ));
        }
        let idx = self.large_slots.len() as u32;
        self.large_slots.push(LargeSlot {
            block: Some(block),
            generation: 1,
            key_len: key.len() as u16,
            total_len: total_len as u32,
            alloc_bytes,
        });
        Ok(SlabHandle::pack(LARGE_CLASS, idx, 0, 1))
    }

    #[inline]
    pub fn get(&self, handle: SlabHandle, expected_key_len: usize) -> Option<(&[u8], &[u8])> {
        if handle.is_null() {
            return None;
        }
        let class = handle.class();
        let page_idx = handle.page() as usize;
        let generation = handle.generation();

        if class == LARGE_CLASS {
            let entry = self.large_slots.get(page_idx)?;
            if entry.generation != generation || entry.key_len as usize != expected_key_len {
                return None;
            }
            let block = entry.block.as_ref()?;
            let total_len = entry.total_len as usize;
            if expected_key_len > total_len {
                return None;
            }
            // SAFETY: block owns alloc_bytes >= total_len valid initialized bytes.
            let slice = unsafe { std::slice::from_raw_parts(block.as_ptr(), total_len) };
            return Some(slice.split_at(expected_key_len));
        }

        let class_idx = class as usize;
        if class_idx >= NUM_SIZE_CLASSES {
            return None;
        }
        let page = self.classes[class_idx].pages.get(page_idx)?;
        let slot = handle.slot() as usize;
        let meta = page.live_meta(slot, generation)?;
        let total_len = meta.total_len as usize;
        if meta.key_len as usize != expected_key_len || expected_key_len > total_len {
            return None;
        }
        let offset = slot * SIZE_CLASSES[class_idx];
        // SAFETY: slot is live and offset + total_len <= offset + slot_size <= SLAB_PAGE_SIZE.
        let slice =
            unsafe { std::slice::from_raw_parts(page.block.as_ptr().add(offset), total_len) };
        Some(slice.split_at(expected_key_len))
    }

    #[inline]
    pub fn get_key(&self, handle: SlabHandle) -> Option<&[u8]> {
        if handle.is_null() {
            return None;
        }
        let class = handle.class();
        let page_idx = handle.page() as usize;
        let generation = handle.generation();

        if class == LARGE_CLASS {
            let entry = self.large_slots.get(page_idx)?;
            if entry.generation != generation {
                return None;
            }
            let block = entry.block.as_ref()?;
            let key_len = entry.key_len as usize;
            // SAFETY: block owns alloc_bytes >= total_len >= key_len initialized bytes.
            return Some(unsafe { std::slice::from_raw_parts(block.as_ptr(), key_len) });
        }

        let class_idx = class as usize;
        if class_idx >= NUM_SIZE_CLASSES {
            return None;
        }
        let page = self.classes[class_idx].pages.get(page_idx)?;
        let slot = handle.slot() as usize;
        let meta = page.live_meta(slot, generation)?;
        let key_len = meta.key_len as usize;
        let offset = slot * SIZE_CLASSES[class_idx];
        // SAFETY: slot is live and offset + key_len <= offset + total_len <= SLAB_PAGE_SIZE.
        Some(unsafe { std::slice::from_raw_parts(page.block.as_ptr().add(offset), key_len) })
    }

    #[inline]
    pub fn get_mut_val(&mut self, handle: SlabHandle, key_len: usize) -> Option<&mut [u8]> {
        if handle.is_null() {
            return None;
        }
        let class = handle.class();
        let page_idx = handle.page() as usize;
        let generation = handle.generation();

        if class == LARGE_CLASS {
            let entry = self.large_slots.get_mut(page_idx)?;
            if entry.generation != generation || entry.key_len as usize != key_len {
                return None;
            }
            let block = entry.block.as_mut()?;
            let total_len = entry.total_len as usize;
            if key_len > total_len {
                return None;
            }
            let val_len = total_len - key_len;
            // SAFETY: Unique mutable access to block; key_len + val_len == total_len <= alloc_bytes.
            return Some(unsafe {
                std::slice::from_raw_parts_mut(block.as_mut_ptr().add(key_len), val_len)
            });
        }

        let class_idx = class as usize;
        if class_idx >= NUM_SIZE_CLASSES {
            return None;
        }
        let page = self.classes[class_idx].pages.get_mut(page_idx)?;
        let slot = handle.slot() as usize;
        let meta = page.live_meta(slot, generation)?;
        let total_len = meta.total_len as usize;
        if meta.key_len as usize != key_len || key_len > total_len {
            return None;
        }
        let offset = slot * SIZE_CLASSES[class_idx] + key_len;
        let val_len = total_len - key_len;
        // SAFETY: Unique mutable access to page; offset + val_len <= slot_end <= SLAB_PAGE_SIZE.
        Some(unsafe {
            std::slice::from_raw_parts_mut(page.block.as_mut_ptr().add(offset), val_len)
        })
    }

    pub fn free(&mut self, ns_id: NsId, handle: SlabHandle) -> bool {
        if handle.is_null() {
            return false;
        }
        let class = handle.class();
        let page_idx = handle.page() as usize;
        let generation = handle.generation();

        let freed_bytes = if class == LARGE_CLASS {
            let Some(entry) = self.large_slots.get_mut(page_idx) else {
                return false;
            };
            if entry.block.is_none() || entry.generation != generation {
                return false;
            }
            let bytes = entry.alloc_bytes;
            entry.block = None;
            entry.generation = next_generation(entry.generation);
            entry.alloc_bytes = 0;
            self.large_free.push(page_idx as u32);
            bytes
        } else {
            let class_idx = class as usize;
            if class_idx >= NUM_SIZE_CLASSES {
                return false;
            }
            let pool = &mut self.classes[class_idx];
            let Some(page) = pool.pages.get_mut(page_idx) else {
                return false;
            };
            if !page.free_slot(handle.slot() as usize, generation) {
                return false;
            }
            if !page.in_warm_free && !page.cold {
                page.in_warm_free = true;
                pool.warm_free.push(page_idx as u32);
            }
            SIZE_CLASSES[class_idx] as u64
        };

        self.total_used_bytes = self.total_used_bytes.saturating_sub(freed_bytes);
        self.live_count = self.live_count.saturating_sub(1);
        if let Ok(idx) = self.ns_used.binary_search_by_key(&ns_id, |&(id, _)| id) {
            self.ns_used[idx].1 = self.ns_used[idx].1.saturating_sub(freed_bytes);
        }
        true
    }

    pub fn reclaim_empty_pages(&mut self) -> usize {
        let mut reclaimed = 0usize;
        for pool in &mut self.classes {
            let mut pool_reclaimed = false;
            for (idx, page) in pool.pages.iter_mut().enumerate() {
                if page.used_slots == 0 && !page.cold {
                    page.block.advise_dontneed();
                    page.cold = true;
                    page.in_warm_free = false;
                    pool.cold_pages.push(idx as u32);
                    reclaimed += 1;
                    pool_reclaimed = true;
                }
            }
            if pool_reclaimed {
                pool.warm_free.retain(|&idx| {
                    let p = &pool.pages[idx as usize];
                    !p.cold && p.word_mask != 0
                });
            }
        }
        reclaimed
    }

    pub fn resident_page_count(&self) -> usize {
        self.classes
            .iter()
            .map(|pool| pool.pages.iter().filter(|p| !p.cold).count())
            .sum()
    }
}
