use std::mem;

use metatron_core::{NsId, fast_hash_key};

use crate::slab::{SlabArena, SlabHandle};

pub const GROUP_WIDTH: usize = 16;
pub const CTRL_EMPTY: u8 = 0x80;
pub const CTRL_DELETED: u8 = 0xFE;
const MIGRATE_GROUPS_PER_WRITE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct TableSlot {
    pub ns_id: u32,
    pub tag_flags: u16,
    pub key_len: u16,
    pub slab_handle: u64,
    pub expire_ms: u64,
}

#[inline]
const fn h2_byte(hash: u64) -> u8 {
    ((hash >> 57) as u8) & 0x7F
}

/// # Safety
/// `ctrl_ptr` must be valid for reading 16 contiguous bytes.
#[inline]
pub unsafe fn match_group_h2(ctrl_ptr: *const u8, h2: u8) -> u16 {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::{
            __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
        };
        // SAFETY: Caller guarantees ctrl_ptr is valid for reading 16 contiguous bytes; SSE2 is mandatory on x86_64.
        unsafe {
            let group = _mm_loadu_si128(ctrl_ptr.cast::<__m128i>());
            let needle = _mm_set1_epi8(h2 as i8);
            _mm_movemask_epi8(_mm_cmpeq_epi8(group, needle)) as u16
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        let mut mask = 0u16;
        let mut i = 0usize;
        while i < GROUP_WIDTH {
            // SAFETY: Caller guarantees ctrl_ptr is valid for reading 16 contiguous bytes.
            if unsafe { *ctrl_ptr.add(i) } == h2 {
                mask |= 1u16 << i;
            }
            i += 1;
        }
        mask
    }
}

/// # Safety
/// `ctrl_ptr` must be valid for reading 16 contiguous bytes.
#[inline]
pub unsafe fn match_group_empty_or_deleted(ctrl_ptr: *const u8) -> u16 {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_movemask_epi8};
        // SAFETY: Caller guarantees ctrl_ptr is valid for reading 16 bytes; both EMPTY (0x80) and DELETED (0xFE) have bit 7 set while occupied h2 bytes have bit 7 clear.
        unsafe {
            let group = _mm_loadu_si128(ctrl_ptr.cast::<__m128i>());
            _mm_movemask_epi8(group) as u16
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        let mut mask = 0u16;
        let mut i = 0usize;
        while i < GROUP_WIDTH {
            // SAFETY: Caller guarantees ctrl_ptr is valid for reading 16 contiguous bytes.
            if unsafe { *ctrl_ptr.add(i) } >= 0x80 {
                mask |= 1u16 << i;
            }
            i += 1;
        }
        mask
    }
}

#[inline]
unsafe fn match_group_empty(ctrl_ptr: *const u8) -> u16 {
    // SAFETY: Forwarded precondition from caller that ctrl_ptr is valid for 16 bytes.
    unsafe { match_group_h2(ctrl_ptr, CTRL_EMPTY) }
}

struct RawTable {
    ctrl: Box<[u8]>,
    slots: Box<[TableSlot]>,
    num_groups: usize,
    live_count: usize,
    occupied_or_deleted: usize,
}

impl RawTable {
    fn with_groups(num_groups: usize) -> Self {
        let num_groups = num_groups.max(1).next_power_of_two();
        let cap = num_groups * GROUP_WIDTH;
        Self {
            ctrl: vec![CTRL_EMPTY; cap].into_boxed_slice(),
            slots: vec![TableSlot::default(); cap].into_boxed_slice(),
            num_groups,
            live_count: 0,
            occupied_or_deleted: 0,
        }
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.num_groups * GROUP_WIDTH
    }

    #[inline]
    fn group_mask(&self) -> usize {
        self.num_groups - 1
    }

    #[inline]
    fn needs_resize(&self) -> bool {
        self.occupied_or_deleted * 8 >= self.capacity() * 7
    }

    #[inline]
    fn delete_at(&mut self, idx: usize) {
        let group_base = idx & !(GROUP_WIDTH - 1);
        // SAFETY: group_base + GROUP_WIDTH <= self.ctrl.len().
        let has_empty = unsafe { match_group_empty(self.ctrl.as_ptr().add(group_base)) } != 0;
        if has_empty {
            self.ctrl[idx] = CTRL_EMPTY;
            self.occupied_or_deleted = self.occupied_or_deleted.saturating_sub(1);
        } else {
            self.ctrl[idx] = CTRL_DELETED;
        }
        self.live_count = self.live_count.saturating_sub(1);
    }

    fn find_slot(&self, arena: &SlabArena, ns_id: NsId, key: &[u8], hash: u64) -> Option<usize> {
        let h2 = h2_byte(hash);
        let mask = self.group_mask();
        let mut group = (hash as usize) & mask;

        for step in 1..=self.num_groups {
            let base = group * GROUP_WIDTH;
            // SAFETY: base + GROUP_WIDTH <= self.ctrl.len().
            let ctrl_ptr = unsafe { self.ctrl.as_ptr().add(base) };
            // SAFETY: ctrl_ptr points to a valid 16-byte group within self.ctrl.
            let mut hits = unsafe { match_group_h2(ctrl_ptr, h2) };
            while hits != 0 {
                let lane = hits.trailing_zeros() as usize;
                hits &= hits - 1;
                let idx = base + lane;
                let slot = self.slots[idx];
                if slot.ns_id == ns_id.0
                    && slot.key_len as usize == key.len()
                    && let Some((stored_key, _)) =
                        arena.get(SlabHandle(slot.slab_handle), slot.key_len as usize)
                    && stored_key == key
                {
                    return Some(idx);
                }
            }
            // SAFETY: ctrl_ptr points to a valid 16-byte group within self.ctrl.
            if unsafe { match_group_empty(ctrl_ptr) } != 0 {
                return None;
            }
            group = (group + step) & mask;
        }
        None
    }

    fn insert_or_update_hashed(
        &mut self,
        arena: &SlabArena,
        slot: TableSlot,
        key: &[u8],
        hash: u64,
    ) -> Option<TableSlot> {
        let h2 = h2_byte(hash);
        let mask = self.group_mask();
        let mut group = (hash as usize) & mask;
        let mut first_avail: Option<usize> = None;

        for step in 1..=self.num_groups {
            let base = group * GROUP_WIDTH;
            // SAFETY: base + GROUP_WIDTH <= self.ctrl.len().
            let ctrl_ptr = unsafe { self.ctrl.as_ptr().add(base) };

            // SAFETY: ctrl_ptr points to a valid 16-byte group within self.ctrl.
            let mut hits = unsafe { match_group_h2(ctrl_ptr, h2) };
            while hits != 0 {
                let lane = hits.trailing_zeros() as usize;
                hits &= hits - 1;
                let idx = base + lane;
                let existing = self.slots[idx];
                if existing.ns_id == slot.ns_id
                    && existing.key_len as usize == key.len()
                    && let Some((stored_key, _)) =
                        arena.get(SlabHandle(existing.slab_handle), existing.key_len as usize)
                    && stored_key == key
                {
                    self.slots[idx] = slot;
                    return Some(existing);
                }
            }

            if first_avail.is_none() {
                // SAFETY: ctrl_ptr points to a valid 16-byte group within self.ctrl.
                let avail = unsafe { match_group_empty_or_deleted(ctrl_ptr) };
                if avail != 0 {
                    first_avail = Some(base + avail.trailing_zeros() as usize);
                }
            }

            // SAFETY: ctrl_ptr points to a valid 16-byte group within self.ctrl.
            if unsafe { match_group_empty(ctrl_ptr) } != 0 {
                break;
            }
            group = (group + step) & mask;
        }

        let target = first_avail.expect("table has free slot under 87.5% load factor");
        if self.ctrl[target] == CTRL_EMPTY {
            self.occupied_or_deleted += 1;
        }
        self.ctrl[target] = h2;
        self.slots[target] = slot;
        self.live_count += 1;
        None
    }

    fn insert_unique_hashed(&mut self, slot: TableSlot, hash: u64) {
        let h2 = h2_byte(hash);
        let mask = self.group_mask();
        let mut group = (hash as usize) & mask;

        for step in 1..=self.num_groups {
            let base = group * GROUP_WIDTH;
            // SAFETY: base + GROUP_WIDTH <= self.ctrl.len().
            let ctrl_ptr = unsafe { self.ctrl.as_ptr().add(base) };
            // SAFETY: ctrl_ptr points to a valid 16-byte group within self.ctrl.
            let avail = unsafe { match_group_empty_or_deleted(ctrl_ptr) };
            if avail != 0 {
                let target = base + avail.trailing_zeros() as usize;
                if self.ctrl[target] == CTRL_EMPTY {
                    self.occupied_or_deleted += 1;
                }
                self.ctrl[target] = h2;
                self.slots[target] = slot;
                self.live_count += 1;
                return;
            }
            group = (group + step) & mask;
        }
    }

    fn remove_by_handle_scan(&mut self, ns_id: NsId, handle: SlabHandle) -> Option<TableSlot> {
        for idx in 0..self.ctrl.len() {
            if self.ctrl[idx] < 0x80 {
                let slot = self.slots[idx];
                if slot.ns_id == ns_id.0 && slot.slab_handle == handle.0 {
                    self.delete_at(idx);
                    return Some(slot);
                }
            }
        }
        None
    }
}

pub struct ShardTable {
    active: RawTable,
    old: Option<RawTable>,
    migrate_cursor: usize,
}

impl Default for ShardTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardTable {
    pub fn new() -> Self {
        Self {
            active: RawTable::with_groups(1),
            old: None,
            migrate_cursor: 0,
        }
    }

    pub fn with_capacity(min_entries: usize) -> Self {
        let cap = if min_entries == 0 {
            GROUP_WIDTH
        } else {
            ((min_entries.saturating_mul(8)) / 7 + 1)
                .max(GROUP_WIDTH)
                .next_power_of_two()
        };
        Self {
            active: RawTable::with_groups(cap / GROUP_WIDTH),
            old: None,
            migrate_cursor: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.active.live_count + self.old.as_ref().map_or(0, |o| o.live_count)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.active.capacity()
    }

    #[inline]
    pub fn is_migrating(&self) -> bool {
        self.old.is_some()
    }

    pub fn migrate_step(&mut self, arena: &SlabArena, groups: usize) -> usize {
        let Some(old) = self.old.as_mut() else {
            return 0;
        };
        let end = self
            .migrate_cursor
            .saturating_add(groups)
            .min(old.num_groups);
        let mut migrated = 0usize;

        for g in self.migrate_cursor..end {
            let base = g * GROUP_WIDTH;
            for lane in 0..GROUP_WIDTH {
                let idx = base + lane;
                if old.ctrl[idx] < 0x80 {
                    let slot = old.slots[idx];
                    old.ctrl[idx] = CTRL_EMPTY;
                    old.live_count = old.live_count.saturating_sub(1);
                    if let Some((key, _)) =
                        arena.get(SlabHandle(slot.slab_handle), slot.key_len as usize)
                    {
                        let hash = fast_hash_key(NsId(slot.ns_id), key);
                        self.active.insert_unique_hashed(slot, hash);
                        migrated += 1;
                    }
                }
            }
        }

        self.migrate_cursor = end;
        if self.migrate_cursor >= old.num_groups {
            self.old = None;
            self.migrate_cursor = 0;
        }
        migrated
    }

    fn finish_migration(&mut self, arena: &SlabArena) {
        if let Some(old) = self.old.as_ref() {
            let remaining = old.num_groups.saturating_sub(self.migrate_cursor);
            if remaining > 0 {
                self.migrate_step(arena, remaining);
            } else {
                self.old = None;
                self.migrate_cursor = 0;
            }
        }
    }

    pub fn get(
        &mut self,
        arena: &SlabArena,
        ns_id: NsId,
        key: &[u8],
        now_ms: u64,
    ) -> Option<TableSlot> {
        let hash = fast_hash_key(ns_id, key);
        if let Some(idx) = self.active.find_slot(arena, ns_id, key, hash) {
            let slot = self.active.slots[idx];
            if slot.expire_ms != 0 && now_ms >= slot.expire_ms {
                self.active.delete_at(idx);
                return None;
            }
            return Some(slot);
        }
        if let Some(old) = self.old.as_mut()
            && let Some(idx) = old.find_slot(arena, ns_id, key, hash)
        {
            let slot = old.slots[idx];
            if slot.expire_ms != 0 && now_ms >= slot.expire_ms {
                old.delete_at(idx);
                return None;
            }
            return Some(slot);
        }
        None
    }

    pub fn insert_or_update(
        &mut self,
        arena: &SlabArena,
        slot: TableSlot,
        key: &[u8],
    ) -> Option<TableSlot> {
        if self.old.is_some() {
            self.migrate_step(arena, MIGRATE_GROUPS_PER_WRITE);
        }

        if self.active.needs_resize() {
            if self.old.is_some() {
                self.finish_migration(arena);
            }
            let new_groups = if self.active.live_count * 2 >= self.active.capacity() {
                self.active.num_groups * 2
            } else {
                self.active.num_groups
            };
            let prev = mem::replace(&mut self.active, RawTable::with_groups(new_groups));
            self.old = Some(prev);
            self.migrate_cursor = 0;
            self.migrate_step(arena, MIGRATE_GROUPS_PER_WRITE);
        }

        let ns_id = NsId(slot.ns_id);
        let hash = fast_hash_key(ns_id, key);
        let replaced_old = if let Some(old) = self.old.as_mut() {
            if let Some(idx) = old.find_slot(arena, ns_id, key, hash) {
                let prev = old.slots[idx];
                old.delete_at(idx);
                Some(prev)
            } else {
                None
            }
        } else {
            None
        };

        let replaced_active = self.active.insert_or_update_hashed(arena, slot, key, hash);
        replaced_active.or(replaced_old)
    }

    pub fn remove(&mut self, arena: &SlabArena, ns_id: NsId, key: &[u8]) -> Option<TableSlot> {
        let hash = fast_hash_key(ns_id, key);
        if let Some(idx) = self.active.find_slot(arena, ns_id, key, hash) {
            let slot = self.active.slots[idx];
            self.active.delete_at(idx);
            return Some(slot);
        }
        if let Some(old) = self.old.as_mut()
            && let Some(idx) = old.find_slot(arena, ns_id, key, hash)
        {
            let slot = old.slots[idx];
            old.delete_at(idx);
            return Some(slot);
        }
        None
    }

    pub fn remove_if_handle(
        &mut self,
        arena: &SlabArena,
        ns_id: NsId,
        handle: SlabHandle,
    ) -> Option<TableSlot> {
        let key = arena.get_key(handle)?;
        let hash = fast_hash_key(ns_id, key);
        if let Some(idx) = self.active.find_slot(arena, ns_id, key, hash) {
            let slot = self.active.slots[idx];
            if slot.slab_handle == handle.0 {
                self.active.delete_at(idx);
                return Some(slot);
            }
            return None;
        }
        if let Some(old) = self.old.as_mut()
            && let Some(idx) = old.find_slot(arena, ns_id, key, hash)
        {
            let slot = old.slots[idx];
            if slot.slab_handle == handle.0 {
                old.delete_at(idx);
                return Some(slot);
            }
        }
        None
    }

    pub fn remove_by_handle(&mut self, ns_id: NsId, handle: SlabHandle) -> Option<TableSlot> {
        if let Some(slot) = self.active.remove_by_handle_scan(ns_id, handle) {
            return Some(slot);
        }
        if let Some(old) = self.old.as_mut() {
            return old.remove_by_handle_scan(ns_id, handle);
        }
        None
    }

    pub fn iter_live_slots(&self, now_ms: u64) -> LiveSlotsIter<'_> {
        LiveSlotsIter {
            active: &self.active,
            old: self.old.as_ref(),
            in_old: false,
            idx: 0,
            now_ms,
        }
    }
}

pub struct LiveSlotsIter<'a> {
    active: &'a RawTable,
    old: Option<&'a RawTable>,
    in_old: bool,
    idx: usize,
    now_ms: u64,
}

impl Iterator for LiveSlotsIter<'_> {
    type Item = TableSlot;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let table = if self.in_old { self.old? } else { self.active };
            while self.idx < table.ctrl.len() {
                let i = self.idx;
                self.idx += 1;
                if table.ctrl[i] < 0x80 {
                    let slot = table.slots[i];
                    if slot.expire_ms == 0 || self.now_ms < slot.expire_ms {
                        return Some(slot);
                    }
                }
            }
            if self.in_old {
                return None;
            }
            self.in_old = true;
            self.idx = 0;
        }
    }
}
