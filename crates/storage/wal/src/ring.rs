use metatron_core::{AlignedBuf, NsId, Result};

use crate::format::{WAL_HEADER_LEN, WalOp, encode_record_into};

pub struct CommitStagingRing {
    buf: AlignedBuf,
    used: usize,
}

impl CommitStagingRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(WAL_HEADER_LEN);
        Self {
            buf: AlignedBuf::zeroed(cap, 4096),
            used: 0,
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn used(&self) -> usize {
        self.used
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.used
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.used == 0
    }

    #[inline]
    pub fn as_staged_slice(&self) -> &[u8] {
        &self.buf.as_slice()[..self.used]
    }

    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.buf.as_ptr()
    }

    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.buf.as_mut_ptr()
    }

    #[inline]
    pub fn reset(&mut self) {
        self.used = 0;
    }

    pub fn try_stage_record(
        &mut self,
        lsn: u64,
        ns_id: NsId,
        op: WalOp,
        flags: u8,
        payload: &[u8],
    ) -> Result<bool> {
        let Some(total) = WAL_HEADER_LEN.checked_add(payload.len()) else {
            return Ok(false);
        };
        if total > self.remaining() {
            return Ok(false);
        }
        let written = encode_record_into(
            &mut self.buf.as_mut_slice()[self.used..],
            lsn,
            ns_id,
            op,
            flags,
            payload,
        )?;
        self.used += written;
        Ok(true)
    }
}
