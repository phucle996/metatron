use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use io_uring::{IoUring, opcode, squeue, types};
use metatron_core::{IoPath, MetatronError, NsId, Result};

use crate::format::{WAL_HEADER_LEN, WalOp, decode_segment, encode_record_into};
use crate::replay::{list_core_segments, segment_file_name};
use crate::ring::CommitStagingRing;

enum IoBackend {
    Uring {
        ring: Box<IoUring>,
        registered_buf: bool,
    },
    Posix,
}

// SAFETY: IoBackend (holding IoUring with registered staging buffer) is declared before
// `staging` so Rust drops IoUring and releases kernel buffer references before AlignedBuf frees.
pub struct WalWriter {
    backend: IoBackend,
    staging: CommitStagingRing,
    core_dir: PathBuf,
    core_id: usize,
    segment_seq: u64,
    segment_offset: u64,
    segment_max_bytes: u64,
    file: File,
    last_lsn: u64,
    committed_lsn: u64,
}

impl WalWriter {
    pub fn open(
        wal_dir: &Path,
        core_id: usize,
        io_path: IoPath,
        staging_bytes: usize,
        segment_max_bytes: u64,
    ) -> Result<Self> {
        let core_folder = format!("core_{core_id}");
        let core_dir = if wal_dir.file_name().and_then(|n| n.to_str()) == Some(core_folder.as_str())
        {
            wal_dir.to_path_buf()
        } else {
            wal_dir.join(core_folder)
        };
        fs::create_dir_all(&core_dir)?;

        let existing = list_core_segments(&core_dir, core_id)?;
        let mut recovered_lsn = 0u64;
        let mut segment_seq = 1u64;
        let mut segment_offset = 0u64;

        if !existing.is_empty() {
            let count = existing.len();
            for (idx, (seq, path)) in existing.iter().enumerate() {
                let is_last = idx + 1 == count;
                let data = fs::read(path)?;
                let decoded = decode_segment(&data, is_last)?;
                if decoded.max_lsn > recovered_lsn {
                    recovered_lsn = decoded.max_lsn;
                }
                if is_last {
                    if decoded.valid_len < data.len() {
                        let f = OpenOptions::new().write(true).open(path)?;
                        f.set_len(decoded.valid_len as u64)?;
                        f.sync_data()?;
                    }
                    let valid_u64 = decoded.valid_len as u64;
                    if segment_max_bytes > 0 && valid_u64 >= segment_max_bytes {
                        segment_seq = seq.saturating_add(1);
                        segment_offset = 0;
                    } else {
                        segment_seq = *seq;
                        segment_offset = valid_u64;
                    }
                }
            }
        }

        let seg_path = core_dir.join(segment_file_name(core_id, segment_seq));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&seg_path)?;

        let mut staging = CommitStagingRing::new(staging_bytes);
        let backend = init_io_backend(io_path, &mut staging)?;

        Ok(Self {
            backend,
            staging,
            core_dir,
            core_id,
            segment_seq,
            segment_offset,
            segment_max_bytes,
            file,
            last_lsn: recovered_lsn,
            committed_lsn: recovered_lsn,
        })
    }

    pub fn stage(&mut self, ns_id: NsId, op: WalOp, payload: &[u8]) -> Result<u64> {
        let record_len = WAL_HEADER_LEN
            .checked_add(payload.len())
            .ok_or_else(|| MetatronError::InvalidArgument("wal record size overflow".into()))?;

        if record_len > self.staging.remaining() && !self.staging.is_empty() {
            self.commit()?;
        }

        let lsn = self.last_lsn.saturating_add(1);
        if record_len <= self.staging.capacity() {
            let staged = self.staging.try_stage_record(lsn, ns_id, op, 0, payload)?;
            if !staged {
                return Err(MetatronError::Internal(
                    "staging ring rejected record after flush".into(),
                ));
            }
            self.last_lsn = lsn;
            return Ok(lsn);
        }

        let mut direct = vec![0u8; record_len];
        encode_record_into(&mut direct, lsn, ns_id, op, 0, payload)?;
        self.maybe_rotate_for(record_len as u64)?;
        self.write_and_sync_bytes(&direct, false)?;
        self.last_lsn = lsn;
        self.committed_lsn = lsn;
        Ok(lsn)
    }

    pub fn commit(&mut self) -> Result<u64> {
        if self.staging.is_empty() {
            return Ok(self.committed_lsn);
        }

        let len = self.staging.used();
        self.maybe_rotate_for(len as u64)?;

        let ptr = self.staging.as_ptr();
        match &mut self.backend {
            IoBackend::Uring {
                ring,
                registered_buf,
            } => {
                uring_write_and_sync(
                    ring,
                    self.file.as_raw_fd(),
                    ptr,
                    len,
                    self.segment_offset,
                    *registered_buf,
                )?;
            }
            IoBackend::Posix => {
                let slice = self.staging.as_staged_slice();
                self.file.write_all_at(slice, self.segment_offset)?;
                self.file.sync_data()?;
            }
        }

        self.segment_offset = self.segment_offset.saturating_add(len as u64);
        self.staging.reset();
        self.committed_lsn = self.last_lsn;
        Ok(self.committed_lsn)
    }

    pub fn append_and_commit(&mut self, ns_id: NsId, op: WalOp, payload: &[u8]) -> Result<u64> {
        self.stage(ns_id, op, payload)?;
        self.commit()
    }

    pub fn rotate(&mut self) -> Result<u64> {
        if !self.staging.is_empty() {
            self.commit()?;
        }
        let next_seq = self.segment_seq.saturating_add(1);
        let seg_path = self
            .core_dir
            .join(segment_file_name(self.core_id, next_seq));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&seg_path)?;
        self.file = file;
        self.segment_seq = next_seq;
        self.segment_offset = 0;
        Ok(next_seq)
    }

    pub fn truncate_before(&mut self, min_lsn: u64) -> Result<()> {
        let segs = list_core_segments(&self.core_dir, self.core_id)?;
        for (seq, path) in segs {
            if seq >= self.segment_seq {
                continue;
            }
            let data = fs::read(&path)?;
            let decoded = decode_segment(&data, false)?;
            if decoded.records.is_empty() || decoded.max_lsn < min_lsn {
                fs::remove_file(&path)?;
            }
        }
        Ok(())
    }

    #[inline]
    pub fn staging_used(&self) -> usize {
        self.staging.used()
    }

    #[inline]
    pub fn staging_capacity(&self) -> usize {
        self.staging.capacity()
    }

    #[inline]
    pub fn last_lsn(&self) -> u64 {
        self.last_lsn
    }

    #[inline]
    pub fn io_path(&self) -> IoPath {
        match self.backend {
            IoBackend::Uring { .. } => IoPath::IoUring,
            IoBackend::Posix => IoPath::Posix,
        }
    }

    #[inline]
    pub fn segment_seq(&self) -> u64 {
        self.segment_seq
    }

    #[inline]
    pub fn core_dir(&self) -> &Path {
        &self.core_dir
    }

    fn maybe_rotate_for(&mut self, next_bytes: u64) -> Result<()> {
        if self.segment_max_bytes == 0 || self.segment_offset == 0 {
            return Ok(());
        }
        if self.segment_offset.saturating_add(next_bytes) > self.segment_max_bytes {
            let next_seq = self.segment_seq.saturating_add(1);
            let seg_path = self
                .core_dir
                .join(segment_file_name(self.core_id, next_seq));
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&seg_path)?;
            self.file = file;
            self.segment_seq = next_seq;
            self.segment_offset = 0;
        }
        Ok(())
    }

    fn write_and_sync_bytes(&mut self, data: &[u8], is_registered_staging: bool) -> Result<()> {
        match &mut self.backend {
            IoBackend::Uring {
                ring,
                registered_buf,
            } => {
                uring_write_and_sync(
                    ring,
                    self.file.as_raw_fd(),
                    data.as_ptr(),
                    data.len(),
                    self.segment_offset,
                    is_registered_staging && *registered_buf,
                )?;
            }
            IoBackend::Posix => {
                self.file.write_all_at(data, self.segment_offset)?;
                self.file.sync_data()?;
            }
        }
        self.segment_offset = self.segment_offset.saturating_add(data.len() as u64);
        Ok(())
    }
}

fn init_io_backend(io_path: IoPath, staging: &mut CommitStagingRing) -> Result<IoBackend> {
    if io_path == IoPath::Posix {
        return Ok(IoBackend::Posix);
    }

    let ring = match IoUring::new(32) {
        Ok(r) => r,
        Err(e) if is_uring_unavailable(&e) => return Ok(IoBackend::Posix),
        Err(e) => return Err(e.into()),
    };

    let iov = libc::iovec {
        iov_base: staging.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: staging.capacity(),
    };
    // SAFETY: staging owns a stable heap allocation that outlives IoUring via struct drop order.
    let registered_buf = unsafe { ring.submitter().register_buffers(&[iov]) }.is_ok();

    Ok(IoBackend::Uring {
        ring: Box::new(ring),
        registered_buf,
    })
}

fn is_uring_unavailable(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EPERM | libc::ENOSYS | libc::EACCES)
    )
}

fn uring_write_and_sync(
    ring: &mut IoUring,
    raw_fd: i32,
    ptr: *const u8,
    len: usize,
    start_offset: u64,
    use_fixed: bool,
) -> io::Result<()> {
    let fd = types::Fd(raw_fd);
    let mut written = 0usize;

    while written < len {
        let remaining = len - written;
        let chunk = remaining.min(u32::MAX as usize);
        let offset = start_offset.saturating_add(written as u64);
        let is_final_chunk = written + chunk == len;

        // SAFETY: ptr..ptr+len stays live and immutable until all submitted SQEs complete below.
        let chunk_ptr = unsafe { ptr.add(written) };
        let mut write_sqe = if use_fixed {
            opcode::WriteFixed::new(fd, chunk_ptr, chunk as u32, 0)
                .offset(offset)
                .build()
                .user_data(1)
        } else {
            opcode::Write::new(fd, chunk_ptr, chunk as u32)
                .offset(offset)
                .build()
                .user_data(1)
        };

        let expected_cqes = if is_final_chunk {
            write_sqe = write_sqe.flags(squeue::Flags::IO_LINK);
            let fsync_sqe = opcode::Fsync::new(fd)
                .flags(types::FsyncFlags::DATASYNC)
                .build()
                .user_data(2);
            // SAFETY: SQEs reference valid fd and live buffer until submit_and_wait finishes.
            unsafe {
                let mut sq = ring.submission();
                sq.push(&write_sqe)
                    .map_err(|_| io::Error::other("io_uring submission queue full"))?;
                sq.push(&fsync_sqe)
                    .map_err(|_| io::Error::other("io_uring submission queue full"))?;
            }
            2
        } else {
            // SAFETY: SQE references valid fd and live buffer until submit_and_wait finishes.
            unsafe {
                ring.submission()
                    .push(&write_sqe)
                    .map_err(|_| io::Error::other("io_uring submission queue full"))?;
            }
            1
        };

        loop {
            match ring.submit_and_wait(expected_cqes) {
                Ok(_) => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }

        let mut write_res: Option<i32> = None;
        let mut fsync_res: Option<i32> = None;
        let mut cq = ring.completion();
        for cqe in &mut cq {
            match cqe.user_data() {
                1 => write_res = Some(cqe.result()),
                2 => fsync_res = Some(cqe.result()),
                _ => {}
            }
        }

        let wres = write_res.ok_or_else(|| io::Error::other("missing io_uring write cqe"))?;
        if wres < 0 {
            return Err(io::Error::from_raw_os_error(-wres));
        }
        if wres == 0 {
            return Err(io::Error::new(
                ErrorKind::WriteZero,
                "io_uring wal write returned 0",
            ));
        }

        written += wres as usize;

        if is_final_chunk {
            let fres = fsync_res.ok_or_else(|| io::Error::other("missing io_uring fsync cqe"))?;
            if fres < 0 {
                return Err(io::Error::from_raw_os_error(-fres));
            }
        }
    }

    Ok(())
}
