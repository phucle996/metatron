use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use metatron_core::Result;

use crate::format::{WalRecord, decode_segment};

pub(crate) fn segment_file_name(core_id: usize, seq: u64) -> String {
    format!("wal_c{core_id:02}_{seq:08}.log")
}

pub(crate) fn parse_segment_name(name: &str) -> Option<(usize, u64)> {
    let body = name.strip_prefix("wal_c")?.strip_suffix(".log")?;
    let (core_s, seq_s) = body.split_once('_')?;
    let core_id = core_s.parse::<usize>().ok()?;
    let seq = seq_s.parse::<u64>().ok()?;
    Some((core_id, seq))
}

pub(crate) fn list_core_segments(dir: &Path, core_id: usize) -> Result<Vec<(u64, PathBuf)>> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };

    let mut segs = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some((cid, seq)) = parse_segment_name(name)
            && cid == core_id
        {
            segs.push((seq, path));
        }
    }
    segs.sort_by_key(|(seq, _)| *seq);
    Ok(segs)
}

pub fn replay_dir(wal_dir: &Path) -> Result<(u64, Vec<WalRecord>)> {
    let entries = match fs::read_dir(wal_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((0, Vec::new())),
        Err(e) => return Err(e.into()),
    };

    let mut by_core: BTreeMap<usize, Vec<(u64, PathBuf)>> = BTreeMap::new();
    let mut subdirs = Vec::new();

    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() && name.starts_with("core_") {
            subdirs.push(path);
        } else if path.is_file()
            && let Some((core_id, seq)) = parse_segment_name(name)
        {
            by_core.entry(core_id).or_default().push((seq, path));
        }
    }

    subdirs.sort();
    for subdir in subdirs {
        let sub_entries = fs::read_dir(&subdir)?;
        for entry in sub_entries {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some((core_id, seq)) = parse_segment_name(name) {
                by_core.entry(core_id).or_default().push((seq, path));
            }
        }
    }

    let mut max_lsn = 0u64;
    let mut all_records = Vec::new();

    for segs in by_core.values_mut() {
        segs.sort_by_key(|(seq, _)| *seq);
        let seg_count = segs.len();
        for (idx, (_, path)) in segs.iter().enumerate() {
            let data = fs::read(path)?;
            let is_last = idx + 1 == seg_count;
            let decoded = decode_segment(&data, is_last)?;
            if decoded.max_lsn > max_lsn {
                max_lsn = decoded.max_lsn;
            }
            all_records.extend(decoded.records);
        }
    }

    Ok((max_lsn, all_records))
}
