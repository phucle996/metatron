use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use metatron_core::{CachePadded, SpscRing, epoch_millis};
use serde::{Deserialize, Serialize};

pub const LOG_RING_SLOTS: usize = 512;
pub const LOG_INLINE_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum LogLevel {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
}

impl LogLevel {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    #[inline]
    pub const fn is_stderr(self) -> bool {
        matches!(self, Self::Warn | Self::Error)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_uppercase().as_str() {
            "DEBUG" => Some(Self::Debug),
            "INFO" => Some(Self::Info),
            "WARN" | "WARNING" => Some(Self::Warn),
            "ERROR" => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct LogEntry {
    pub ts_ms: u64,
    pub core_id: u16,
    pub level: LogLevel,
    pub len: u16,
    pub msg: [u8; LOG_INLINE_BYTES],
}

impl LogEntry {
    #[inline]
    pub fn message(&self) -> &str {
        let n = (self.len as usize).min(LOG_INLINE_BYTES);
        std::str::from_utf8(&self.msg[..n]).unwrap_or("")
    }
}

struct LogChannelInner {
    ring: SpscRing<LogEntry>,
    dropped: CachePadded<AtomicU64>,
}

pub struct LogProducer {
    inner: Arc<LogChannelInner>,
}

pub struct LogConsumer {
    inner: Arc<LogChannelInner>,
}

pub fn log_channel() -> (LogProducer, LogConsumer) {
    let inner = Arc::new(LogChannelInner {
        ring: SpscRing::with_capacity(LOG_RING_SLOTS),
        dropped: CachePadded::new(AtomicU64::new(0)),
    });
    (
        LogProducer {
            inner: Arc::clone(&inner),
        },
        LogConsumer { inner },
    )
}

impl LogProducer {
    pub fn try_log(&self, level: LogLevel, core_id: u16, msg: &str) -> bool {
        let mut entry = LogEntry {
            ts_ms: epoch_millis(),
            core_id,
            level,
            len: 0,
            msg: [0u8; LOG_INLINE_BYTES],
        };
        let n = truncate_utf8_len(msg, LOG_INLINE_BYTES);
        entry.msg[..n].copy_from_slice(&msg.as_bytes()[..n]);
        entry.len = n as u16;

        if self.inner.ring.try_push(entry).is_err() {
            self.inner.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    pub fn try_log_fmt(&self, level: LogLevel, core_id: u16, args: fmt::Arguments<'_>) -> bool {
        let mut entry = LogEntry {
            ts_ms: epoch_millis(),
            core_id,
            level,
            len: 0,
            msg: [0u8; LOG_INLINE_BYTES],
        };
        let mut writer = FixedBufWriter {
            buf: &mut entry.msg,
            pos: 0,
        };
        let _ = writer.write_fmt(args);
        entry.len = writer.pos as u16;

        if self.inner.ring.try_push(entry).is_err() {
            self.inner.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    #[inline]
    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }
}

impl LogConsumer {
    #[inline]
    pub fn try_pop(&self) -> Option<LogEntry> {
        self.inner.ring.try_pop()
    }

    #[inline]
    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    pub fn drain_to_stdio(&self, format: LogFormat) -> usize {
        drain_to_stdio(self, format)
    }

    pub fn drain_to_writers<W1: Write, W2: Write>(
        &self,
        format: LogFormat,
        stdout_w: &mut W1,
        stderr_w: &mut W2,
    ) -> io::Result<usize> {
        drain_to_writers(self, format, stdout_w, stderr_w)
    }
}

pub fn drain_to_stdio(consumer: &LogConsumer, format: LogFormat) -> usize {
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    drain_to_writers(consumer, format, &mut out, &mut err).unwrap_or(0)
}

pub fn drain_to_writers<W1: Write, W2: Write>(
    consumer: &LogConsumer,
    format: LogFormat,
    stdout_w: &mut W1,
    stderr_w: &mut W2,
) -> io::Result<usize> {
    let mut count = 0usize;
    let mut line = String::with_capacity(320);

    while let Some(entry) = consumer.try_pop() {
        line.clear();
        format_entry(&entry, format, &mut line);
        if entry.level.is_stderr() {
            stderr_w.write_all(line.as_bytes())?;
        } else {
            stdout_w.write_all(line.as_bytes())?;
        }
        count += 1;
    }

    Ok(count)
}

fn format_entry(entry: &LogEntry, format: LogFormat, out: &mut String) {
    let msg = entry.message();
    match format {
        LogFormat::Text => {
            let _ = writeln!(
                out,
                "{} [{}] core={} {}",
                entry.ts_ms,
                entry.level.as_str(),
                entry.core_id,
                msg
            );
        }
        LogFormat::Json => {
            let _ = write!(
                out,
                "{{\"ts_ms\":{},\"level\":\"{}\",\"core\":{},\"msg\":\"",
                entry.ts_ms,
                entry.level.as_str(),
                entry.core_id
            );
            write_json_escaped(msg, out);
            out.push_str("\"}\n");
        }
    }
}

fn write_json_escaped(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn truncate_utf8_len(s: &str, max_bytes: usize) -> usize {
    if s.len() <= max_bytes {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

struct FixedBufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl fmt::Write for FixedBufWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let avail = self.buf.len().saturating_sub(self.pos);
        if avail == 0 {
            return Ok(());
        }
        let n = truncate_utf8_len(s, avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&s.as_bytes()[..n]);
        self.pos += n;
        Ok(())
    }
}
