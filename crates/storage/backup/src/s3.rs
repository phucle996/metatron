use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use metatron_core::{MetatronError, NsId, Result, epoch_secs};
use metatron_engine::SnapshotItem;
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};

use crate::archive::{BackupSummary, build_archive_for_cores, decode_archive_items};
use crate::chunk::BackupChunkConfig;

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_OBJECT_BYTES: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedS3Headers {
    pub host: String,
    pub amz_date: String,
    pub payload_hash: String,
    pub authorization: String,
}

impl S3Config {
    pub fn validate(&self) -> Result<()> {
        if self.endpoint.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "s3 endpoint must not be empty".into(),
            ));
        }
        if self.bucket.is_empty()
            || self
                .bucket
                .bytes()
                .any(|b| b == b'/' || b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(MetatronError::InvalidArgument(format!(
                "invalid s3 bucket: '{}'",
                self.bucket
            )));
        }
        if self.region.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "s3 region must not be empty".into(),
            ));
        }
        if self.access_key.is_empty() || self.secret_key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "s3 access_key and secret_key must not be empty".into(),
            ));
        }
        Ok(())
    }
}

pub fn sign_s3_request(
    cfg: &S3Config,
    method: &str,
    host: &str,
    canonical_uri: &str,
    payload: &[u8],
    unix_secs: u64,
) -> Result<SignedS3Headers> {
    cfg.validate()?;
    if method.is_empty() || host.is_empty() || !canonical_uri.starts_with('/') {
        return Err(MetatronError::InvalidArgument(
            "invalid method, host, or canonical_uri for SigV4 signing".into(),
        ));
    }

    let (date_stamp, amz_date) = format_amz_timestamps(unix_secs);
    let payload_hash = sha256_hex(payload);
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n\n{signed_headers}\n{payload_hash}"
    );
    let canonical_hash = sha256_hex(canonical_request.as_bytes());
    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

    let mut secret_prefixed = Vec::with_capacity(4 + cfg.secret_key.len());
    secret_prefixed.extend_from_slice(b"AWS4");
    secret_prefixed.extend_from_slice(cfg.secret_key.as_bytes());

    let k_date = hmac_sha256(&secret_prefixed, date_stamp.as_bytes());
    let k_region = hmac_sha256(k_date.as_ref(), cfg.region.as_bytes());
    let k_service = hmac_sha256(k_region.as_ref(), b"s3");
    let k_signing = hmac_sha256(k_service.as_ref(), b"aws4_request");
    let signature = hex_lower(hmac_sha256(k_signing.as_ref(), string_to_sign.as_bytes()).as_ref());

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key
    );

    Ok(SignedS3Headers {
        host: host.to_string(),
        amz_date,
        payload_hash,
        authorization,
    })
}

pub fn put_object(cfg: &S3Config, key: &str, body: &[u8]) -> Result<()> {
    cfg.validate()?;
    let (addr, host) = parse_http_endpoint(&cfg.endpoint)?;
    let uri = build_canonical_uri(&cfg.bucket, key)?;
    let signed = sign_s3_request(cfg, "PUT", &host, &uri, body, epoch_secs())?;

    let mut stream = connect_http(&addr)?;
    let head = format!(
        "PUT {uri} HTTP/1.1\r\n\
         Host: {}\r\n\
         x-amz-date: {}\r\n\
         x-amz-content-sha256: {}\r\n\
         Authorization: {}\r\n\
         Content-Length: {}\r\n\
         Content-Type: application/octet-stream\r\n\
         Connection: close\r\n\r\n",
        signed.host,
        signed.amz_date,
        signed.payload_hash,
        signed.authorization,
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let (status, resp_body) = read_http_response(stream)?;
    if !(200..300).contains(&status) {
        return Err(map_http_error("PUT", status, &resp_body));
    }
    Ok(())
}

pub fn get_object(cfg: &S3Config, key: &str) -> Result<Vec<u8>> {
    cfg.validate()?;
    let (addr, host) = parse_http_endpoint(&cfg.endpoint)?;
    let uri = build_canonical_uri(&cfg.bucket, key)?;
    let signed = sign_s3_request(cfg, "GET", &host, &uri, &[], epoch_secs())?;

    let mut stream = connect_http(&addr)?;
    let head = format!(
        "GET {uri} HTTP/1.1\r\n\
         Host: {}\r\n\
         x-amz-date: {}\r\n\
         x-amz-content-sha256: {}\r\n\
         Authorization: {}\r\n\
         Connection: close\r\n\r\n",
        signed.host, signed.amz_date, signed.payload_hash, signed.authorization
    );
    stream.write_all(head.as_bytes())?;
    stream.flush()?;

    let (status, resp_body) = read_http_response(stream)?;
    if !(200..300).contains(&status) {
        return Err(map_http_error("GET", status, &resp_body));
    }
    Ok(resp_body)
}

pub fn backup_to_s3(
    s3: &S3Config,
    key: &str,
    items_by_core: &[(u16, Vec<SnapshotItem>)],
    cfg: &BackupChunkConfig,
) -> Result<BackupSummary> {
    let (archive, summary) = build_archive_for_cores(items_by_core, cfg)?;
    put_object(s3, key, &archive)?;
    Ok(summary)
}

pub fn restore_from_s3(
    s3: &S3Config,
    key: &str,
    ns_filter: Option<NsId>,
) -> Result<Vec<SnapshotItem>> {
    let archive = get_object(s3, key)?;
    decode_archive_items(&archive, ns_filter)
}

fn connect_http(addr: &str) -> Result<TcpStream> {
    let stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(stream)
}

fn parse_http_endpoint(endpoint: &str) -> Result<(String, String)> {
    let rest = endpoint.strip_prefix("http://").ok_or_else(|| {
        MetatronError::InvalidArgument(format!(
            "s3 endpoint must start with http://, got '{endpoint}'"
        ))
    })?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b == b'/' || b == b'?' || b == b'#' || b.is_ascii_whitespace())
    {
        return Err(MetatronError::InvalidArgument(format!(
            "invalid s3 endpoint authority: '{endpoint}'"
        )));
    }

    if let Some(bracket_end) = authority.find(']') {
        if !authority.starts_with('[') || bracket_end <= 1 {
            return Err(MetatronError::InvalidArgument(format!(
                "invalid IPv6 s3 endpoint: '{endpoint}'"
            )));
        }
        let after = &authority[bracket_end + 1..];
        if after.is_empty() {
            return Ok((format!("{authority}:80"), authority.to_string()));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(MetatronError::InvalidArgument(format!(
                "invalid IPv6 s3 endpoint port: '{endpoint}'"
            )));
        };
        let port: u16 = port_str.parse().map_err(|_| {
            MetatronError::InvalidArgument(format!("invalid s3 endpoint port: '{endpoint}'"))
        })?;
        if port == 0 {
            return Err(MetatronError::InvalidArgument(format!(
                "s3 endpoint port must be > 0: '{endpoint}'"
            )));
        }
        return Ok((authority.to_string(), authority.to_string()));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err(MetatronError::InvalidArgument(format!(
                "invalid s3 endpoint host: '{endpoint}'"
            )));
        }
        let port: u16 = port_str.parse().map_err(|_| {
            MetatronError::InvalidArgument(format!("invalid s3 endpoint port: '{endpoint}'"))
        })?;
        if port == 0 {
            return Err(MetatronError::InvalidArgument(format!(
                "s3 endpoint port must be > 0: '{endpoint}'"
            )));
        }
        Ok((authority.to_string(), authority.to_string()))
    } else {
        Ok((format!("{authority}:80"), authority.to_string()))
    }
}

fn build_canonical_uri(bucket: &str, key: &str) -> Result<String> {
    let trimmed = key.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(MetatronError::InvalidArgument(format!(
            "invalid s3 object key: '{key}'"
        )));
    }
    let mut uri = String::with_capacity(2 + bucket.len() + trimmed.len());
    uri.push('/');
    uri_encode_into(&mut uri, bucket, false);
    uri.push('/');
    uri_encode_into(&mut uri, trimmed, true);
    Ok(uri)
}

fn uri_encode_into(out: &mut String, input: &str, allow_slash: bool) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (allow_slash && b == b'/');
        if keep {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
}

fn read_http_response(stream: TcpStream) -> Result<(u16, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line)?;
    if n == 0 || status_line.len() > MAX_HEADER_BYTES {
        return Err(MetatronError::Protocol(
            "empty or oversized HTTP status line from s3 endpoint".into(),
        ));
    }

    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status_str = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(MetatronError::Protocol(format!(
            "unsupported HTTP response version: '{version}'"
        )));
    }
    let status: u16 = status_str.parse().map_err(|_| {
        MetatronError::Protocol(format!("invalid HTTP status code: '{status_str}'"))
    })?;

    let mut header_bytes = status_line.len();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            return Err(MetatronError::Protocol(
                "unexpected EOF while reading HTTP response headers".into(),
            ));
        }
        header_bytes += read;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(MetatronError::Protocol(
                "HTTP response headers exceed limit".into(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let val = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let len: usize = val.parse().map_err(|_| {
                    MetatronError::Protocol(format!("invalid Content-Length header: '{val}'"))
                })?;
                if len > MAX_OBJECT_BYTES {
                    return Err(MetatronError::Protocol(format!(
                        "s3 response body ({len} bytes) exceeds limit ({MAX_OBJECT_BYTES})"
                    )));
                }
                content_length = Some(len);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let body = if chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_OBJECT_BYTES as u64) + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_OBJECT_BYTES {
            return Err(MetatronError::Protocol(format!(
                "s3 response body exceeds limit ({MAX_OBJECT_BYTES})"
            )));
        }
        buf
    };

    Ok((status, body))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Err(MetatronError::Protocol(
                "unexpected EOF in chunked HTTP response".into(),
            ));
        }
        let size_hex = line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            MetatronError::Protocol(format!("invalid HTTP chunk size: '{size_hex}'"))
        })?;
        if size == 0 {
            break;
        }
        if body.len().saturating_add(size) > MAX_OBJECT_BYTES {
            return Err(MetatronError::Protocol(format!(
                "chunked s3 response body exceeds limit ({MAX_OBJECT_BYTES})"
            )));
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader.read_exact(&mut body[start..])?;

        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if crlf != *b"\r\n" {
            return Err(MetatronError::Protocol(
                "malformed chunk terminator in HTTP response".into(),
            ));
        }
    }
    Ok(body)
}

fn map_http_error(op: &str, status: u16, body: &[u8]) -> MetatronError {
    let detail = String::from_utf8_lossy(&body[..body.len().min(256)]);
    let msg = format!("s3 {op} failed with HTTP {status}: {detail}");
    match status {
        401 => MetatronError::AuthFailed(msg),
        403 => MetatronError::PermissionDenied(msg),
        404 => MetatronError::NotFound(msg),
        _ => MetatronError::Protocol(msg),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, data);
    hex_lower(d.as_ref())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> hmac::Tag {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, msg)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn format_amz_timestamps(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}
