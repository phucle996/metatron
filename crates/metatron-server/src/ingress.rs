use std::fs::File;
use std::io::{BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use metatron_config::TlsConfig;
use metatron_core::{
    FLAG_CHUNK_ABORT, FLAG_CHUNK_END, FLAG_CHUNK_MORE, MTR1_MAX_FRAME_LEN, MetatronError, MtrOp,
    Result,
};
use metatron_wire::{
    ChunkStatus, ChunkStreamState, ErrResp, MtrFrame, MtrHeader, WirePayload, encode_frame_into,
    read_frame,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

use crate::dispatch::{ServerState, SessionState, dispatch_frame};

const ACCEPT_POLL_SLEEP: Duration = Duration::from_millis(10);
const CONN_READ_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_CHUNKED_REASSEMBLY_BYTES: usize = 16 * MTR1_MAX_FRAME_LEN;
const CHUNK_FLAGS_MASK: u32 = FLAG_CHUNK_MORE | FLAG_CHUNK_END | FLAG_CHUNK_ABORT;

pub struct TcpIngressHandle {
    pub local_addr: SocketAddr,
    pub join: JoinHandle<()>,
}

pub fn spawn_tcp_ingress(
    state: Arc<ServerState>,
    stop_flag: Arc<AtomicBool>,
) -> Result<TcpIngressHandle> {
    let tls_cfg = match state.config.tls {
        Some(ref cfg) => Some(build_tls_config(cfg)?),
        None => None,
    };

    let listener = bind_tcp_reuseport(&state.config.listen_addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    let join = thread::Builder::new()
        .name(String::from("metatron-tcp-ingress"))
        .spawn(move || {
            let mut conn_joins: Vec<JoinHandle<()>> = Vec::new();
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(CONN_READ_TIMEOUT));
                        let conn_state = Arc::clone(&state);
                        let conn_stop = Arc::clone(&stop_flag);
                        let conn_tls = tls_cfg.clone();

                        conn_joins.retain(|h| !h.is_finished());
                        if let Ok(h) = thread::Builder::new()
                            .name(String::from("metatron-conn"))
                            .spawn(move || match conn_tls {
                                Some(cfg) => {
                                    if let Ok(tls_conn) = ServerConnection::new(cfg) {
                                        let tls_stream = StreamOwned::new(tls_conn, stream);
                                        serve_connection(tls_stream, conn_state, conn_stop);
                                    }
                                }
                                None => serve_connection(stream, conn_state, conn_stop),
                            })
                        {
                            conn_joins.push(h);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL_SLEEP);
                    }
                    Err(_) => {
                        thread::sleep(ACCEPT_POLL_SLEEP);
                    }
                }
            }
            for h in conn_joins {
                let _ = h.join();
            }
        })?;

    Ok(TcpIngressHandle { local_addr, join })
}

fn serve_connection<S: Read + Write>(
    mut stream: S,
    state: Arc<ServerState>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut session = SessionState::default();
    let mut chunk_state = ChunkStreamState::new();
    let mut chunk_header: Option<MtrHeader> = None;
    let mut chunk_buf: Vec<u8> = Vec::new();
    let mut write_buf: Vec<u8> = Vec::with_capacity(4096);

    while !stop_flag.load(Ordering::Acquire) {
        let frame = match read_frame(&mut stream) {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(MetatronError::Io(ref e))
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                continue;
            }
            Err(err) => {
                let _ = send_error_frame(&mut stream, &mut write_buf, 0, 0, &err);
                break;
            }
        };

        if frame.payload.len() > MTR1_MAX_FRAME_LEN {
            let err = MetatronError::Protocol(format!(
                "frame payload {} exceeds max {MTR1_MAX_FRAME_LEN}",
                frame.payload.len()
            ));
            let _ = send_error_frame(
                &mut stream,
                &mut write_buf,
                frame.header.req_id,
                frame.header.ns_id,
                &err,
            );
            break;
        }

        let status = match chunk_state.advance(&frame.header) {
            Ok(s) => s,
            Err(err) => {
                chunk_state.reset();
                chunk_header = None;
                chunk_buf.clear();
                let _ = send_error_frame(
                    &mut stream,
                    &mut write_buf,
                    frame.header.req_id,
                    frame.header.ns_id,
                    &err,
                );
                continue;
            }
        };

        let ready_frame = match status {
            ChunkStatus::Single => {
                chunk_state.reset();
                frame
            }
            ChunkStatus::More => {
                if let Some(first) = chunk_header {
                    if first.req_id != frame.header.req_id
                        || first.opcode != frame.header.opcode
                        || first.ns_id != frame.header.ns_id
                    {
                        chunk_state.reset();
                        chunk_header = None;
                        chunk_buf.clear();
                        let err = MetatronError::Protocol(
                            "mismatched header fields inside chunked stream".into(),
                        );
                        let _ = send_error_frame(
                            &mut stream,
                            &mut write_buf,
                            frame.header.req_id,
                            frame.header.ns_id,
                            &err,
                        );
                        continue;
                    }
                } else {
                    chunk_header = Some(frame.header);
                }

                if chunk_buf.len().saturating_add(frame.payload.len())
                    > MAX_CHUNKED_REASSEMBLY_BYTES
                {
                    chunk_state.reset();
                    chunk_header = None;
                    chunk_buf.clear();
                    let err = MetatronError::Protocol("chunked stream exceeds max size".into());
                    let _ = send_error_frame(
                        &mut stream,
                        &mut write_buf,
                        frame.header.req_id,
                        frame.header.ns_id,
                        &err,
                    );
                    continue;
                }
                chunk_buf.extend_from_slice(&frame.payload);
                continue;
            }
            ChunkStatus::End => {
                let mut hdr = chunk_header.take().unwrap_or(frame.header);
                if hdr.req_id != frame.header.req_id
                    || hdr.opcode != frame.header.opcode
                    || hdr.ns_id != frame.header.ns_id
                {
                    chunk_state.reset();
                    chunk_buf.clear();
                    let err = MetatronError::Protocol(
                        "mismatched header fields on chunk end frame".into(),
                    );
                    let _ = send_error_frame(
                        &mut stream,
                        &mut write_buf,
                        frame.header.req_id,
                        frame.header.ns_id,
                        &err,
                    );
                    continue;
                }
                if chunk_buf.len().saturating_add(frame.payload.len())
                    > MAX_CHUNKED_REASSEMBLY_BYTES
                {
                    chunk_state.reset();
                    chunk_buf.clear();
                    let err = MetatronError::Protocol("chunked stream exceeds max size".into());
                    let _ =
                        send_error_frame(&mut stream, &mut write_buf, hdr.req_id, hdr.ns_id, &err);
                    continue;
                }
                chunk_buf.extend_from_slice(&frame.payload);
                let payload = std::mem::take(&mut chunk_buf);
                chunk_state.reset();
                hdr.flags &= !CHUNK_FLAGS_MASK;
                hdr.chunk_seq = 0;
                hdr.payload_len = payload.len() as u32;
                MtrFrame {
                    header: hdr,
                    payload,
                }
            }
            ChunkStatus::Aborted => {
                let hdr = chunk_header.take().unwrap_or(frame.header);
                chunk_buf.clear();
                chunk_state.reset();
                let err = MetatronError::Protocol("chunked stream aborted by client".into());
                let _ = send_error_frame(&mut stream, &mut write_buf, hdr.req_id, hdr.ns_id, &err);
                continue;
            }
        };

        let responses = dispatch_frame(&state, &mut session, ready_frame);
        if write_frames(&mut stream, &mut write_buf, &responses).is_err() {
            break;
        }
    }
}

fn send_error_frame<W: Write>(
    writer: &mut W,
    buf: &mut Vec<u8>,
    req_id: u32,
    ns_id: u32,
    err: &MetatronError,
) -> Result<()> {
    let payload = ErrResp::from_error(err).encode()?;
    let frame = MtrFrame::new(MtrOp::Err, 0, req_id, ns_id, payload);
    write_frames(writer, buf, &[frame])
}

fn write_frames<W: Write>(writer: &mut W, buf: &mut Vec<u8>, frames: &[MtrFrame]) -> Result<()> {
    for frame in frames {
        buf.clear();
        encode_frame_into(frame, buf)?;
        writer.write_all(buf)?;
    }
    writer.flush()?;
    Ok(())
}

fn build_tls_config(cfg: &TlsConfig) -> Result<Arc<ServerConfig>> {
    let cert_file = File::open(&cfg.cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| MetatronError::InvalidArgument(format!("failed to read tls cert: {e}")))?;
    if certs.is_empty() {
        return Err(MetatronError::InvalidArgument(
            "tls.cert_path contains no certificates".into(),
        ));
    }

    let key_file = File::open(&cfg.key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| MetatronError::InvalidArgument(format!("failed to read tls key: {e}")))?
        .ok_or_else(|| {
            MetatronError::InvalidArgument("tls.key_path contains no private key".into())
        })?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = if cfg.require_client_cert {
        let ca_path = cfg.ca_cert_path.as_ref().ok_or_else(|| {
            MetatronError::InvalidArgument("tls.ca_cert_path required for client auth".into())
        })?;
        let ca_file = File::open(ca_path)?;
        let mut ca_reader = BufReader::new(ca_file);
        let mut roots = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut ca_reader) {
            let der = cert.map_err(|e| {
                MetatronError::InvalidArgument(format!("failed to read ca cert: {e}"))
            })?;
            roots
                .add(der)
                .map_err(|e| MetatronError::InvalidArgument(format!("invalid ca cert: {e}")))?;
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|e| {
                    MetatronError::InvalidArgument(format!("invalid client verifier: {e}"))
                })?;
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| MetatronError::InvalidArgument(format!("tls protocol error: {e}")))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| MetatronError::InvalidArgument(format!("tls config error: {e}")))?
    } else {
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| MetatronError::InvalidArgument(format!("tls protocol error: {e}")))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| MetatronError::InvalidArgument(format!("tls config error: {e}")))?
    };

    Ok(Arc::new(server_cfg))
}

fn bind_tcp_reuseport(addr: &str) -> Result<TcpListener> {
    let sock_addr = addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| MetatronError::InvalidArgument(format!("cannot resolve address: {addr}")))?;

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::FromRawFd;

        let domain = match sock_addr {
            SocketAddr::V4(_) => libc::AF_INET,
            SocketAddr::V6(_) => libc::AF_INET6,
        };
        // SAFETY: Standard POSIX socket creation with valid domain and flags.
        let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }

        let one: libc::c_int = 1;
        // SAFETY: fd is a valid open socket; one is a valid c_int pointer of size_of::<c_int>().
        let rc_reuse = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc_reuse != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: Closing valid owned fd on setup failure.
            unsafe { libc::close(fd) };
            return Err(err.into());
        }

        // SAFETY: fd is a valid open socket; SO_REUSEPORT takes a c_int flag on Linux.
        let rc_reuseport = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&one as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc_reuseport != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: Closing valid owned fd on setup failure.
            unsafe { libc::close(fd) };
            return Err(err.into());
        }

        let bind_rc = match sock_addr {
            SocketAddr::V4(v4) => {
                let raw = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: Valid sockaddr_in pointer and exact struct length for AF_INET socket.
                unsafe {
                    libc::bind(
                        fd,
                        (&raw as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                let raw = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                // SAFETY: Valid sockaddr_in6 pointer and exact struct length for AF_INET6 socket.
                unsafe {
                    libc::bind(
                        fd,
                        (&raw as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if bind_rc != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: Closing valid owned fd on bind failure.
            unsafe { libc::close(fd) };
            return Err(err.into());
        }

        // SAFETY: Valid bound TCP socket fd.
        if unsafe { libc::listen(fd, 1024) } != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: Closing valid owned fd on listen failure.
            unsafe { libc::close(fd) };
            return Err(err.into());
        }

        // SAFETY: fd is an exclusively owned, bound, listening TCP socket.
        Ok(unsafe { TcpListener::from_raw_fd(fd) })
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(TcpListener::bind(sock_addr)?)
    }
}
