use crate::client::sniff::PrefixedStream;
use crate::error::{Error, Result};
use crate::relay::{RelayCounters, RelayOptions, RelayStats, relay_bidirectional};
use crate::server::auth::{ProxyAuthorizer, TargetAcl};
use crate::target::TargetAddr;
use crate::transport::socket::{SocketOptions, connect_tcp_addr, resolve_host_port};
use bytes::BytesMut;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;

/// Shared server-side CONNECT dialing & policy context used across H1, H2, and H3 handlers.
#[derive(Clone)]
pub struct ServerContext {
    pub authorizer: Arc<ProxyAuthorizer>,
    pub acl: Arc<TargetAcl>,
    pub outbound_opts: SocketOptions,
    pub relay_opts: RelayOptions,
    /// Timeout applied to client TLS/HTTP/H2/H3 handshake and CONNECT request reading.
    pub handshake_timeout: Duration,
}

impl ServerContext {
    /// Checks ACL before DNS, resolves the target, re-checks ACL on resolved IPs, and dials TCP.
    pub async fn dial_target(&self, target: &TargetAddr) -> Result<TcpStream> {
        self.acl.check_pre_resolve(target)?;
        let addrs =
            resolve_host_port(&target.to_authority(), self.outbound_opts.connect_timeout).await?;
        self.acl.check_resolved_addrs(target, &addrs)?;

        let mut last_err: Option<Error> = None;
        for addr in addrs {
            match connect_tcp_addr(addr, &self.outbound_opts).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| Error::Http1("failed to dial any resolved address".into())))
    }
}

/// Classification of how an established `hc-server` tunnel closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelCloseReason {
    Ok,
    Terminated,
    Timeout,
    Error,
    Rejected,
}

/// Summary returned when an `hc-server` CONNECT request finishes (used by audit/metrics).
#[derive(Debug, Clone)]
pub struct ServerTunnelOutcome {
    pub target: Option<TargetAddr>,
    pub username: Option<String>,
    pub status_code: u16,
    pub connect_ms: u64,
    pub stats: RelayStats,
    pub close_reason: TunnelCloseReason,
    pub error: Option<String>,
}

/// Handles a single HTTP/1.x CONNECT connection over any TCP or TLS stream.
pub async fn handle_http1_connection<S, F>(
    mut stream: S,
    peer_addr: SocketAddr,
    ctx: Arc<ServerContext>,
    on_established: F,
    cancel: CancellationToken,
) -> ServerTunnelOutcome
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: FnOnce(&TargetAddr, Option<&str>, &CancellationToken) -> (RelayCounters, CancellationToken),
{
    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let handshake_deadline = tokio::time::Instant::now() + ctx.handshake_timeout;

    // 1. Parse HTTP/1.x CONNECT request head with handshake timeout (anti-Slowloris).
    let (method, path, proxy_auth_header, header_len) = loop {
        if buf.len() > MAX_REQUEST_HEADER_BYTES {
            let _ =
                write_http1_error(&mut stream, 431, "Request Header Fields Too Large", None).await;
            return ServerTunnelOutcome {
                target: None,
                username: None,
                status_code: 431,
                connect_ms: 0,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Rejected,
                error: Some("request headers exceeded 16 KiB".into()),
            };
        }

        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf) {
            Ok(httparse::Status::Complete(len)) => {
                let method = req.method.unwrap_or("").to_string();
                let path = req.path.unwrap_or("").to_string();
                let mut auth_val = None;
                for h in req.headers.iter() {
                    if h.name.eq_ignore_ascii_case("proxy-authorization") {
                        auth_val = std::str::from_utf8(h.value).ok().map(|s| s.to_string());
                    }
                }
                break (method, path, auth_val, len);
            }
            Ok(httparse::Status::Partial) => {
                let remaining =
                    handshake_deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    let _ = write_http1_error(&mut stream, 408, "Request Timeout", None).await;
                    return ServerTunnelOutcome {
                        target: None,
                        username: None,
                        status_code: 408,
                        connect_ms: 0,
                        stats: RelayStats::default(),
                        close_reason: TunnelCloseReason::Timeout,
                        error: Some("CONNECT request header read timed out".into()),
                    };
                }
                match tokio::time::timeout(remaining, stream.read(&mut tmp)).await {
                    Ok(Ok(0)) => {
                        return ServerTunnelOutcome {
                            target: None,
                            username: None,
                            status_code: 400,
                            connect_ms: 0,
                            stats: RelayStats::default(),
                            close_reason: TunnelCloseReason::Rejected,
                            error: Some("client closed before sending complete request".into()),
                        };
                    }
                    Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                    Ok(Err(e)) => {
                        return ServerTunnelOutcome {
                            target: None,
                            username: None,
                            status_code: 400,
                            connect_ms: 0,
                            stats: RelayStats::default(),
                            close_reason: TunnelCloseReason::Error,
                            error: Some(e.to_string()),
                        };
                    }
                    Err(_) => {
                        let _ = write_http1_error(&mut stream, 408, "Request Timeout", None).await;
                        return ServerTunnelOutcome {
                            target: None,
                            username: None,
                            status_code: 408,
                            connect_ms: 0,
                            stats: RelayStats::default(),
                            close_reason: TunnelCloseReason::Timeout,
                            error: Some("CONNECT request header read timed out".into()),
                        };
                    }
                }
            }
            Err(e) => {
                let _ = write_http1_error(&mut stream, 400, "Bad Request", None).await;
                return ServerTunnelOutcome {
                    target: None,
                    username: None,
                    status_code: 400,
                    connect_ms: 0,
                    stats: RelayStats::default(),
                    close_reason: TunnelCloseReason::Rejected,
                    error: Some(format!("malformed HTTP/1.x request: {e}")),
                };
            }
        }
    };

    // Strip parsed HTTP request headers, preserving any pipelined tunnel bytes!
    let _ = buf.split_to(header_len);

    // 2. Method must be CONNECT.
    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = write_http1_error(&mut stream, 405, "Method Not Allowed", None).await;
        return ServerTunnelOutcome {
            target: None,
            username: None,
            status_code: 405,
            connect_ms: 0,
            stats: RelayStats::default(),
            close_reason: TunnelCloseReason::Rejected,
            error: Some(format!("unsupported method '{method}'")),
        };
    }

    // 3. Authenticate before touching target/DNS.
    let username = match ctx.authorizer.authenticate(proxy_auth_header.as_deref()) {
        Ok(u) => u,
        Err(_) => {
            let extra = format!(
                "Proxy-Authenticate: Basic realm=\"{}\"\r\n",
                ctx.authorizer.realm()
            );
            let _ = write_http1_error(
                &mut stream,
                407,
                "Proxy Authentication Required",
                Some(&extra),
            )
            .await;
            return ServerTunnelOutcome {
                target: None,
                username: None,
                status_code: 407,
                connect_ms: 0,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Rejected,
                error: Some("proxy authentication failed".into()),
            };
        }
    };

    // 4. Parse target authority.
    let target = match TargetAddr::parse_authority(&path) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_http1_error(&mut stream, 400, "Bad Request", None).await;
            return ServerTunnelOutcome {
                target: None,
                username,
                status_code: 400,
                connect_ms: 0,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Rejected,
                error: Some(e.to_string()),
            };
        }
    };

    // 5. ACL check + dial target.
    let dial_start = std::time::Instant::now();
    let remote = match ctx.dial_target(&target).await {
        Ok(s) => s,
        Err(Error::AclDenied(msg)) => {
            let _ = write_http1_error(&mut stream, 403, "Forbidden", None).await;
            return ServerTunnelOutcome {
                target: Some(target),
                username,
                status_code: 403,
                connect_ms: dial_start.elapsed().as_millis() as u64,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Rejected,
                error: Some(msg),
            };
        }
        Err(Error::Timeout(msg)) => {
            let _ = write_http1_error(&mut stream, 504, "Gateway Timeout", None).await;
            return ServerTunnelOutcome {
                target: Some(target),
                username,
                status_code: 504,
                connect_ms: dial_start.elapsed().as_millis() as u64,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Timeout,
                error: Some(msg),
            };
        }
        Err(e) => {
            let _ = write_http1_error(&mut stream, 502, "Bad Gateway", None).await;
            return ServerTunnelOutcome {
                target: Some(target),
                username,
                status_code: 502,
                connect_ms: dial_start.elapsed().as_millis() as u64,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Error,
                error: Some(e.to_string()),
            };
        }
    };
    let connect_ms = dial_start.elapsed().as_millis() as u64;

    // 6. Send 200 Connection Established.
    if let Err(e) = stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
    {
        return ServerTunnelOutcome {
            target: Some(target),
            username,
            status_code: 502,
            connect_ms,
            stats: RelayStats::default(),
            close_reason: TunnelCloseReason::Error,
            error: Some(e.to_string()),
        };
    }
    let _ = stream.flush().await;

    tracing::debug!(peer = %peer_addr, target = %target, "HTTP/1.x CONNECT tunnel established");

    // 7. Bidirectional relay with preserved pipelined bytes.
    // `conn_cancel` is a child token of `cancel`, so no extra watcher task is needed.
    let (counters, conn_cancel) = on_established(&target, username.as_deref(), &cancel);
    let client_stream = PrefixedStream::new(buf, stream);
    let relay_res = relay_bidirectional(
        client_stream,
        remote,
        ctx.relay_opts,
        counters.clone(),
        conn_cancel,
    )
    .await;

    let stats = RelayStats {
        bytes_tx: counters.tx.load(Ordering::Relaxed),
        bytes_rx: counters.rx.load(Ordering::Relaxed),
    };

    match relay_res {
        Ok(final_stats) => ServerTunnelOutcome {
            target: Some(target),
            username,
            status_code: 200,
            connect_ms,
            stats: final_stats,
            close_reason: TunnelCloseReason::Ok,
            error: None,
        },
        Err(Error::Terminated) => ServerTunnelOutcome {
            target: Some(target),
            username,
            status_code: 200,
            connect_ms,
            stats,
            close_reason: TunnelCloseReason::Terminated,
            error: Some("terminated by admin/shutdown".into()),
        },
        Err(Error::Timeout(msg)) => ServerTunnelOutcome {
            target: Some(target),
            username,
            status_code: 200,
            connect_ms,
            stats,
            close_reason: TunnelCloseReason::Timeout,
            error: Some(msg),
        },
        Err(e) => ServerTunnelOutcome {
            target: Some(target),
            username,
            status_code: 200,
            connect_ms,
            stats,
            close_reason: TunnelCloseReason::Error,
            error: Some(e.to_string()),
        },
    }
}

async fn write_http1_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    extra_headers: Option<&str>,
) -> std::io::Result<()> {
    let extra = extra_headers.unwrap_or("");
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}
