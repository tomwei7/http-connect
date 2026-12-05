use crate::error::Error;
use crate::protocol::h2::H2TunnelStream;
use crate::relay::{RelayCounters, RelayStats, relay_bidirectional};
use crate::server::h1::{ServerContext, ServerTunnelOutcome, TunnelCloseReason};
use crate::target::TargetAddr;
use bytes::Bytes;
use http::header::{PROXY_AUTHENTICATE, PROXY_AUTHORIZATION};
use http::{Method, Response, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

/// Callback invoked per established HTTP/1.x, HTTP/2, or HTTP/3 CONNECT stream on `hc-server`.
pub trait ServerStreamHooks: Send + Sync + 'static {
    fn on_established(
        &self,
        peer_addr: SocketAddr,
        protocol: &'static str,
        target: &TargetAddr,
        username: Option<&str>,
        parent_cancel: &CancellationToken,
    ) -> (u64, RelayCounters, CancellationToken);

    fn on_finished(
        &self,
        conn_id: Option<u64>,
        peer_addr: SocketAddr,
        protocol: &'static str,
        outcome: &ServerTunnelOutcome,
        duration_ms: u64,
    );
}

/// No-op hooks useful for lightweight testing.
pub struct NoopServerHooks;

impl ServerStreamHooks for NoopServerHooks {
    fn on_established(
        &self,
        _peer_addr: SocketAddr,
        _protocol: &'static str,
        _target: &TargetAddr,
        _username: Option<&str>,
        parent_cancel: &CancellationToken,
    ) -> (u64, RelayCounters, CancellationToken) {
        (0, RelayCounters::default(), parent_cancel.child_token())
    }

    fn on_finished(
        &self,
        _conn_id: Option<u64>,
        _peer_addr: SocketAddr,
        _protocol: &'static str,
        _outcome: &ServerTunnelOutcome,
        _duration_ms: u64,
    ) {
    }
}

/// Handles a multiplexed HTTP/2 connection (TLS ALPN `h2` or cleartext `h2c`) on `hc-server`.
pub async fn handle_h2_connection<S>(
    io: S,
    peer_addr: SocketAddr,
    protocol_label: &'static str,
    ctx: Arc<ServerContext>,
    hooks: Arc<dyn ServerStreamHooks>,
    cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handshake_res = tokio::time::timeout(
        ctx.handshake_timeout,
        h2::server::Builder::new()
            .max_frame_size(64 * 1024)
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(16 * 1024 * 1024)
            .max_concurrent_streams(256)
            .handshake(io),
    )
    .await;

    let mut conn = match handshake_res {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            tracing::debug!(peer = %peer_addr, error = %e, "H2 server handshake failed");
            return;
        }
        Err(_) => {
            tracing::debug!(peer = %peer_addr, "H2 server handshake timed out");
            return;
        }
    };

    loop {
        let next = tokio::select! {
            _ = cancel.cancelled() => {
                conn.graceful_shutdown();
                break;
            }
            item = conn.accept() => item,
        };

        let Some(res) = next else {
            break;
        };

        let (req, respond) = match res {
            Ok(pair) => pair,
            Err(e) => {
                tracing::debug!(peer = %peer_addr, error = %e, "H2 accept stream error");
                break;
            }
        };

        let ctx = ctx.clone();
        let hooks = hooks.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            handle_h2_stream(req, respond, peer_addr, protocol_label, ctx, hooks, cancel).await;
        });
    }
}

async fn handle_h2_stream(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    peer_addr: SocketAddr,
    protocol_label: &'static str,
    ctx: Arc<ServerContext>,
    hooks: Arc<dyn ServerStreamHooks>,
    cancel: CancellationToken,
) {
    let total_start = Instant::now();

    if req.method() != Method::CONNECT {
        send_h2_error(&mut respond, StatusCode::METHOD_NOT_ALLOWED, None);
        let outcome = ServerTunnelOutcome {
            target: None,
            username: None,
            status_code: 405,
            connect_ms: 0,
            stats: RelayStats::default(),
            close_reason: TunnelCloseReason::Rejected,
            error: Some(format!("unsupported method '{}'", req.method())),
        };
        hooks.on_finished(
            None,
            peer_addr,
            protocol_label,
            &outcome,
            total_start.elapsed().as_millis() as u64,
        );
        return;
    }

    let auth_header = req
        .headers()
        .get(PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let username = match ctx.authorizer.authenticate(auth_header) {
        Ok(u) => u,
        Err(_) => {
            let realm = format!("Basic realm=\"{}\"", ctx.authorizer.realm());
            send_h2_error(
                &mut respond,
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                Some(&realm),
            );
            let outcome = ServerTunnelOutcome {
                target: None,
                username: None,
                status_code: 407,
                connect_ms: 0,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Rejected,
                error: Some("proxy authentication failed".into()),
            };
            hooks.on_finished(
                None,
                peer_addr,
                protocol_label,
                &outcome,
                total_start.elapsed().as_millis() as u64,
            );
            return;
        }
    };

    let authority_str = match req.uri().authority() {
        Some(a) => a.as_str(),
        None => {
            send_h2_error(&mut respond, StatusCode::BAD_REQUEST, None);
            let outcome = ServerTunnelOutcome {
                target: None,
                username,
                status_code: 400,
                connect_ms: 0,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Rejected,
                error: Some("missing :authority in CONNECT request".into()),
            };
            hooks.on_finished(
                None,
                peer_addr,
                protocol_label,
                &outcome,
                total_start.elapsed().as_millis() as u64,
            );
            return;
        }
    };

    let target = match TargetAddr::parse_authority(authority_str) {
        Ok(t) => t,
        Err(e) => {
            send_h2_error(&mut respond, StatusCode::BAD_REQUEST, None);
            let outcome = ServerTunnelOutcome {
                target: None,
                username,
                status_code: 400,
                connect_ms: 0,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Rejected,
                error: Some(e.to_string()),
            };
            hooks.on_finished(
                None,
                peer_addr,
                protocol_label,
                &outcome,
                total_start.elapsed().as_millis() as u64,
            );
            return;
        }
    };

    let dial_start = Instant::now();
    let remote = match ctx.dial_target(&target).await {
        Ok(s) => s,
        Err(e) => {
            let (status, close_reason) = match &e {
                Error::AclDenied(_) => (StatusCode::FORBIDDEN, TunnelCloseReason::Rejected),
                Error::Timeout(_) => (StatusCode::GATEWAY_TIMEOUT, TunnelCloseReason::Timeout),
                _ => (StatusCode::BAD_GATEWAY, TunnelCloseReason::Error),
            };
            send_h2_error(&mut respond, status, None);
            let outcome = ServerTunnelOutcome {
                target: Some(target),
                username,
                status_code: status.as_u16(),
                connect_ms: dial_start.elapsed().as_millis() as u64,
                stats: RelayStats::default(),
                close_reason,
                error: Some(e.to_string()),
            };
            hooks.on_finished(
                None,
                peer_addr,
                protocol_label,
                &outcome,
                total_start.elapsed().as_millis() as u64,
            );
            return;
        }
    };
    let connect_ms = dial_start.elapsed().as_millis() as u64;

    let resp = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .expect("valid 200 response");
    let send_stream = match respond.send_response(resp, false) {
        Ok(s) => s,
        Err(e) => {
            let outcome = ServerTunnelOutcome {
                target: Some(target),
                username,
                status_code: 502,
                connect_ms,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Error,
                error: Some(format!("failed to send H2 200 response: {e}")),
            };
            hooks.on_finished(
                None,
                peer_addr,
                protocol_label,
                &outcome,
                total_start.elapsed().as_millis() as u64,
            );
            return;
        }
    };

    let recv_stream = req.into_body();
    let h2_tunnel = H2TunnelStream::new(recv_stream, send_stream, None);

    let (conn_id, counters, conn_cancel) = hooks.on_established(
        peer_addr,
        protocol_label,
        &target,
        username.as_deref(),
        &cancel,
    );

    let relay_res = relay_bidirectional(
        h2_tunnel,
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

    let outcome = match relay_res {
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
    };
    hooks.on_finished(
        Some(conn_id),
        peer_addr,
        protocol_label,
        &outcome,
        total_start.elapsed().as_millis() as u64,
    );
}

fn send_h2_error(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: StatusCode,
    proxy_authenticate: Option<&str>,
) {
    let mut builder = Response::builder().status(status);
    if let Some(val) = proxy_authenticate {
        builder = builder.header(PROXY_AUTHENTICATE, val);
    }
    if let Ok(resp) = builder.body(()) {
        let _ = respond.send_response(resp, true);
    }
}
