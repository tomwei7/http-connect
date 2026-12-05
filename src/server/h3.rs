use crate::error::Error;
use crate::protocol::h3::server_stream_to_tunnel;
use crate::relay::{RelayStats, relay_bidirectional};
use crate::server::h1::{ServerContext, ServerTunnelOutcome, TunnelCloseReason};
use crate::server::h2::ServerStreamHooks;
use crate::target::TargetAddr;
use bytes::Bytes;
use http::header::{PROXY_AUTHENTICATE, PROXY_AUTHORIZATION};
use http::{Method, Response, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;
use tokio_util::sync::CancellationToken;

/// Handles a multiplexed HTTP/3 (QUIC / TLS 1.3) connection on `hc-server`.
pub async fn handle_h3_connection(
    quinn_conn: quinn::Connection,
    peer_addr: SocketAddr,
    ctx: Arc<ServerContext>,
    hooks: Arc<dyn ServerStreamHooks>,
    cancel: CancellationToken,
) {
    let h3_conn = h3_quinn::Connection::new(quinn_conn);
    let init_res =
        tokio::time::timeout(ctx.handshake_timeout, h3::server::Connection::new(h3_conn)).await;

    let mut server_conn: h3::server::Connection<h3_quinn::Connection, Bytes> = match init_res {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            tracing::debug!(peer = %peer_addr, error = %e, "H3 server init failed");
            return;
        }
        Err(_) => {
            tracing::debug!(peer = %peer_addr, "H3 server init timed out");
            return;
        }
    };

    loop {
        let next = tokio::select! {
            _ = cancel.cancelled() => {
                let _ = server_conn.shutdown(0).await;
                break;
            }
            res = server_conn.accept() => res,
        };

        match next {
            Ok(Some(resolver)) => {
                let ctx = ctx.clone();
                let hooks = hooks.clone();
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    match tokio::time::timeout(ctx.handshake_timeout, resolver.resolve_request())
                        .await
                    {
                        Ok(Ok((req, stream))) => {
                            handle_h3_stream(req, stream, peer_addr, ctx, hooks, cancel).await;
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(peer = %peer_addr, error = %e, "H3 resolve_request error");
                        }
                        Err(_) => {
                            tracing::debug!(peer = %peer_addr, "H3 resolve_request timed out");
                        }
                    }
                });
            }
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(peer = %peer_addr, error = %e, "H3 accept error");
                break;
            }
        }
    }
}

async fn handle_h3_stream(
    req: http::Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    peer_addr: SocketAddr,
    ctx: Arc<ServerContext>,
    hooks: Arc<dyn ServerStreamHooks>,
    cancel: CancellationToken,
) {
    let total_start = Instant::now();
    let protocol_label = "http3";

    if req.method() != Method::CONNECT {
        send_h3_error(&mut stream, StatusCode::METHOD_NOT_ALLOWED, None).await;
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
            send_h3_error(
                &mut stream,
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                Some(&realm),
            )
            .await;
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
            send_h3_error(&mut stream, StatusCode::BAD_REQUEST, None).await;
            let outcome = ServerTunnelOutcome {
                target: None,
                username,
                status_code: 400,
                connect_ms: 0,
                stats: RelayStats::default(),
                close_reason: TunnelCloseReason::Rejected,
                error: Some("missing :authority in H3 CONNECT request".into()),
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
            send_h3_error(&mut stream, StatusCode::BAD_REQUEST, None).await;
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
            send_h3_error(&mut stream, status, None).await;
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
    if let Err(e) = stream.send_response(resp).await {
        let outcome = ServerTunnelOutcome {
            target: Some(target),
            username,
            status_code: 502,
            connect_ms,
            stats: RelayStats::default(),
            close_reason: TunnelCloseReason::Error,
            error: Some(format!("failed to send H3 200 response: {e}")),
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

    let h3_tunnel = server_stream_to_tunnel(stream);
    let (conn_id, counters, conn_cancel) = hooks.on_established(
        peer_addr,
        protocol_label,
        &target,
        username.as_deref(),
        &cancel,
    );

    let relay_res = relay_bidirectional(
        h3_tunnel,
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

async fn send_h3_error(
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    status: StatusCode,
    proxy_authenticate: Option<&str>,
) {
    let mut builder = Response::builder().status(status);
    if let Some(val) = proxy_authenticate {
        builder = builder.header(PROXY_AUTHENTICATE, val);
    }
    if let Ok(resp) = builder.body(()) {
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
    }
}
