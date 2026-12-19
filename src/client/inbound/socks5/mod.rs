//! SOCKS5 TCP CONNECT inbound. Only the upstream configuration supplies HTTP credentials.
mod auth;
mod protocol;

use crate::audit::AuditEvent;
use crate::client::ClientFlow;
use crate::client::config::Socks5Config;
use crate::error::Error;
use crate::metrics::ResultLabels;
use crate::target::TargetAddr;
use protocol::{Reply, reply};
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Clone, Copy)]
enum Reject {
    ClientDenied,
    NoMethod,
    AuthFailed,
    InvalidRequest,
    UnsupportedCommand,
    UnsupportedAddress,
    Timeout,
    Io,
}

impl From<std::io::Error> for Reject {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

impl Reject {
    fn reason(self) -> &'static str {
        match self {
            Self::ClientDenied => "client_denied",
            Self::NoMethod => "no_acceptable_method",
            Self::AuthFailed => "auth_failed",
            Self::InvalidRequest => "invalid_request",
            Self::UnsupportedCommand => "unsupported_command",
            Self::UnsupportedAddress => "unsupported_address",
            Self::Timeout => "timeout",
            Self::Io => "io_error",
        }
    }
}

async fn handshake(stream: &mut TcpStream, cfg: &Socks5Config) -> Result<TargetAddr, Reject> {
    auth::negotiate(stream, cfg.auth.as_ref()).await?;
    let result = protocol::request(stream).await;
    if let Err(reason) = result {
        let code = match reason {
            Reject::UnsupportedCommand => Reply::UnsupportedCommand,
            Reject::UnsupportedAddress => Reply::UnsupportedAddress,
            Reject::Io => return result,
            _ => Reply::Failure,
        };
        let _ = reply(stream, code).await;
    }
    result
}

pub(in crate::client) async fn serve(mut stream: TcpStream, mut flow: ClientFlow) {
    let started = Instant::now();
    let cfg = flow.inbound.socks5.take().unwrap_or_default();
    let result = if cfg.permits(flow.peer_addr) {
        tokio::select! {
            _ = flow.cancel.cancelled() => return,
            result = timeout(cfg.handshake_timeout, handshake(&mut stream, &cfg)) =>
                result.unwrap_or(Err(Reject::Timeout)),
        }
    } else {
        Err(Reject::ClientDenied)
    };
    drop(cfg);
    flow.metrics
        .socks5_handshakes
        .get_or_create(&ResultLabels {
            result: result
                .as_ref()
                .err()
                .map_or("success", |e| e.reason())
                .into(),
        })
        .inc();
    let target = match result {
        Ok(target) => target,
        Err(reason) => {
            let mut event = AuditEvent::new("client", "connection_rejected", "rejected");
            event.inbound = Some(flow.inbound.name.clone());
            event.mode = Some("socks5".into());
            event.client_addr = Some(flow.peer_addr.to_string());
            event.duration_ms = Some(started.elapsed().as_millis() as u64);
            event.reason = Some(reason.reason());
            flow.audit.record(event);
            return;
        }
    };

    let result = tokio::select! {
        _ = flow.cancel.cancelled() => return,
        // A TCP reset cancels a pending CONNECT. A write half-close still allows replies.
        _ = stream.ready(tokio::io::Interest::ERROR) => return,
        result = flow.connect(&target, started) => result,
    };
    let connected = match result {
        Ok(tunnel) => tunnel,
        Err(error) => {
            // A failed connection to a proxy says nothing about the target's reachability.
            let code = match error {
                Error::ConnectRejected { status: 403, .. } | Error::AclDenied(_) => Reply::Denied,
                _ => Reply::Failure,
            };
            let _ = reply(&mut stream, code).await;
            return;
        }
    };
    flow.relay(
        async move {
            reply(&mut stream, Reply::Success).await?;
            Ok(stream)
        },
        target,
        connected,
        started,
    )
    .await;
}
