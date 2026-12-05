use std::io;
use std::net::SocketAddr;
use thiserror::Error;

/// Unified error type for `http-connect` (`hc-client` and `hc-server`).
#[derive(Debug, Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("invalid target authority '{0}': {1}")]
    InvalidTarget(String, String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("HTTP/1.x CONNECT error: {0}")]
    Http1(String),

    #[error("HTTP/2 CONNECT error: {0}")]
    Http2(String),

    #[error("HTTP/3 CONNECT error: {0}")]
    Http3(String),

    #[error("upstream proxy rejected CONNECT with status {status}: {reason}")]
    ConnectRejected { status: u16, reason: String },

    #[error("proxy authentication required or failed")]
    AuthFailed,

    #[error("access denied by ACL for target {0}")]
    AclDenied(String),

    #[error("loop detected: original destination {0} targets local listener")]
    LoopDetected(SocketAddr),

    #[error("no healthy upstream available: {0}")]
    NoHealthyUpstream(String),

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("connection terminated by administrator")]
    Terminated,

    #[error("reload error: {0}")]
    Reload(String),

    #[error("reload disabled: {0}")]
    ReloadDisabled(String),

    #[error("iptables error: {0}")]
    Iptables(String),
}

pub type Result<T> = std::result::Result<T, Error>;
