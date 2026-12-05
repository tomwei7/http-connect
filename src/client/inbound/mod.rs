pub mod redirect;
pub mod tproxy;

use crate::client::config::{InboundConfig, InboundMode};
use crate::error::{Error, Result};
use std::net::SocketAddr;
use tokio::net::TcpStream;

/// A transparent-proxied TCP connection accepted by either `REDIRECT` or `TPROXY`.
#[derive(Debug)]
pub struct AcceptedInbound {
    pub stream: TcpStream,
    pub peer_addr: SocketAddr,
    pub orig_dst: SocketAddr,
}

/// Unified Linux transparent proxy inbound listener.
pub enum InboundListener {
    Redirect(redirect::RedirectListener),
    Tproxy(tproxy::TproxyListener),
}

impl InboundListener {
    pub fn bind(cfg: &InboundConfig) -> Result<Self> {
        match cfg.mode {
            InboundMode::Redirect => Ok(Self::Redirect(redirect::RedirectListener::bind(cfg)?)),
            InboundMode::Tproxy => Ok(Self::Tproxy(tproxy::TproxyListener::bind(cfg)?)),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        match self {
            Self::Redirect(l) => l.local_addr(),
            Self::Tproxy(l) => l.local_addr(),
        }
    }

    pub fn mode(&self) -> InboundMode {
        match self {
            Self::Redirect(_) => InboundMode::Redirect,
            Self::Tproxy(_) => InboundMode::Tproxy,
        }
    }

    pub async fn accept(&self) -> Result<AcceptedInbound> {
        match self {
            Self::Redirect(l) => l.accept().await,
            Self::Tproxy(l) => l.accept().await,
        }
    }
}

/// Rejects connections whose original destination points back to our own listener
/// to prevent infinite transparent-proxy loops.
pub fn check_self_loop(orig_dst: SocketAddr, listen_addr: SocketAddr) -> Result<()> {
    if orig_dst.port() == listen_addr.port() {
        let same_ip = orig_dst.ip() == listen_addr.ip();
        let unspecified_to_loopback =
            listen_addr.ip().is_unspecified() && orig_dst.ip().is_loopback();
        if same_ip || unspecified_to_loopback {
            return Err(Error::LoopDetected(orig_dst));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_detection_catches_self_target() {
        let listen: SocketAddr = "0.0.0.0:12345".parse().unwrap();
        assert!(check_self_loop("127.0.0.1:12345".parse().unwrap(), listen).is_err());
        assert!(check_self_loop("0.0.0.0:12345".parse().unwrap(), listen).is_err());
        assert!(check_self_loop("93.184.216.34:12345".parse().unwrap(), listen).is_ok());
        assert!(check_self_loop("127.0.0.1:80".parse().unwrap(), listen).is_ok());

        let specific: SocketAddr = "10.0.0.1:12345".parse().unwrap();
        assert!(check_self_loop("10.0.0.1:12345".parse().unwrap(), specific).is_err());
        assert!(check_self_loop("10.0.0.2:12345".parse().unwrap(), specific).is_ok());
    }
}
