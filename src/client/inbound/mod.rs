pub(super) mod http_proxy;
pub mod redirect;
pub(super) mod socks5;
pub mod tproxy;

use crate::client::config::{InboundConfig, InboundMode};
use crate::error::{Error, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};

/// A transparent-proxied TCP connection accepted by either `REDIRECT` or `TPROXY`.
#[derive(Debug)]
pub struct AcceptedInbound {
    pub stream: TcpStream,
    pub peer_addr: SocketAddr,
    pub orig_dst: SocketAddr,
}

pub(super) enum InboundConnection {
    Transparent(AcceptedInbound),
    Proxy(TcpStream, SocketAddr),
}

fn bind_tcp_listener(cfg: &InboundConfig) -> Result<TcpListener> {
    let domain = match cfg.listen {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if cfg.reuse_port {
        socket.set_reuse_port(true)?;
    }
    if cfg.listen.is_ipv6() {
        socket.set_only_v6(cfg.ipv6_only)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&cfg.listen.into())?;
    socket.listen(1024)?;

    let std_listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// Client TCP listener.
pub enum InboundListener {
    Http(TcpListener, SocketAddr),
    Socks5(TcpListener, SocketAddr),
    Redirect(redirect::RedirectListener),
    Tproxy(tproxy::TproxyListener),
}

impl InboundListener {
    pub fn bind(cfg: &InboundConfig) -> Result<Self> {
        match cfg.mode {
            InboundMode::Http | InboundMode::Socks5 => {
                let listener = bind_tcp_listener(cfg)?;
                let addr = listener.local_addr()?;
                Ok(if cfg.mode == InboundMode::Http {
                    Self::Http(listener, addr)
                } else {
                    Self::Socks5(listener, addr)
                })
            }
            InboundMode::Redirect => Ok(Self::Redirect(redirect::RedirectListener::bind(cfg)?)),
            InboundMode::Tproxy => Ok(Self::Tproxy(tproxy::TproxyListener::bind(cfg)?)),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        match self {
            Self::Http(_, addr) | Self::Socks5(_, addr) => *addr,
            Self::Redirect(l) => l.local_addr(),
            Self::Tproxy(l) => l.local_addr(),
        }
    }

    pub fn mode(&self) -> InboundMode {
        match self {
            Self::Http(..) => InboundMode::Http,
            Self::Socks5(..) => InboundMode::Socks5,
            Self::Redirect(_) => InboundMode::Redirect,
            Self::Tproxy(_) => InboundMode::Tproxy,
        }
    }

    /// Accepts a transparent connection with its kernel-provided destination.
    pub async fn accept(&self) -> Result<AcceptedInbound> {
        match self {
            Self::Redirect(l) => l.accept().await,
            Self::Tproxy(l) => l.accept().await,
            Self::Http(..) | Self::Socks5(..) => Err(Error::Config(
                "Explicit proxies receive destinations from clients".into(),
            )),
        }
    }

    pub(super) async fn accept_connection(&self) -> Result<InboundConnection> {
        match self {
            Self::Http(listener, _) | Self::Socks5(listener, _) => {
                let (stream, peer) = listener.accept().await?;
                Ok(InboundConnection::Proxy(stream, peer))
            }
            _ => self.accept().await.map(InboundConnection::Transparent),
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
