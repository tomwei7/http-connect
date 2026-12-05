use crate::client::config::InboundConfig;
use crate::client::inbound::{AcceptedInbound, check_self_loop};
use crate::error::{Error, Result};
use crate::target::normalize_socket_addr;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use tokio::net::{TcpListener, TcpStream};

const SO_ORIGINAL_DST: libc::c_int = 80;
const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

/// Linux Netfilter `REDIRECT` TCP inbound listener.
///
/// Retrieves the pre-NAT destination via `SO_ORIGINAL_DST` (IPv4) or
/// `IP6T_SO_ORIGINAL_DST` (IPv6), handling dual-stack IPv4-mapped IPv6 sockets.
pub struct RedirectListener {
    listener: TcpListener,
    local_addr: SocketAddr,
}

impl RedirectListener {
    pub fn bind(cfg: &InboundConfig) -> Result<Self> {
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
        let local_addr = std_listener.local_addr()?;
        let listener = TcpListener::from_std(std_listener)?;

        Ok(Self {
            listener,
            local_addr,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept(&self) -> Result<AcceptedInbound> {
        let (stream, peer_addr) = self.listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let peer_addr = normalize_socket_addr(peer_addr);
        let orig_dst = get_original_dst(&stream)?;
        check_self_loop(orig_dst, self.local_addr)?;
        Ok(AcceptedInbound {
            stream,
            peer_addr,
            orig_dst,
        })
    }
}

/// Queries the Linux kernel conntrack table for the original pre-REDIRECT destination.
pub fn get_original_dst(stream: &TcpStream) -> Result<SocketAddr> {
    let local = stream.local_addr()?;
    let fd = stream.as_raw_fd();

    match local {
        SocketAddr::V4(_) => getsockopt_original_dst_v4(fd).map_err(Error::Io),
        SocketAddr::V6(v6) => {
            if v6.ip().to_ipv4_mapped().is_some() {
                // On dual-stack [::] listeners, IPv4 connections require SOL_IP + SO_ORIGINAL_DST.
                getsockopt_original_dst_v4(fd)
                    .or_else(|_| getsockopt_original_dst_v6(fd))
                    .map(normalize_socket_addr)
                    .map_err(Error::Io)
            } else {
                getsockopt_original_dst_v6(fd)
                    .map(normalize_socket_addr)
                    .map_err(Error::Io)
            }
        }
    }
}

fn getsockopt_original_dst_v4(fd: libc::c_int) -> io::Result<SocketAddr> {
    // SAFETY: `sockaddr_in` is POD and initialized to zeroes; kernel writes at most `len` bytes.
    unsafe {
        let mut addr: libc::sockaddr_in = zeroed();
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let ret = libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut len,
        );
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        let port = u16::from_be(addr.sin_port);
        Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    }
}

fn getsockopt_original_dst_v6(fd: libc::c_int) -> io::Result<SocketAddr> {
    // SAFETY: `sockaddr_in6` is POD and initialized to zeroes; kernel writes at most `len` bytes.
    unsafe {
        let mut addr: libc::sockaddr_in6 = zeroed();
        let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let ret = libc::getsockopt(
            fd,
            libc::SOL_IPV6,
            IP6T_SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in6).cast(),
            &mut len,
        );
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
        let port = u16::from_be(addr.sin6_port);
        Ok(SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            addr.sin6_flowinfo,
            addr.sin6_scope_id,
        )))
    }
}

/// Fallback helper that returns `stream.local_addr()` if `SO_ORIGINAL_DST` is unavailable
/// (only intended for non-NAT direct-connection tests).
pub fn get_original_dst_or_local(stream: &TcpStream) -> Result<SocketAddr> {
    match get_original_dst(stream) {
        Ok(addr) => Ok(addr),
        Err(_) => Ok(normalize_socket_addr(stream.local_addr()?)),
    }
}

#[allow(dead_code)]
fn _assert_ip_addr(_: IpAddr) {}
