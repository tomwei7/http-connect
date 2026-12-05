use crate::client::config::InboundConfig;
use crate::client::inbound::{AcceptedInbound, check_self_loop};
use crate::error::Result;
use crate::target::normalize_socket_addr;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::mem::size_of;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use tokio::net::TcpListener;

const IP_TRANSPARENT: libc::c_int = 19;
const IPV6_TRANSPARENT: libc::c_int = 75;

/// Linux Netfilter `TPROXY` TCP inbound listener.
///
/// Sets `IP_TRANSPARENT` (and `IPV6_TRANSPARENT` for IPv6) on the listening socket so the
/// kernel delivers non-local destination packets directly; `stream.local_addr()` yields the
/// true original destination without NAT/conntrack lookup.
pub struct TproxyListener {
    listener: TcpListener,
    local_addr: SocketAddr,
}

impl TproxyListener {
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

        enable_transparent_socket(&socket, cfg.listen.is_ipv6(), cfg.ipv6_only)?;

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
        // Under TPROXY, the accepted socket's local address IS the original destination.
        let orig_dst = normalize_socket_addr(stream.local_addr()?);
        check_self_loop(orig_dst, self.local_addr)?;
        Ok(AcceptedInbound {
            stream,
            peer_addr,
            orig_dst,
        })
    }
}

/// Enables `IP_TRANSPARENT` and (for IPv6) `IPV6_TRANSPARENT` on a socket.
/// Requires `CAP_NET_ADMIN` or `CAP_NET_RAW`.
pub fn enable_transparent_socket(
    socket: &Socket,
    is_ipv6: bool,
    ipv6_only: bool,
) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let enable: libc::c_int = 1;

    if is_ipv6 {
        set_sockopt_int(fd, libc::SOL_IPV6, IPV6_TRANSPARENT, enable)?;
        if !ipv6_only {
            // Dual-stack IPv6 sockets accepting IPv4 TPROXY traffic also need IP_TRANSPARENT.
            set_sockopt_int(fd, libc::SOL_IP, IP_TRANSPARENT, enable)?;
        }
    } else {
        set_sockopt_int(fd, libc::SOL_IP, IP_TRANSPARENT, enable)?;
    }
    Ok(())
}

fn set_sockopt_int(
    fd: libc::c_int,
    level: libc::c_int,
    optname: libc::c_int,
    val: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `val` is a valid stack `c_int` whose size matches `size_of::<libc::c_int>()`.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&val as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
