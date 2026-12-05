use crate::error::{Error, Result};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream};

/// Outbound Linux socket tuning options shared by TCP (H1/H2/HTTPS) and UDP (QUIC/H3).
#[derive(Debug, Clone, Default)]
pub struct SocketOptions {
    /// Linux Netfilter `SO_MARK` (fwmark) to prevent transparent-proxy routing loops.
    pub fwmark: Option<u32>,
    /// Bind socket to a specific Linux network device (`SO_BINDTODEVICE`).
    pub interface: Option<String>,
    /// Connection establishment timeout.
    pub connect_timeout: Duration,
    /// Enable TCP keepalive & TCP_NODELAY.
    pub tcp_keepalive: bool,
}

impl SocketOptions {
    pub fn with_timeout(connect_timeout: Duration) -> Self {
        Self {
            connect_timeout,
            tcp_keepalive: true,
            ..Self::default()
        }
    }
}

/// Applies Linux `SO_MARK` (`SOL_SOCKET`, `SO_MARK`) to any TCP or UDP socket.
pub fn set_socket_mark(fd: libc::c_int, mark: u32) -> io::Result<()> {
    // SAFETY: `mark` is a valid `u32` on the stack matching `size_of::<u32>()`.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            size_of::<u32>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Applies Linux `SO_BINDTODEVICE` to any TCP or UDP socket.
pub fn set_bind_device(fd: libc::c_int, iface: &str) -> io::Result<()> {
    let bytes = iface.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name '{iface}'"),
        ));
    }
    let mut name = [0u8; libc::IFNAMSIZ];
    name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: NUL-terminated buffer of length `bytes.len() + 1 <= IFNAMSIZ`.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            (bytes.len() + 1) as libc::socklen_t,
        )
    };
    if ret != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn apply_common_linux_opts(socket: &Socket, opts: &SocketOptions) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    if let Some(mark) = opts.fwmark {
        set_socket_mark(fd, mark)?;
    }
    if let Some(iface) = &opts.interface {
        set_bind_device(fd, iface)?;
    }
    Ok(())
}

/// Connects an outbound TCP stream to a specific `SocketAddr` with `SO_MARK`, `SO_BINDTODEVICE`,
/// keepalive, and timeout.
pub async fn connect_tcp_addr(addr: SocketAddr, opts: &SocketOptions) -> Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    let _ = socket.set_nodelay(true);
    if opts.tcp_keepalive {
        let ka = TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10));
        let _ = socket.set_tcp_keepalive(&ka);
    }
    apply_common_linux_opts(&socket, opts)?;

    // SAFETY: transferring sole ownership of the nonblocking TCP socket fd to Tokio.
    let tokio_sock = unsafe { TcpSocket::from_raw_fd(socket.into_raw_fd()) };
    let connect_fut = tokio_sock.connect(addr);
    let stream = if opts.connect_timeout.is_zero() {
        connect_fut.await?
    } else {
        tokio::time::timeout(opts.connect_timeout, connect_fut)
            .await
            .map_err(|_| Error::Timeout(format!("TCP connect to {addr} timed out")))??
    };
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Resolves `host:port` (or `[ipv6]:port`) and connects an outbound TCP stream trying resolved
/// addresses in order.
pub async fn connect_tcp_host(host_port: &str, opts: &SocketOptions) -> Result<TcpStream> {
    let addrs = resolve_host_port(host_port, opts.connect_timeout).await?;
    let mut last_err: Option<Error> = None;
    for addr in addrs {
        match connect_tcp_addr(addr, opts).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        Error::Io(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no addresses resolved for {host_port}"),
        ))
    }))
}

/// Resolves `host:port` asynchronously with an optional timeout.
pub async fn resolve_host_port(host_port: &str, timeout: Duration) -> Result<Vec<SocketAddr>> {
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let lookup = tokio::net::lookup_host(host_port);
    let iter = if timeout.is_zero() {
        lookup.await?
    } else {
        tokio::time::timeout(timeout, lookup)
            .await
            .map_err(|_| Error::Timeout(format!("DNS lookup for '{host_port}' timed out")))??
    };
    let addrs: Vec<SocketAddr> = iter.collect();
    if addrs.is_empty() {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("DNS lookup returned no addresses for '{host_port}'"),
        )));
    }
    Ok(addrs)
}

const QUIC_UDP_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Creates a bound nonblocking `std::net::UdpSocket` tagged with `SO_MARK` / `SO_BINDTODEVICE`,
/// tuned with larger UDP buffers for high-throughput QUIC/HTTP3 connections.
pub fn bind_udp_for_quic(remote_is_v6: bool, opts: &SocketOptions) -> Result<std::net::UdpSocket> {
    let (domain, bind_addr) = if remote_is_v6 {
        (
            Domain::IPV6,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        )
    } else {
        (
            Domain::IPV4,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        )
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    let _ = socket.set_recv_buffer_size(QUIC_UDP_BUF_BYTES);
    let _ = socket.set_send_buffer_size(QUIC_UDP_BUF_BYTES);
    apply_common_linux_opts(&socket, opts)?;
    socket.bind(&bind_addr.into())?;
    Ok(socket.into())
}

/// Creates a bound nonblocking `std::net::UdpSocket` for `hc-server` QUIC/HTTP3 listeners
/// with enlarged UDP send/recv buffers to prevent packet drops under multi-stream bursts.
pub fn bind_server_udp_for_quic(listen: SocketAddr) -> Result<std::net::UdpSocket> {
    let domain = match listen {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let _ = socket.set_recv_buffer_size(QUIC_UDP_BUF_BYTES);
    let _ = socket.set_send_buffer_size(QUIC_UDP_BUF_BYTES);
    socket.bind(&listen.into())?;
    Ok(socket.into())
}
