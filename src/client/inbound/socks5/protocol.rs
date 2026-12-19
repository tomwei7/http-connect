use super::Reject;
use crate::target::{TargetAddr, validate_domain};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[repr(u8)]
pub(super) enum Reply {
    Success = 0,
    Failure = 1,
    Denied = 2,
    UnsupportedCommand = 7,
    UnsupportedAddress = 8,
}

pub(super) async fn reply(stream: &mut TcpStream, code: Reply) -> std::io::Result<()> {
    // HTTP CONNECT does not expose the upstream's outbound bind address.
    stream
        .write_all(&[5, code as u8, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
}

/// Read exactly one CONNECT request, leaving pipelined application bytes in the socket.
pub(super) async fn request(stream: &mut TcpStream) -> Result<TargetAddr, Reject> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let [version, command, reserved, atyp] = header;
    if version != 5 || reserved != 0 {
        return Err(Reject::InvalidRequest);
    }
    if command != 1 {
        return Err(Reject::UnsupportedCommand);
    }
    let ip = match atyp {
        1 => IpAddr::V4(Ipv4Addr::from(stream.read_u32().await?)),
        4 => IpAddr::V6(Ipv6Addr::from(stream.read_u128().await?)),
        3 => {
            let len = stream.read_u8().await? as usize;
            let mut bytes = [0; 255];
            stream.read_exact(&mut bytes[..len]).await?;
            let port = stream.read_u16().await?;
            let host = std::str::from_utf8(&bytes[..len]).map_err(|_| Reject::InvalidRequest)?;
            // Validate the field before building an authority to reject whitespace
            // and embedded delimiters. Preserve the root dot for remote resolution.
            validate_domain(host.strip_suffix('.').unwrap_or(host))
                .map_err(|_| Reject::InvalidRequest)?;
            if port == 0 {
                return Err(Reject::InvalidRequest);
            }
            return Ok(TargetAddr::Domain(host.to_ascii_lowercase(), port));
        }
        _ => return Err(Reject::UnsupportedAddress),
    };
    let port = stream.read_u16().await?;
    if port == 0 {
        return Err(Reject::InvalidRequest);
    }
    Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
}
