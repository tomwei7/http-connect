use crate::error::{Error, Result};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Target destination for an HTTP CONNECT tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    /// Raw IP address and port (from `SO_ORIGINAL_DST` / `TPROXY`, or IP literal CONNECT).
    Ip(SocketAddr),
    /// Domain name and port (from TLS SNI / HTTP Host sniffing, or domain CONNECT).
    Domain(String, u16),
}

impl TargetAddr {
    /// Formats the target as an RFC 9110/9112/9113/9114 authority (`host:port` or `[ipv6]:port`).
    pub fn to_authority(&self) -> String {
        match self {
            TargetAddr::Ip(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            TargetAddr::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            TargetAddr::Domain(host, port) => format!("{host}:{port}"),
        }
    }

    /// Returns the destination port.
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(addr) => addr.port(),
            TargetAddr::Domain(_, port) => *port,
        }
    }

    /// Returns the host part without brackets or port.
    pub fn host_str(&self) -> String {
        match self {
            TargetAddr::Ip(addr) => addr.ip().to_string(),
            TargetAddr::Domain(host, _) => host.clone(),
        }
    }

    /// Parses an HTTP CONNECT authority (`host:port`, `1.2.3.4:443`, `[::1]:443`).
    pub fn parse_authority(input: &str) -> Result<Self> {
        let s = input.trim();
        if s.is_empty() {
            return Err(Error::InvalidTarget(
                input.to_string(),
                "empty authority".into(),
            ));
        }

        // Bracketed IPv6: [::1]:443
        if let Some(rest) = s.strip_prefix('[') {
            let (ip_str, port_str) = rest.split_once("]:").ok_or_else(|| {
                Error::InvalidTarget(
                    input.to_string(),
                    "malformed bracketed IPv6 authority".into(),
                )
            })?;
            let ip: std::net::Ipv6Addr = ip_str.parse().map_err(|_| {
                Error::InvalidTarget(input.to_string(), "invalid IPv6 address".into())
            })?;
            let port = parse_port(input, port_str)?;
            return Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)));
        }

        // Split on the last ':' (must have exactly one ':' for IPv4 or domain).
        let (host, port_str) = s.rsplit_once(':').ok_or_else(|| {
            Error::InvalidTarget(input.to_string(), "missing port in authority".into())
        })?;
        if host.is_empty() || host.contains(':') {
            return Err(Error::InvalidTarget(
                input.to_string(),
                "invalid host (unbracketed IPv6 or empty host)".into(),
            ));
        }
        let port = parse_port(input, port_str)?;

        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
        }

        // Keep the root dot when dialing so an absolute DNS name stays absolute.
        validate_domain(host.strip_suffix('.').unwrap_or(host))
            .map_err(|reason| Error::InvalidTarget(input.to_string(), reason))?;
        Ok(TargetAddr::Domain(host.to_ascii_lowercase(), port))
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_authority())
    }
}

fn parse_port(orig: &str, port_str: &str) -> Result<u16> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| Error::InvalidTarget(orig.to_string(), "invalid port number".into()))?;
    if port == 0 {
        return Err(Error::InvalidTarget(
            orig.to_string(),
            "port 0 is not allowed".into(),
        ));
    }
    Ok(port)
}

/// Validates a DNS hostname suitable for HTTP CONNECT / SNI.
pub fn validate_domain(host: &str) -> std::result::Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err("domain length out of range".into());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("domain has empty labels".into());
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid domain label length".into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("domain label cannot start or end with '-'".into());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("domain contains illegal characters".into());
        }
    }
    Ok(())
}

/// Normalizes an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) into a native IPv4 `SocketAddr`.
pub fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                SocketAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parse_and_format_authorities() {
        let v4 = TargetAddr::parse_authority("1.2.3.4:443").unwrap();
        assert_eq!(v4.to_authority(), "1.2.3.4:443");
        assert_eq!(v4.port(), 443);

        let v6 = TargetAddr::parse_authority("[2001:db8::1]:8443").unwrap();
        assert_eq!(v6.to_authority(), "[2001:db8::1]:8443");
        assert_eq!(v6.port(), 8443);

        let dom = TargetAddr::parse_authority("Example.COM:443").unwrap();
        assert_eq!(dom, TargetAddr::Domain("example.com".into(), 443));
        assert_eq!(dom.to_authority(), "example.com:443");
        let absolute = TargetAddr::parse_authority("Example.COM.:443").unwrap();
        assert_eq!(absolute.to_authority(), "example.com.:443");
        assert!(TargetAddr::parse_authority("example.com..:443").is_err());
    }

    #[test]
    fn reject_invalid_authorities() {
        assert!(TargetAddr::parse_authority("").is_err());
        assert!(TargetAddr::parse_authority("example.com").is_err());
        assert!(TargetAddr::parse_authority("example.com:0").is_err());
        assert!(TargetAddr::parse_authority("2001:db8::1:443").is_err());
        assert!(TargetAddr::parse_authority("bad host:443").is_err());
        assert!(TargetAddr::parse_authority("-bad.com:443").is_err());
    }

    #[test]
    fn normalize_ipv4_mapped_v6() {
        let mapped = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()),
            8080,
        );
        assert_eq!(
            normalize_socket_addr(mapped),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8080)
        );

        let native_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        assert_eq!(normalize_socket_addr(native_v6), native_v6);
    }
}
