use crate::client::config::resolve_relative_path;
use crate::common_config::{
    AdminConfig, AuditConfig, BasicAuthConfig, LogConfig, RelayConfig, ServerTlsConfig,
};
use crate::error::{Error, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub log: LogConfig,
    pub admin: AdminConfig,
    pub audit: AuditConfig,
    pub relay: RelayConfig,
    pub outbound: ServerOutboundConfig,
    pub auth: ServerAuthConfig,
    pub acl: ServerAclConfig,
    pub listeners: Vec<ServerListenerConfig>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let admin = AdminConfig {
            listen: "127.0.0.1:9091".parse().unwrap(),
            ..AdminConfig::default()
        };
        Self {
            log: LogConfig::default(),
            admin,
            audit: AuditConfig::default(),
            relay: RelayConfig::default(),
            outbound: ServerOutboundConfig::default(),
            auth: ServerAuthConfig::default(),
            acl: ServerAclConfig::default(),
            listeners: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerOutboundConfig {
    #[serde(with = "humantime_serde")]
    pub connect_timeout: Duration,
    pub fwmark: Option<u32>,
    pub interface: Option<String>,
}

impl Default for ServerOutboundConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            fwmark: None,
            interface: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerAuthConfig {
    pub required: bool,
    pub realm: String,
    pub users: Vec<BasicAuthConfig>,
}

impl Default for ServerAuthConfig {
    fn default() -> Self {
        Self {
            required: false,
            realm: "hc-server".into(),
            users: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerAclConfig {
    /// Block connections to loopback, private, link-local, or unspecified IP ranges.
    pub deny_private_ips: bool,
    /// When non-empty, only destination ports in this list are allowed.
    pub allow_ports: Vec<u16>,
    /// Destination ports always denied.
    pub deny_ports: Vec<u16>,
    /// When non-empty, only destination IPs matching one of these CIDRs are allowed.
    pub allow_cidrs: Vec<IpNet>,
    /// Destination IPs matching any of these CIDRs are denied.
    pub deny_cidrs: Vec<IpNet>,
    /// When non-empty, only destination domains matching one of these patterns (exact or `*.example.com`) are allowed.
    pub allow_domains: Vec<String>,
    /// Destination domains matching any of these patterns are denied.
    pub deny_domains: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerProtocol {
    /// Cleartext HTTP/1.x CONNECT.
    Http1,
    /// Cleartext HTTP/2 prior-knowledge CONNECT (`h2c`).
    H2c,
    /// TLS with ALPN `["h2", "http/1.1"]` (serves both HTTPS/1.1 and HTTP/2 on one TCP port).
    Https,
    /// TLS restricted to HTTP/2 (`ALPN ["h2"]`).
    Http2,
    /// QUIC + TLS 1.3 with ALPN `["h3"]` (UDP).
    Http3,
}

impl ServerProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            ServerProtocol::Http1 => "http1",
            ServerProtocol::H2c => "h2c",
            ServerProtocol::Https => "https",
            ServerProtocol::Http2 => "http2",
            ServerProtocol::Http3 => "http3",
        }
    }

    pub fn requires_tls(&self) -> bool {
        matches!(
            self,
            ServerProtocol::Https | ServerProtocol::Http2 | ServerProtocol::Http3
        )
    }

    pub fn is_udp(&self) -> bool {
        matches!(self, ServerProtocol::Http3)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerListenerConfig {
    pub name: String,
    pub protocol: ServerProtocol,
    pub listen: SocketAddr,
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,
}

impl ServerConfig {
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            Error::Config(format!(
                "failed to read server config '{}': {e}",
                path.display()
            ))
        })?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        Self::parse_str(&raw, base_dir)
    }

    pub fn parse_str(toml_str: &str, base_dir: &Path) -> Result<Self> {
        let mut cfg: ServerConfig = toml::from_str(toml_str)
            .map_err(|e| Error::Config(format!("failed to parse server config TOML: {e}")))?;
        cfg.resolve_paths(base_dir);
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn resolve_paths(&mut self, base_dir: &Path) {
        for l in &mut self.listeners {
            if let Some(tls) = &mut l.tls {
                tls.cert = resolve_relative_path(base_dir, &tls.cert);
                tls.key = resolve_relative_path(base_dir, &tls.key);
                if let Some(ca) = &tls.client_ca_cert {
                    tls.client_ca_cert = Some(resolve_relative_path(base_dir, ca));
                }
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.listeners.is_empty() {
            return Err(Error::Config(
                "at least one [[listeners]] entry must be configured for hc-server".into(),
            ));
        }

        let mut names = HashSet::new();
        let mut tcp_addrs = HashSet::new();
        let mut udp_addrs = HashSet::new();
        for l in &self.listeners {
            if l.name.trim().is_empty() {
                return Err(Error::Config("listener name cannot be empty".into()));
            }
            if !names.insert(l.name.clone()) {
                return Err(Error::Config(format!(
                    "duplicate listener name '{}'",
                    l.name
                )));
            }
            let set = if l.protocol.is_udp() {
                &mut udp_addrs
            } else {
                &mut tcp_addrs
            };
            if l.listen.port() != 0 && !set.insert(l.listen) {
                return Err(Error::Config(format!(
                    "duplicate {} listen address '{}'",
                    if l.protocol.is_udp() { "UDP" } else { "TCP" },
                    l.listen
                )));
            }
            if l.protocol.requires_tls() && l.tls.is_none() {
                return Err(Error::Config(format!(
                    "listener '{}' with protocol '{}' requires [listeners.tls] cert & key",
                    l.name,
                    l.protocol.as_str()
                )));
            }
        }

        if self.auth.realm.contains(['"', '\r', '\n']) {
            return Err(Error::Config(
                "auth.realm cannot contain '\"', '\\r', or '\\n'".into(),
            ));
        }

        if self.auth.required && self.auth.users.is_empty() {
            return Err(Error::Config(
                "auth.required is true but no [[auth.users]] are configured".into(),
            ));
        }

        if self.relay.buffer_size < 1024 {
            return Err(Error::Config(
                "relay.buffer_size must be at least 1024 bytes".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_https_and_udp_http3_can_share_same_port() {
        let toml = r#"
[[listeners]]
name = "https"
protocol = "https"
listen = "0.0.0.0:8443"
[listeners.tls]
cert = "server.pem"
key = "server.key"

[[listeners]]
name = "http3"
protocol = "http3"
listen = "0.0.0.0:8443"
[listeners.tls]
cert = "server.pem"
key = "server.key"
"#;
        let cfg = ServerConfig::parse_str(toml, Path::new("/etc/hc")).unwrap();
        assert_eq!(cfg.listeners.len(), 2);
        assert_eq!(
            cfg.listeners[0].tls.as_ref().unwrap().cert,
            Path::new("/etc/hc/server.pem")
        );
    }

    #[test]
    fn reject_https_without_tls_config() {
        let toml = r#"
[[listeners]]
name = "https"
protocol = "https"
listen = "0.0.0.0:8443"
"#;
        let err = ServerConfig::parse_str(toml, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("requires [listeners.tls]"));
    }
}
