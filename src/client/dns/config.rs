use crate::error::{Error, Result};
use crate::target::{TargetAddr, normalize_socket_addr};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    pub listen: SocketAddr,
    pub resolver: String,
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    pub max_inflight: usize,
    pub ca_cert: Option<PathBuf>,
    pub allow_clients: Vec<IpNet>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:1053".parse().unwrap(),
            resolver: String::new(),
            timeout: Duration::from_secs(5),
            max_inflight: 128,
            ca_cert: None,
            allow_clients: Vec::new(),
        }
    }
}

pub(super) struct Endpoint {
    pub target: TargetAddr,
    pub https_uri: Option<http::Uri>,
}

impl DnsConfig {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.timeout.is_zero()
            || std::time::Instant::now()
                .checked_add(self.timeout)
                .is_none()
            || self.max_inflight == 0
            || self.max_inflight > tokio::sync::Semaphore::MAX_PERMITS
        {
            return Err(Error::Config(
                "invalid dns.timeout or dns.max_inflight".into(),
            ));
        }
        if !normalize_socket_addr(self.listen).ip().is_loopback() && self.allow_clients.is_empty() {
            return Err(Error::Config(
                "dns.allow_clients is required for a non-loopback listener".into(),
            ));
        }
        self.endpoint()?;
        Ok(())
    }

    pub(super) fn permits(&self, peer: SocketAddr) -> bool {
        let ip = normalize_socket_addr(peer).ip();
        if self.allow_clients.is_empty() {
            ip.is_loopback()
        } else {
            self.allow_clients.iter().any(|net| net.contains(&ip))
        }
    }

    pub(super) fn endpoint(&self) -> Result<Endpoint> {
        let invalid = || {
            Error::Config(
                "dns.resolver must be an HTTPS URL or tcp:// authority with a valid host and port"
                    .into(),
            )
        };
        let raw = &self.resolver;
        if raw.contains('#') {
            return Err(invalid());
        }
        let uri = raw.parse::<http::Uri>().map_err(|_| invalid())?;
        let authority = uri.authority().ok_or_else(invalid)?;
        if authority.as_str().contains('@') {
            return Err(invalid());
        }
        let host = authority.host();
        let (port, https_uri) = match uri.scheme_str() {
            Some("https") => (443, Some(uri.clone())),
            Some("tcp") => {
                if raw.split_once("://").map(|(_, rest)| rest) != Some(authority.as_str()) {
                    return Err(invalid());
                }
                if self.ca_cert.is_some() {
                    return Err(Error::Config("dns.ca_cert requires HTTPS".into()));
                }
                (53, None)
            }
            _ => return Err(invalid()),
        };
        let target = if host.len() == authority.as_str().len() {
            TargetAddr::parse_authority(&format!("{host}:{port}"))?
        } else {
            TargetAddr::parse_authority(authority.as_str())?
        };
        if https_uri.is_some() {
            rustls::pki_types::ServerName::try_from(target.host_str()).map_err(|_| invalid())?;
        }
        Ok(Endpoint { target, https_uri })
    }
}
