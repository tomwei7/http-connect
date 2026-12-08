use crate::error::{Error, Result};
use crate::protocol::headers::decode_basic_auth;
use crate::server::config::{ServerAclConfig, ServerAuthConfig};
use crate::target::TargetAddr;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

/// Validates `Proxy-Authorization: Basic` credentials against configured server users.
#[derive(Debug, Clone)]
pub struct ProxyAuthorizer {
    required: bool,
    realm: String,
    users: HashMap<String, String>,
}

impl ProxyAuthorizer {
    pub fn new(cfg: &ServerAuthConfig) -> Self {
        let users = cfg
            .users
            .iter()
            .map(|u| (u.username.clone(), u.password.clone()))
            .collect();
        Self {
            required: cfg.required,
            realm: cfg.realm.clone(),
            users,
        }
    }

    pub fn realm(&self) -> &str {
        &self.realm
    }

    pub fn is_required(&self) -> bool {
        self.required
    }

    /// Returns `Ok(Some(username))` when authenticated, `Ok(None)` when auth is not required
    /// and no credentials were provided, or `Err(Error::AuthFailed)` on failure.
    pub fn authenticate(&self, header_value: Option<&str>) -> Result<Option<String>> {
        if !self.required {
            return Ok(None);
        }
        let raw = header_value.ok_or(Error::AuthFailed)?;
        let (user, pass) = decode_basic_auth(raw).ok_or(Error::AuthFailed)?;
        match self.users.get(&user) {
            Some(expected) if constant_time_eq(expected.as_bytes(), pass.as_bytes()) => {
                Ok(Some(user))
            }
            _ => Err(Error::AuthFailed),
        }
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Evaluates target port, domain, and resolved IP ACL policies on `hc-server`.
#[derive(Debug, Clone)]
pub struct TargetAcl {
    cfg: ServerAclConfig,
}

impl TargetAcl {
    pub fn new(cfg: ServerAclConfig) -> Self {
        Self { cfg }
    }

    /// Checks port and domain rules before DNS resolution.
    pub fn check_pre_resolve(&self, target: &TargetAddr) -> Result<()> {
        let port = target.port();
        if self.cfg.deny_ports.contains(&port) {
            return Err(Error::AclDenied(format!("{target} (port {port} denied)")));
        }
        if !self.cfg.allow_ports.is_empty() && !self.cfg.allow_ports.contains(&port) {
            return Err(Error::AclDenied(format!(
                "{target} (port {port} not in allow_ports)"
            )));
        }

        if let TargetAddr::Domain(host, _) = target {
            if self
                .cfg
                .deny_domains
                .iter()
                .any(|pat| domain_matches(host, pat))
            {
                return Err(Error::AclDenied(format!("{target} (domain denied)")));
            }
            if !self.cfg.allow_domains.is_empty()
                && !self
                    .cfg
                    .allow_domains
                    .iter()
                    .any(|pat| domain_matches(host, pat))
            {
                return Err(Error::AclDenied(format!(
                    "{target} (domain not in allow_domains)"
                )));
            }
        }
        Ok(())
    }

    /// Checks resolved destination IP addresses against `deny_private_ips`, `deny_cidrs`, and `allow_cidrs`.
    pub fn check_resolved_addrs(&self, target: &TargetAddr, addrs: &[SocketAddr]) -> Result<()> {
        for addr in addrs {
            let ip = addr.ip();
            if self.cfg.deny_private_ips && is_non_global_ip(ip) {
                return Err(Error::AclDenied(format!(
                    "{target} -> {ip} (private/loopback IP denied)"
                )));
            }
            if self.cfg.deny_cidrs.iter().any(|c| c.contains(&ip)) {
                return Err(Error::AclDenied(format!(
                    "{target} -> {ip} (IP matched deny_cidrs)"
                )));
            }
            if !self.cfg.allow_cidrs.is_empty()
                && !self.cfg.allow_cidrs.iter().any(|c| c.contains(&ip))
            {
                return Err(Error::AclDenied(format!(
                    "{target} -> {ip} (IP not in allow_cidrs)"
                )));
            }
        }
        Ok(())
    }
}

fn domain_matches(host: &str, pattern: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else {
        h == p
    }
}

fn is_non_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common_config::BasicAuthConfig;
    use crate::protocol::headers::encode_basic_auth;

    #[test]
    fn basic_auth_accepts_valid_and_rejects_invalid() {
        let cfg = ServerAuthConfig {
            required: true,
            realm: "test".into(),
            users: vec![BasicAuthConfig {
                username: "bob".into(),
                password: "pw".into(),
            }],
        };
        let auth = ProxyAuthorizer::new(&cfg);
        assert!(auth.authenticate(None).is_err());
        let good = encode_basic_auth(&cfg.users[0]);
        assert_eq!(auth.authenticate(Some(&good)).unwrap(), Some("bob".into()));
        let bad = encode_basic_auth(&BasicAuthConfig {
            username: "bob".into(),
            password: "wrong".into(),
        });
        assert!(auth.authenticate(Some(&bad)).is_err());
    }

    #[test]
    fn acl_enforces_ports_domains_and_private_ips() {
        let acl = TargetAcl::new(ServerAclConfig {
            deny_private_ips: true,
            allow_ports: vec![443],
            deny_ports: vec![],
            allow_cidrs: vec![],
            deny_cidrs: vec!["1.1.1.0/24".parse().unwrap()],
            allow_domains: vec![],
            deny_domains: vec!["*.internal.local".into()],
        });

        let ok_dom = TargetAddr::Domain("example.com".into(), 443);
        assert!(acl.check_pre_resolve(&ok_dom).is_ok());
        assert!(
            acl.check_resolved_addrs(&ok_dom, &["93.184.216.34:443".parse().unwrap()])
                .is_ok()
        );
        assert!(
            acl.check_resolved_addrs(&ok_dom, &["127.0.0.1:443".parse().unwrap()])
                .is_err()
        );
        assert!(
            acl.check_resolved_addrs(&ok_dom, &["1.1.1.1:443".parse().unwrap()])
                .is_err()
        );

        let bad_port = TargetAddr::Domain("example.com".into(), 80);
        assert!(acl.check_pre_resolve(&bad_port).is_err());

        let bad_dom = TargetAddr::Domain("db.internal.local".into(), 443);
        assert!(acl.check_pre_resolve(&bad_dom).is_err());
        let absolute = TargetAddr::parse_authority("Db.Internal.Local.:443").unwrap();
        assert!(acl.check_pre_resolve(&absolute).is_err());
        assert!(domain_matches("db.internal.local", "*.internal.local."));
        assert!(domain_matches("example.com.", "example.com"));
    }
}
