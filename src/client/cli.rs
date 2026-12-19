use crate::client::config::{
    ClientConfig, InboundConfig, InboundMode, ResolvedClientConfig, SniffConfig, UpstreamConfig,
    UpstreamProtocol, UpstreamsConfig, UpstreamsSource,
};
use crate::common_config::{BasicAuthConfig, ClientTlsConfig};
use crate::error::{Error, Result};
use clap::{Parser, ValueEnum};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliInboundMode {
    Http,
    Socks5,
    Redirect,
    Tproxy,
}

impl From<CliInboundMode> for InboundMode {
    fn from(m: CliInboundMode) -> Self {
        match m {
            CliInboundMode::Socks5 => InboundMode::Socks5,
            CliInboundMode::Http => InboundMode::Http,
            CliInboundMode::Redirect => InboundMode::Redirect,
            CliInboundMode::Tproxy => InboundMode::Tproxy,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliProtocol {
    Http1,
    Https1,
    Http2,
    H2c,
    Http3,
    Auto,
}

impl From<CliProtocol> for UpstreamProtocol {
    fn from(p: CliProtocol) -> Self {
        match p {
            CliProtocol::Http1 => UpstreamProtocol::Http1,
            CliProtocol::Https1 => UpstreamProtocol::Https1,
            CliProtocol::Http2 => UpstreamProtocol::Http2,
            CliProtocol::H2c => UpstreamProtocol::H2c,
            CliProtocol::Http3 => UpstreamProtocol::Http3,
            CliProtocol::Auto => UpstreamProtocol::Auto,
        }
    }
}

/// Linux HTTP, SOCKS5 and transparent TCP proxy client forwarding traffic via HTTP/1.x, HTTP/2, or HTTP/3 CONNECT.
#[derive(Debug, Parser)]
#[command(name = "hc-client", version = crate::VERSION, about)]
pub struct ClientCli {
    /// Path to TOML main configuration file.
    #[arg(short = 'c', long = "config")]
    pub config: Option<PathBuf>,

    /// Path to external upstreams.toml (enables hot reload; overrides config file when provided).
    #[arg(long = "upstreams-file")]
    pub upstreams_file: Option<PathBuf>,

    /// Quick-start inbound mode (used when --config is omitted).
    #[arg(long = "mode", value_enum, default_value = "redirect")]
    pub mode: CliInboundMode,

    /// Quick-start inbound listen address (used when --config is omitted).
    #[arg(long = "listen")]
    pub listen: Option<SocketAddr>,

    /// Quick-start upstream proxy address, e.g. `https://proxy.example.com:443` or `127.0.0.1:8080`.
    #[arg(long = "upstream")]
    pub upstream: Option<String>,

    /// Quick-start upstream CONNECT protocol.
    #[arg(long = "protocol", value_enum)]
    pub protocol: Option<CliProtocol>,

    /// Quick-start upstream proxy Basic auth (`user:pass`).
    #[arg(long = "proxy-auth")]
    pub proxy_auth: Option<String>,

    /// Quick-start custom CONNECT headers (`Key: Value`), repeatable.
    #[arg(long = "header")]
    pub headers: Vec<String>,

    /// Outbound socket fwmark (`SO_MARK`), e.g. `1` or `0x1`.
    #[arg(long = "fwmark", value_parser = parse_u32_hex_or_dec)]
    pub fwmark: Option<u32>,

    /// Enable TLS SNI & HTTP Host sniffing in quick-start mode.
    #[arg(long = "sniff")]
    pub sniff: bool,

    /// Custom CA certificate PEM file in quick-start mode.
    #[arg(long = "ca-cert")]
    pub ca_cert: Option<PathBuf>,

    /// Client certificate PEM file for mTLS in quick-start mode.
    #[arg(long = "client-cert")]
    pub client_cert: Option<PathBuf>,

    /// Client private key PEM file for mTLS in quick-start mode.
    #[arg(long = "client-key")]
    pub client_key: Option<PathBuf>,

    /// Custom TLS SNI override in quick-start mode.
    #[arg(long = "sni")]
    pub sni: Option<String>,

    /// Skip upstream TLS certificate verification in quick-start mode (dangerous).
    #[arg(long = "insecure")]
    pub insecure: bool,

    /// Enable automatic iptables/ip6tables rules for non-local inbound traffic.
    #[arg(long = "auto-iptables")]
    pub auto_iptables: bool,

    /// Dry-run automatic iptables rules (print planned commands without executing).
    #[arg(long = "iptables-dry-run")]
    pub iptables_dry_run: bool,

    /// Override admin/dashboard/metrics listen address (e.g. `127.0.0.1:9090`).
    #[arg(long = "admin-listen")]
    pub admin_listen: Option<SocketAddr>,

    /// Disable the admin HTTP server (Dashboard & Prometheus /metrics).
    #[arg(long = "no-admin")]
    pub no_admin: bool,

    /// Override log level (trace, debug, info, warn, error).
    #[arg(long = "log-level")]
    pub log_level: Option<String>,
}

pub fn parse_u32_hex_or_dec(s: &str) -> std::result::Result<u32, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).map_err(|e| format!("invalid hex u32 '{s}': {e}"))
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|e| format!("invalid decimal u32 '{s}': {e}"))
    }
}

impl ClientCli {
    /// Builds a validated `ResolvedClientConfig` from CLI arguments and optional TOML file.
    pub fn build_config(&self) -> Result<ResolvedClientConfig> {
        let mut resolved = if let Some(cfg_path) = &self.config {
            let mut r = ClientConfig::load_from_file(cfg_path)?;
            if let Some(ext) = &self.upstreams_file {
                let (ups, raw_bytes) = UpstreamsConfig::load_from_file_with_bytes(ext)?;
                r.main.upstreams_file = Some(ext.clone());
                r.main.upstreams.clear();
                r.upstreams_source = UpstreamsSource::ExternalFile(ext.clone());
                r.upstreams = ups;
                r.initial_upstreams_bytes = Some(raw_bytes);
            }
            r
        } else {
            self.build_quick_start_config()?
        };

        // Apply CLI overrides.
        if let Some(level) = &self.log_level {
            resolved.main.log.level = level.clone();
        }
        if self.auto_iptables {
            resolved.main.iptables.enabled = true;
        }
        if self.iptables_dry_run {
            resolved.main.iptables.dry_run = true;
        }
        if let Some(addr) = self.admin_listen {
            resolved.main.admin.enabled = true;
            resolved.main.admin.listen = addr;
        }
        if self.no_admin {
            resolved.main.admin.enabled = false;
        }
        if let Some(mark) = self.fwmark {
            resolved.main.iptables.bypass_fwmark = Some(mark);
            if matches!(resolved.upstreams_source, UpstreamsSource::Inline) {
                for u in &mut resolved.upstreams.upstreams {
                    if u.fwmark.is_none() {
                        u.fwmark = Some(mark);
                    }
                }
            }
        }

        resolved.main.validate_base()?;
        resolved.upstreams.validate()?;
        Ok(resolved)
    }

    fn build_quick_start_config(&self) -> Result<ResolvedClientConfig> {
        let listen = self
            .listen
            .ok_or_else(|| Error::Config("either --config or --listen must be provided".into()))?;

        let mut main = ClientConfig::default();
        main.inbounds.push(InboundConfig {
            name: format!("{}-cli", InboundMode::from(self.mode).as_str()),
            mode: self.mode.into(),
            listen,
            reuse_port: false,
            ipv6_only: false,
            socks5: None,
            sniff: SniffConfig {
                enabled: self.sniff,
                ..SniffConfig::default()
            },
        });

        let (source, upstreams, initial_upstreams_bytes) = if let Some(ext) = &self.upstreams_file {
            if self.upstream.is_some() {
                return Err(Error::Config(
                    "cannot specify both --upstreams-file and --upstream".into(),
                ));
            }
            let (ups, raw_bytes) = UpstreamsConfig::load_from_file_with_bytes(ext)?;
            main.upstreams_file = Some(ext.clone());
            (
                UpstreamsSource::ExternalFile(ext.clone()),
                ups,
                Some(raw_bytes),
            )
        } else {
            let upstream_raw = self.upstream.as_deref().ok_or_else(|| {
                Error::Config(
                    "without --config, either --upstream or --upstreams-file must be provided"
                        .into(),
                )
            })?;
            let (inferred_proto, address) = parse_upstream_spec(upstream_raw)?;
            let protocol = self
                .protocol
                .map(UpstreamProtocol::from)
                .unwrap_or(inferred_proto);

            let auth = match &self.proxy_auth {
                Some(spec) => {
                    let (u, p) = spec.split_once(':').ok_or_else(|| {
                        Error::Config(
                            "--proxy-auth must be formatted as 'username:password'".into(),
                        )
                    })?;
                    Some(BasicAuthConfig {
                        username: u.to_string(),
                        password: p.to_string(),
                    })
                }
                None => None,
            };

            let mut headers = BTreeMap::new();
            for h in &self.headers {
                let (k, v) = h.split_once(':').ok_or_else(|| {
                    Error::Config(format!("invalid --header '{h}': expected 'Key: Value'"))
                })?;
                headers.insert(k.trim().to_string(), v.trim().to_string());
            }

            let u = UpstreamConfig {
                name: "cli-upstream".into(),
                address,
                protocol,
                weight: 1,
                connect_timeout: Duration::from_secs(10),
                fwmark: self.fwmark,
                interface: None,
                auth,
                headers,
                tls: ClientTlsConfig {
                    sni: self.sni.clone(),
                    ca_cert: self.ca_cert.clone(),
                    client_cert: self.client_cert.clone(),
                    client_key: self.client_key.clone(),
                    insecure_skip_verify: self.insecure,
                },
                pool: Default::default(),
                health_check: None,
            };
            let ups = UpstreamsConfig {
                routing: Default::default(),
                upstreams: vec![u],
            };
            (UpstreamsSource::Inline, ups, None)
        };

        Ok(ResolvedClientConfig {
            main,
            upstreams_source: source,
            upstreams,
            initial_upstreams_bytes,
        })
    }
}

fn parse_upstream_spec(spec: &str) -> Result<(UpstreamProtocol, String)> {
    let s = spec.trim();
    if let Some(rest) = s.strip_prefix("http://") {
        Ok((UpstreamProtocol::Http1, rest.trim_end_matches('/').into()))
    } else if let Some(rest) = s.strip_prefix("https://") {
        Ok((UpstreamProtocol::Auto, rest.trim_end_matches('/').into()))
    } else if let Some(rest) = s.strip_prefix("h2://") {
        Ok((UpstreamProtocol::Http2, rest.trim_end_matches('/').into()))
    } else if let Some(rest) = s.strip_prefix("h2c://") {
        Ok((UpstreamProtocol::H2c, rest.trim_end_matches('/').into()))
    } else if let Some(rest) = s.strip_prefix("h3://") {
        Ok((UpstreamProtocol::Http3, rest.trim_end_matches('/').into()))
    } else {
        Ok((UpstreamProtocol::Http1, s.trim_end_matches('/').into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_quick_start_uses_the_requested_listen_address() {
        for listen in [
            "127.0.0.1:3128",
            "0.0.0.0:3128",
            "[::]:3128",
            "192.168.1.10:3128",
        ] {
            let cli = ClientCli::parse_from([
                "hc-client",
                "--mode",
                "http",
                "--listen",
                listen,
                "--upstream",
                "127.0.0.1:8080",
            ]);
            let resolved = cli.build_config().unwrap();
            assert_eq!(
                resolved.main.inbounds[0].listen,
                listen.parse::<SocketAddr>().unwrap()
            );
        }
    }

    #[test]
    fn quick_start_cli_builds_valid_config() {
        let cli = ClientCli::parse_from([
            "hc-client",
            "--mode",
            "tproxy",
            "--listen",
            "0.0.0.0:12345",
            "--upstream",
            "h3://proxy.example.com:443",
            "--proxy-auth",
            "alice:secret",
            "--header",
            "X-Test: 123",
            "--fwmark",
            "0x10",
            "--sniff",
            "--auto-iptables",
        ]);
        let resolved = cli.build_config().unwrap();
        assert!(resolved.main.iptables.enabled);
        assert_eq!(resolved.main.iptables.bypass_fwmark, Some(16));
        assert!(resolved.main.inbounds[0].sniff.enabled);
        assert_eq!(
            resolved.upstreams.upstreams[0].protocol,
            UpstreamProtocol::Http3
        );
        assert_eq!(
            resolved.upstreams.upstreams[0].headers.get("X-Test"),
            Some(&"123".to_string())
        );
        assert!(!resolved.upstreams_source.is_reloadable());
    }
}
