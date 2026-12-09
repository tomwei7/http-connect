use crate::common_config::{BasicAuthConfig, ServerTlsConfig};
use crate::error::{Error, Result};
use crate::server::config::{ServerConfig, ServerListenerConfig, ServerProtocol};
use clap::{Parser, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliServerProtocol {
    Http1,
    H2c,
    Https,
    Http2,
    Http3,
}

impl From<CliServerProtocol> for ServerProtocol {
    fn from(p: CliServerProtocol) -> Self {
        match p {
            CliServerProtocol::Http1 => ServerProtocol::Http1,
            CliServerProtocol::H2c => ServerProtocol::H2c,
            CliServerProtocol::Https => ServerProtocol::Https,
            CliServerProtocol::Http2 => ServerProtocol::Http2,
            CliServerProtocol::Http3 => ServerProtocol::Http3,
        }
    }
}

/// HTTP/1.x, HTTP/2, and HTTP/3 CONNECT proxy server (`hc-server`).
#[derive(Debug, Parser)]
#[command(name = "hc-server", version = crate::VERSION, about)]
pub struct ServerCli {
    /// Path to TOML server configuration file.
    #[arg(short = 'c', long = "config")]
    pub config: Option<PathBuf>,

    /// Quick-start listen address (used when --config is omitted).
    #[arg(long = "listen")]
    pub listen: Option<SocketAddr>,

    /// Quick-start protocol (`http1`, `h2c`, `https`, `http2`, `http3`).
    #[arg(long = "protocol", value_enum, default_value = "http1")]
    pub protocol: CliServerProtocol,

    /// Server TLS certificate PEM path (required for https/http2/http3).
    #[arg(long = "tls-cert")]
    pub tls_cert: Option<PathBuf>,

    /// Server TLS private key PEM path (required for https/http2/http3).
    #[arg(long = "tls-key")]
    pub tls_key: Option<PathBuf>,

    /// Client CA PEM path to require mTLS client authentication.
    #[arg(long = "client-ca")]
    pub client_ca: Option<PathBuf>,

    /// Enable Basic auth users (`username:password`), repeatable.
    #[arg(long = "auth")]
    pub auth_users: Vec<String>,

    /// Deny proxy connections to private/loopback IP ranges.
    #[arg(long = "deny-private-ips")]
    pub deny_private_ips: bool,

    /// Override admin/dashboard/metrics listen address.
    #[arg(long = "admin-listen")]
    pub admin_listen: Option<SocketAddr>,

    /// Disable the admin HTTP server.
    #[arg(long = "no-admin")]
    pub no_admin: bool,

    /// Override log level.
    #[arg(long = "log-level")]
    pub log_level: Option<String>,
}

impl ServerCli {
    pub fn build_config(&self) -> Result<ServerConfig> {
        let mut cfg = if let Some(path) = &self.config {
            ServerConfig::load_from_file(path)?
        } else {
            let listen = self.listen.ok_or_else(|| {
                Error::Config("either --config or --listen must be provided".into())
            })?;
            let protocol: ServerProtocol = self.protocol.into();
            let tls = match (&self.tls_cert, &self.tls_key) {
                (Some(cert), Some(key)) => Some(ServerTlsConfig {
                    cert: cert.clone(),
                    key: key.clone(),
                    client_ca_cert: self.client_ca.clone(),
                }),
                (None, None) => None,
                _ => {
                    return Err(Error::Config(
                        "both --tls-cert and --tls-key must be specified together".into(),
                    ));
                }
            };

            let mut c = ServerConfig::default();
            c.listeners.push(ServerListenerConfig {
                name: format!("{}-cli", protocol.as_str()),
                protocol,
                listen,
                tls,
            });
            c
        };

        if !self.auth_users.is_empty() {
            cfg.auth.required = true;
            for spec in &self.auth_users {
                let (u, p) = spec.split_once(':').ok_or_else(|| {
                    Error::Config(format!("invalid --auth '{spec}': expected 'user:pass'"))
                })?;
                cfg.auth.users.push(BasicAuthConfig {
                    username: u.to_string(),
                    password: p.to_string(),
                });
            }
        }
        if self.deny_private_ips {
            cfg.acl.deny_private_ips = true;
        }
        if let Some(addr) = self.admin_listen {
            cfg.admin.enabled = true;
            cfg.admin.listen = addr;
        }
        if self.no_admin {
            cfg.admin.enabled = false;
        }
        if let Some(level) = &self.log_level {
            cfg.log.level = level.clone();
        }

        cfg.validate()?;
        Ok(cfg)
    }
}
