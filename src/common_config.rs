use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    pub level: String,
    pub format: LogFormat,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: LogFormat::Pretty,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Pretty,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub dashboard: bool,
    pub metrics: bool,
    pub auth_token: Option<String>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "127.0.0.1:9090".parse().unwrap(),
            dashboard: true,
            metrics: true,
            auth_token: None,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsAuditConfig {
    pub enabled: bool,
    pub include_answer_ips: bool,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpAuditConfig {
    pub enabled: bool,
    pub include_path: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    pub dns: DnsAuditConfig,
    pub http: HttpAuditConfig,
    pub enabled: bool,
    pub path: Option<PathBuf>,
    pub max_size_mb: u64,
    pub max_backups: usize,
    pub buffer_size: usize,
    pub recent_capacity: usize,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: None,
            dns: Default::default(),
            http: Default::default(),
            max_size_mb: 100,
            max_backups: 5,
            buffer_size: 4096,
            recent_capacity: 500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelayConfig {
    #[serde(with = "humantime_serde")]
    pub idle_timeout: Duration,
    pub buffer_size: usize,
    #[serde(with = "humantime_serde")]
    pub shutdown_grace: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(300),
            buffer_size: 64 * 1024,
            shutdown_grace: Duration::from_secs(10),
        }
    }
}

impl RelayConfig {
    pub fn to_relay_options(&self) -> crate::relay::RelayOptions {
        crate::relay::RelayOptions {
            buffer_size: self.buffer_size,
            idle_timeout: self.idle_timeout,
        }
    }
}

/// Basic authentication credential pair.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BasicAuthConfig {
    pub username: String,
    pub password: String,
}

/// Client-side TLS configuration for connecting to an HTTPS / H2 / H3 upstream proxy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientTlsConfig {
    pub sni: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub insecure_skip_verify: bool,
}

/// Server-side TLS configuration for `hc-server` HTTPS / HTTP2 / HTTP3 listeners.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerTlsConfig {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub client_ca_cert: Option<PathBuf>,
}

/// Initializes the global `tracing` subscriber according to `LogConfig`.
pub fn init_tracing(cfg: &LogConfig) {
    use tracing_subscriber::EnvFilter;
    use tracing_subscriber::fmt;

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(cfg.level.as_str()));

    match cfg.format {
        LogFormat::Pretty => {
            let _ = fmt().with_env_filter(filter).try_init();
        }
        LogFormat::Json => {
            let _ = fmt().with_env_filter(filter).json().try_init();
        }
    }
}

/// Installs the default `rustls` crypto provider (`ring`) idempotently.
#[allow(deprecated)]
pub fn init_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
