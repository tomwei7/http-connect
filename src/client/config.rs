use crate::common_config::{
    AdminConfig, AuditConfig, BasicAuthConfig, ClientTlsConfig, LogConfig, RelayConfig,
};
use crate::error::{Error, Result};
use crate::target::TargetAddr;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    pub log: LogConfig,
    /// Path to an external `upstreams.toml` file. Enables dynamic hot reload of upstreams.
    /// Mutually exclusive with inline `upstreams`.
    pub upstreams_file: Option<PathBuf>,
    pub reload: ReloadConfig,
    pub admin: AdminConfig,
    pub audit: AuditConfig,
    pub relay: RelayConfig,
    pub iptables: IptablesConfig,
    pub inbounds: Vec<InboundConfig>,
    pub dns: Option<super::dns::DnsConfig>,
    /// Inline routing configuration (only used when `upstreams_file` is not set).
    pub routing: Option<RoutingConfig>,
    /// Inline upstreams (mutually exclusive with `upstreams_file`; disables dynamic reload).
    pub upstreams: Vec<UpstreamConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReloadConfig {
    /// Watch `upstreams_file` for filesystem changes automatically (only active in external file mode).
    pub watch_file: bool,
    #[serde(with = "humantime_serde")]
    pub debounce: Duration,
    /// Optional periodic interval to check `upstreams_file` for changes (only active in external file mode).
    /// When unset, automatic reload relies solely on filesystem notifications (`watch_file`).
    #[serde(default, with = "humantime_serde")]
    pub check_interval: Option<Duration>,
    /// Optional command hook executed before checking/reloading `upstreams_file`
    /// (on periodic checks, filesystem change checks, `SIGHUP`, and `POST /api/reload`).
    /// Not executed on initial startup.
    pub pre_check_hook: Option<ReloadHookConfig>,
}

impl Default for ReloadConfig {
    fn default() -> Self {
        Self {
            watch_file: true,
            debounce: Duration::from_millis(300),
            check_interval: None,
            pre_check_hook: None,
        }
    }
}

/// External command hook run before checking/reloading `upstreams_file`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReloadHookConfig {
    /// Command to run.
    ///
    /// By default (`shell` unset), when `args` is empty `command` runs via `/bin/sh -c <command>`,
    /// and when `args` is non-empty `command` is executed directly as `<command> <args...>`.
    /// Set `shell = false` to execute `command` directly even with zero `args`.
    pub command: String,
    /// Optional command arguments (cannot be combined with `shell = true`).
    pub args: Vec<String>,
    /// Optional override for shell execution:
    /// - `None` (default): use `/bin/sh -c` iff `args` is empty
    /// - `Some(true)`: always run via `/bin/sh -c <command>`
    /// - `Some(false)`: always execute `<command> <args...>` directly without a shell
    pub shell: Option<bool>,
    /// Optional working directory (relative paths are resolved against the main config directory).
    pub working_dir: Option<PathBuf>,
    /// Maximum execution time before the hook process group is terminated.
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    /// Optional extra environment variables passed to the hook process.
    pub env: BTreeMap<String, String>,
}

impl ReloadHookConfig {
    /// Returns whether this hook should be executed via `/bin/sh -c`.
    pub fn use_shell(&self) -> bool {
        self.shell.unwrap_or(self.args.is_empty())
    }
}

impl Default for ReloadHookConfig {
    fn default() -> Self {
        Self {
            command: String::new(),
            args: Vec::new(),
            shell: None,
            working_dir: None,
            timeout: Duration::from_secs(30),
            env: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IptablesConfig {
    /// Master switch to automatically install iptables/ip6tables PREROUTING rules for non-local inbound traffic.
    pub enabled: bool,
    /// When true, log planned iptables/ip commands without executing them.
    pub dry_run: bool,
    /// Automatically clean up installed chains/rules/policy routes on graceful shutdown.
    pub cleanup_on_exit: bool,
    /// Prefix for custom iptables chains (e.g. `HTTP_CONNECT_REDIRECT`, `HTTP_CONNECT_TPROXY`).
    pub chain_prefix: String,
    /// Restrict interception to specific incoming interfaces (empty = all interfaces).
    pub in_interfaces: Vec<String>,
    /// Additional destination CIDRs to bypass (LOCAL, loopback, multicast, broadcast are always bypassed).
    pub bypass_cidrs: Vec<IpNet>,
    /// Skip packets already carrying this fwmark (matches upstream outbound `fwmark` to avoid loops).
    pub bypass_fwmark: Option<u32>,
    /// fwmark applied by TPROXY rule and matched by policy routing.
    pub tproxy_mark: u32,
    /// Policy routing table number used in TPROXY mode.
    pub tproxy_route_table: u32,
}

impl Default for IptablesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dry_run: false,
            cleanup_on_exit: true,
            chain_prefix: "HTTP_CONNECT".into(),
            in_interfaces: Vec::new(),
            bypass_cidrs: Vec::new(),
            bypass_fwmark: Some(0x1),
            tproxy_mark: 0x10,
            tproxy_route_table: 100,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InboundMode {
    Http,
    Socks5,
    Redirect,
    Tproxy,
}

impl InboundMode {
    pub fn is_transparent(self) -> bool {
        matches!(self, Self::Redirect | Self::Tproxy)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            InboundMode::Http => "http",
            InboundMode::Socks5 => "socks5",
            InboundMode::Redirect => "redirect",
            InboundMode::Tproxy => "tproxy",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundConfig {
    pub name: String,
    pub mode: InboundMode,
    pub listen: SocketAddr,
    #[serde(default)]
    pub reuse_port: bool,
    #[serde(default)]
    pub ipv6_only: bool,
    #[serde(default)]
    pub sniff: SniffConfig,
    #[serde(default)]
    pub socks5: Option<Socks5Config>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Socks5Config {
    #[serde(with = "humantime_serde")]
    pub handshake_timeout: Duration,
    pub allow_clients: Vec<ipnet::IpNet>,
    pub auth: Option<Socks5AuthConfig>,
}

impl Default for Socks5Config {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(15),
            allow_clients: Vec::new(),
            auth: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5AuthConfig {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Socks5AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Socks5AuthConfig([redacted])")
    }
}

impl Socks5Config {
    fn validate(&self, listen: SocketAddr) -> Result<()> {
        if self.handshake_timeout.is_zero()
            || std::time::Instant::now()
                .checked_add(self.handshake_timeout)
                .is_none()
        {
            return Err(Error::Config("invalid socks5.handshake_timeout".into()));
        }
        if !crate::target::normalize_socket_addr(listen)
            .ip()
            .is_loopback()
            && self.allow_clients.is_empty()
        {
            return Err(Error::Config(
                "socks5.allow_clients is required for a non-loopback listener".into(),
            ));
        }
        if let Some(auth) = &self.auth
            && (!(1..=255).contains(&auth.username.len())
                || !(1..=255).contains(&auth.password.len()))
        {
            return Err(Error::Config(
                "SOCKS5 username and password must each be 1 to 255 bytes".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn permits(&self, peer: SocketAddr) -> bool {
        let ip = crate::target::normalize_socket_addr(peer).ip();
        if self.allow_clients.is_empty() {
            ip.is_loopback()
        } else {
            self.allow_clients.iter().any(|net| net.contains(&ip))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SniffConfig {
    pub enabled: bool,
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    pub max_bytes: usize,
    pub protocols: Vec<SniffProtocol>,
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout: Duration::from_millis(150),
            max_bytes: 4096,
            protocols: vec![SniffProtocol::Tls, SniffProtocol::Http],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SniffProtocol {
    Tls,
    Http,
}

/// Contents of the external `upstreams.toml` file (or resolved from inline config).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamsConfig {
    pub routing: RoutingConfig,
    pub upstreams: Vec<UpstreamConfig>,
}

/// Default URL used by `http_get` active health checks (Google's lightweight 204 endpoint).
pub const DEFAULT_HEALTH_CHECK_URL: &str = "https://www.gstatic.com/generate_204";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub strategy: BalanceStrategy,
    pub max_retries: usize,
    pub failure_threshold: u32,
    #[serde(with = "humantime_serde")]
    pub cooldown: Duration,
    /// Global active health check settings (can be overridden per upstream via `[upstreams.health_check]`).
    pub health_check: HealthCheckConfig,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            strategy: BalanceStrategy::Failover,
            max_retries: 2,
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
            health_check: HealthCheckConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthCheckMode {
    /// Transport/protocol handshake only (TCP, TLS, H2 PING, or QUIC) — zero external target dependency.
    Handshake,
    /// Establish a real CONNECT tunnel to `target` (`host:port`) and close upon 200 OK.
    Connect,
    /// Establish a CONNECT tunnel and issue an HTTP GET request to `url` (`http://` or `https://`),
    /// verifying that the response status code is in `expected_status`.
    HttpGet,
}

impl HealthCheckMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            HealthCheckMode::Handshake => "handshake",
            HealthCheckMode::Connect => "connect",
            HealthCheckMode::HttpGet => "http_get",
        }
    }
}

/// Active upstream health check configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthCheckConfig {
    /// Master switch for active periodic upstream health checks (default: false).
    pub enabled: bool,
    /// Probe mode: `handshake`, `connect`, or `http_get` (default: `http_get`).
    pub mode: HealthCheckMode,
    /// Probe interval while the upstream is healthy.
    #[serde(with = "humantime_serde")]
    pub interval: Duration,
    /// Optional shorter probe interval while the upstream is unhealthy or circuit-open
    /// (defaults to `interval` when unset).
    #[serde(default, with = "humantime_serde")]
    pub unhealthy_interval: Option<Duration>,
    /// Maximum duration allowed for a single probe attempt.
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    /// Consecutive successful probes required to transition an unhealthy upstream back to healthy.
    pub healthy_threshold: u32,
    /// Consecutive failed probes required to mark an upstream unhealthy.
    pub unhealthy_threshold: u32,
    /// Trigger an initial asynchronous probe immediately on startup / hot reload (non-blocking).
    pub check_on_startup: bool,
    /// Target `host:port` for `mode = "connect"` (required when `enabled = true` and `mode = "connect"`).
    pub target: Option<String>,
    /// Target URL for `mode = "http_get"` (`http://` or `https://`; default: Google's `generate_204`).
    pub url: String,
    /// Accepted HTTP status codes for `mode = "http_get"` (default: `[200, 204]`).
    pub expected_status: Vec<u16>,
    /// Skip TLS certificate verification for the inner HTTPS target in `mode = "http_get"` (testing only).
    pub tls_insecure_skip_verify: bool,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: HealthCheckMode::HttpGet,
            interval: Duration::from_secs(15),
            unhealthy_interval: None,
            timeout: Duration::from_secs(5),
            healthy_threshold: 2,
            unhealthy_threshold: 3,
            check_on_startup: true,
            target: None,
            url: DEFAULT_HEALTH_CHECK_URL.to_string(),
            expected_status: vec![200, 204],
            tls_insecure_skip_verify: false,
        }
    }
}

/// Optional per-upstream overrides merged on top of `[routing.health_check]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamHealthCheckOverride {
    pub enabled: Option<bool>,
    pub mode: Option<HealthCheckMode>,
    #[serde(default, with = "humantime_serde")]
    pub interval: Option<Duration>,
    #[serde(default, with = "humantime_serde")]
    pub unhealthy_interval: Option<Duration>,
    #[serde(default, with = "humantime_serde")]
    pub timeout: Option<Duration>,
    pub healthy_threshold: Option<u32>,
    pub unhealthy_threshold: Option<u32>,
    pub check_on_startup: Option<bool>,
    pub target: Option<String>,
    pub url: Option<String>,
    pub expected_status: Option<Vec<u16>>,
    pub tls_insecure_skip_verify: Option<bool>,
}

/// Parsed HTTP/HTTPS URL used by `mode = "http_get"` active health checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProbeUrl {
    pub is_https: bool,
    pub target: TargetAddr,
    pub host_header: String,
    pub path_and_query: String,
}

/// Parses and validates an `http://` or `https://` probe URL for active health checks.
pub fn parse_http_probe_url(raw: &str) -> Result<ParsedProbeUrl> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::Config("health_check.url cannot be empty".into()));
    }
    if trimmed.contains('@') {
        return Err(Error::Config(
            "health_check.url must not contain userinfo ('@')".into(),
        ));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(Error::Config(
            "health_check.url must contain only printable ASCII characters".into(),
        ));
    }

    let uri: http::Uri = trimmed
        .parse()
        .map_err(|e| Error::Config(format!("invalid health_check.url: {e}")))?;

    let is_https = match uri.scheme_str().map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("https") => true,
        Some("http") => false,
        Some(other) => {
            return Err(Error::Config(format!(
                "unsupported health_check.url scheme '{other}'; expected 'http' or 'https'"
            )));
        }
        None => {
            return Err(Error::Config(
                "health_check.url must include 'http://' or 'https://' scheme".into(),
            ));
        }
    };

    let authority = uri
        .authority()
        .ok_or_else(|| Error::Config("health_check.url is missing a host".into()))?;

    let host_raw = authority.host();
    if host_raw.is_empty() {
        return Err(Error::Config("health_check.url has an empty host".into()));
    }
    let default_port = if is_https { 443 } else { 80 };

    // Strictly validate any explicit `:port` suffix because `http::uri::Authority::port_u16()`
    // silently returns `None` for out-of-range or non-numeric ports (e.g. `:99999`, `:abc`).
    let after_host = &authority.as_str()[host_raw.len()..];
    let port = if let Some(port_str) = after_host.strip_prefix(':') {
        let parsed: u16 = port_str.parse().map_err(|_| {
            Error::Config(format!(
                "invalid port '{port_str}' in health_check.url (must be 1..=65535)"
            ))
        })?;
        if parsed == 0 {
            return Err(Error::Config(
                "health_check.url port must be greater than 0".into(),
            ));
        }
        parsed
    } else if !after_host.is_empty() {
        return Err(Error::Config(format!(
            "invalid authority syntax in health_check.url: unexpected '{after_host}'"
        )));
    } else {
        default_port
    };

    let authority_str = format!("{host_raw}:{port}");
    let target = TargetAddr::parse_authority(&authority_str)
        .map_err(|e| Error::Config(format!("invalid host/port in health_check.url: {e}")))?;

    if is_https {
        let sni_host = target.host_str();
        crate::transport::tls::tls_server_name(&sni_host).map_err(|_| {
            Error::Config(format!(
                "invalid TLS server name '{sni_host}' in https health_check.url"
            ))
        })?;
    }

    let host_header = if port == default_port {
        host_raw.to_string()
    } else {
        format!("{host_raw}:{port}")
    };

    // Normalize to RFC 9112 origin-form: empty path becomes "/", and "?query" becomes "/?query".
    let raw_pq = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("");
    let path_and_query = if raw_pq.is_empty() {
        "/".to_string()
    } else if raw_pq.starts_with('?') {
        format!("/{raw_pq}")
    } else {
        raw_pq.to_string()
    };

    Ok(ParsedProbeUrl {
        is_https,
        target,
        host_header,
        path_and_query,
    })
}

impl HealthCheckConfig {
    /// Merges an optional per-upstream override onto this global default configuration.
    pub fn apply_override(&self, ov: Option<&UpstreamHealthCheckOverride>) -> Self {
        let mut merged = self.clone();
        if let Some(o) = ov {
            if let Some(v) = o.enabled {
                merged.enabled = v;
            }
            if let Some(v) = o.mode {
                merged.mode = v;
            }
            if let Some(v) = o.interval {
                merged.interval = v;
                // Avoid inheriting a slower global `unhealthy_interval` when overriding `interval`
                // without explicitly specifying `unhealthy_interval`.
                if o.unhealthy_interval.is_none() {
                    merged.unhealthy_interval = None;
                }
            }
            if let Some(v) = o.unhealthy_interval {
                merged.unhealthy_interval = Some(v);
            }
            if let Some(v) = o.timeout {
                merged.timeout = v;
            }
            if let Some(v) = o.healthy_threshold {
                merged.healthy_threshold = v;
            }
            if let Some(v) = o.unhealthy_threshold {
                merged.unhealthy_threshold = v;
            }
            if let Some(v) = o.check_on_startup {
                merged.check_on_startup = v;
            }
            if let Some(v) = &o.target {
                merged.target = Some(v.clone());
            }
            if let Some(v) = &o.url {
                merged.url = v.clone();
            }
            if let Some(v) = &o.expected_status {
                merged.expected_status = v.clone();
            }
            if let Some(v) = o.tls_insecure_skip_verify {
                merged.tls_insecure_skip_verify = v;
            }
        }
        merged
    }

    pub fn effective_unhealthy_interval(&self) -> Duration {
        self.unhealthy_interval.unwrap_or(self.interval)
    }

    pub fn validate(&self, ctx: &str) -> Result<()> {
        if self.interval.is_zero() {
            return Err(Error::Config(format!(
                "{ctx}.interval must be greater than 0"
            )));
        }
        if let Some(ui) = self.unhealthy_interval
            && ui.is_zero()
        {
            return Err(Error::Config(format!(
                "{ctx}.unhealthy_interval must be greater than 0"
            )));
        }
        if self.timeout.is_zero() {
            return Err(Error::Config(format!(
                "{ctx}.timeout must be greater than 0"
            )));
        }
        if self.healthy_threshold == 0 {
            return Err(Error::Config(format!(
                "{ctx}.healthy_threshold must be >= 1"
            )));
        }
        if self.unhealthy_threshold == 0 {
            return Err(Error::Config(format!(
                "{ctx}.unhealthy_threshold must be >= 1"
            )));
        }

        if !self.enabled {
            return Ok(());
        }

        match self.mode {
            HealthCheckMode::Handshake => {}
            HealthCheckMode::Connect => {
                let target = self.target.as_deref().ok_or_else(|| {
                    Error::Config(format!(
                        "{ctx}.target ('host:port') is required when mode = 'connect'"
                    ))
                })?;
                TargetAddr::parse_authority(target).map_err(|e| {
                    Error::Config(format!("{ctx}.target '{target}' is invalid: {e}"))
                })?;
            }
            HealthCheckMode::HttpGet => {
                parse_http_probe_url(&self.url)
                    .map_err(|e| Error::Config(format!("{ctx}: {e}")))?;
                if self.expected_status.is_empty() {
                    return Err(Error::Config(format!(
                        "{ctx}.expected_status cannot be empty when mode = 'http_get'"
                    )));
                }
                for &code in &self.expected_status {
                    if !(100..=599).contains(&code) {
                        return Err(Error::Config(format!(
                            "{ctx}.expected_status contains invalid HTTP status code {code}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BalanceStrategy {
    Failover,
    RoundRobin,
    LeastConn,
    Weighted,
}

impl BalanceStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            BalanceStrategy::Failover => "failover",
            BalanceStrategy::RoundRobin => "round_robin",
            BalanceStrategy::LeastConn => "least_conn",
            BalanceStrategy::Weighted => "weighted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProtocol {
    Http1,
    Https1,
    Http2,
    H2c,
    Http3,
    Auto,
}

impl UpstreamProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            UpstreamProtocol::Http1 => "http1",
            UpstreamProtocol::Https1 => "https1",
            UpstreamProtocol::Http2 => "http2",
            UpstreamProtocol::H2c => "h2c",
            UpstreamProtocol::Http3 => "http3",
            UpstreamProtocol::Auto => "auto",
        }
    }

    pub fn uses_tls(&self) -> bool {
        matches!(
            self,
            UpstreamProtocol::Https1
                | UpstreamProtocol::Http2
                | UpstreamProtocol::Http3
                | UpstreamProtocol::Auto
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub name: String,
    /// Upstream proxy `host:port` (or `[ipv6]:port`).
    pub address: String,
    pub protocol: UpstreamProtocol,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default = "default_connect_timeout", with = "humantime_serde")]
    pub connect_timeout: Duration,
    /// Outbound socket `SO_MARK` (fwmark) applied to TCP and QUIC UDP sockets.
    #[serde(default)]
    pub fwmark: Option<u32>,
    /// Optional outbound network interface (`SO_BINDTODEVICE`).
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub auth: Option<BasicAuthConfig>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub tls: ClientTlsConfig,
    #[serde(default)]
    pub pool: PoolConfig,
    /// Optional per-upstream override of `[routing.health_check]`.
    #[serde(default)]
    pub health_check: Option<UpstreamHealthCheckOverride>,
}

fn default_weight() -> u32 {
    1
}

fn default_connect_timeout() -> Duration {
    Duration::from_secs(10)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PoolConfig {
    /// Target minimum number of underlying multiplexed H2/H3 connections to stripe streams across.
    pub min_connections: usize,
    pub max_connections: usize,
    pub max_streams_per_conn: usize,
    #[serde(with = "humantime_serde")]
    pub keepalive_interval: Duration,
    #[serde(with = "humantime_serde")]
    pub idle_timeout: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            min_connections: 1,
            max_connections: 4,
            max_streams_per_conn: 100,
            keepalive_interval: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(120),
        }
    }
}

/// Identifies where `UpstreamsConfig` came from and whether hot reload is allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamsSource {
    ExternalFile(PathBuf),
    Inline,
}

impl UpstreamsSource {
    pub fn is_reloadable(&self) -> bool {
        matches!(self, UpstreamsSource::ExternalFile(_))
    }

    pub fn path(&self) -> Option<&Path> {
        match self {
            UpstreamsSource::ExternalFile(p) => Some(p.as_path()),
            UpstreamsSource::Inline => None,
        }
    }
}

/// Fully validated client configuration together with resolved upstream configuration.
#[derive(Debug, Clone)]
pub struct ResolvedClientConfig {
    pub main: ClientConfig,
    pub upstreams_source: UpstreamsSource,
    pub upstreams: UpstreamsConfig,
    /// Raw bytes read from `upstreams_file` at startup (only populated in external file mode)
    /// so `UpstreamsReloader` compares against the exact loaded snapshot without a TOCTOU re-read.
    pub initial_upstreams_bytes: Option<Vec<u8>>,
}

impl ClientConfig {
    /// Loads and validates a client TOML configuration file from disk.
    pub fn load_from_file(path: &Path) -> Result<ResolvedClientConfig> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            Error::Config(format!(
                "failed to read client config '{}': {e}",
                path.display()
            ))
        })?;
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Self::parse_and_resolve(&raw, base_dir)
    }

    /// Parses client TOML text and resolves external `upstreams_file` (relative to `base_dir`)
    /// or inline `upstreams`.
    pub fn parse_and_resolve(toml_str: &str, base_dir: &Path) -> Result<ResolvedClientConfig> {
        let mut main: ClientConfig = toml::from_str(toml_str)
            .map_err(|e| Error::Config(format!("failed to parse client config TOML: {e}")))?;

        main.validate_base()?;
        if let Some(dns) = &mut main.dns
            && let Some(path) = &dns.ca_cert
        {
            dns.ca_cert = Some(resolve_relative_path(base_dir, path));
        }

        if let Some(hook) = &mut main.reload.pre_check_hook
            && let Some(dir) = &hook.working_dir
        {
            hook.working_dir = Some(resolve_relative_path(base_dir, dir));
        }

        let (source, upstreams, initial_upstreams_bytes) = match (
            &main.upstreams_file,
            main.upstreams.is_empty(),
        ) {
            (Some(_), false) => {
                return Err(Error::Config(
                        "cannot configure both 'upstreams_file' and inline 'upstreams'; use 'upstreams_file' for hot-reloadable upstreams or inline 'upstreams' for static config".into(),
                    ));
            }
            (None, true) => {
                return Err(Error::Config(
                        "must configure either 'upstreams_file' or at least one inline [[upstreams]] entry".into(),
                    ));
            }
            (Some(rel_path), true) => {
                if main.routing.is_some() {
                    return Err(Error::Config(
                            "when 'upstreams_file' is configured, place [routing] inside the external upstreams file instead of the main config".into(),
                        ));
                }
                let resolved_path = resolve_relative_path(base_dir, rel_path);
                let (upstreams, raw_bytes) =
                    UpstreamsConfig::load_from_file_with_bytes(&resolved_path)?;
                main.upstreams_file = Some(resolved_path.clone());
                (
                    UpstreamsSource::ExternalFile(resolved_path),
                    upstreams,
                    Some(raw_bytes),
                )
            }
            (None, false) => {
                let mut upstreams = UpstreamsConfig {
                    routing: main.routing.clone().unwrap_or_default(),
                    upstreams: main.upstreams.clone(),
                };
                upstreams.resolve_paths(base_dir);
                upstreams.validate()?;
                (UpstreamsSource::Inline, upstreams, None)
            }
        };

        Ok(ResolvedClientConfig {
            main,
            upstreams_source: source,
            upstreams,
            initial_upstreams_bytes,
        })
    }

    pub fn validate_base(&self) -> Result<()> {
        if let Some(dns) = &self.dns {
            dns.validate()?;
        }
        if self.inbounds.is_empty() && self.iptables.enabled {
            return Err(Error::Config(
                "automatic iptables requires a transparent inbound".into(),
            ));
        }
        if self.inbounds.is_empty() && self.dns.is_none() {
            return Err(Error::Config(
                "at least one [[inbounds]] listener or [dns] must be configured".into(),
            ));
        }

        let mut names = HashSet::new();
        let mut addrs = HashSet::new();
        for inbound in &self.inbounds {
            if inbound.name.trim().is_empty() {
                return Err(Error::Config("inbound name cannot be empty".into()));
            }
            if !names.insert(inbound.name.clone()) {
                return Err(Error::Config(format!(
                    "duplicate inbound name '{}'",
                    inbound.name
                )));
            }
            if inbound.listen.port() != 0 && !addrs.insert(inbound.listen) {
                return Err(Error::Config(format!(
                    "duplicate inbound listen address '{}'",
                    inbound.listen
                )));
            }
            if inbound.mode == InboundMode::Socks5 {
                if inbound.sniff.enabled {
                    return Err(Error::Config("disable sniffing on SOCKS5 inbounds".into()));
                }
                inbound
                    .socks5
                    .as_ref()
                    .unwrap_or(&Socks5Config::default())
                    .validate(inbound.listen)?;
            } else if inbound.socks5.is_some() {
                return Err(Error::Config(
                    "[inbounds.socks5] requires mode = \"socks5\"".into(),
                ));
            }
            if inbound.mode == InboundMode::Http && inbound.sniff.enabled {
                return Err(Error::Config(
                    "HTTP proxy targets come from the request; disable sniffing on this inbound"
                        .into(),
                ));
            }
            if inbound.sniff.enabled && inbound.sniff.protocols.is_empty() {
                return Err(Error::Config(format!(
                    "inbound '{}' has sniff enabled but no sniff protocols configured",
                    inbound.name
                )));
            }
        }

        if self.relay.buffer_size < 1024 {
            return Err(Error::Config(
                "relay.buffer_size must be at least 1024 bytes".into(),
            ));
        }

        if let Some(interval) = self.reload.check_interval
            && interval.is_zero()
        {
            return Err(Error::Config(
                "reload.check_interval must be greater than 0".into(),
            ));
        }

        if let Some(hook) = &self.reload.pre_check_hook {
            if hook.command.trim().is_empty() {
                return Err(Error::Config(
                    "reload.pre_check_hook.command cannot be empty".into(),
                ));
            }
            if hook.shell == Some(true) && !hook.args.is_empty() {
                return Err(Error::Config(
                    "reload.pre_check_hook.args cannot be set when shell = true".into(),
                ));
            }
            if hook.timeout.is_zero() {
                return Err(Error::Config(
                    "reload.pre_check_hook.timeout must be greater than 0".into(),
                ));
            }
            if let Some(dir) = &hook.working_dir
                && dir.as_os_str().to_string_lossy().trim().is_empty()
            {
                return Err(Error::Config(
                    "reload.pre_check_hook.working_dir cannot be empty".into(),
                ));
            }
            for key in hook.env.keys() {
                if key.trim().is_empty() || key.contains('=') || key.contains('\0') {
                    return Err(Error::Config(format!(
                        "reload.pre_check_hook.env contains invalid variable name '{key}'"
                    )));
                }
            }
        }

        if self.iptables.chain_prefix.trim().is_empty()
            || !self
                .iptables
                .chain_prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(Error::Config(
                "iptables.chain_prefix must be non-empty alphanumeric/'_'/'-'".into(),
            ));
        }

        if self.iptables.tproxy_mark == 0 {
            return Err(Error::Config(
                "iptables.tproxy_mark must be non-zero".into(),
            ));
        }
        if self.iptables.tproxy_route_table == 0 {
            return Err(Error::Config(
                "iptables.tproxy_route_table must be non-zero".into(),
            ));
        }

        Ok(())
    }
}

impl UpstreamsConfig {
    /// Loads, resolves relative TLS file paths, and validates an external `upstreams.toml`.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        Self::load_from_file_with_bytes(path).map(|(cfg, _)| cfg)
    }

    /// Loads and validates an external `upstreams.toml`, also returning the exact raw bytes read.
    pub fn load_from_file_with_bytes(path: &Path) -> Result<(Self, Vec<u8>)> {
        let raw_bytes = std::fs::read(path).map_err(|e| {
            Error::Config(format!(
                "failed to read upstreams file '{}': {e}",
                path.display()
            ))
        })?;
        let raw = std::str::from_utf8(&raw_bytes).map_err(|e| {
            Error::Config(format!(
                "upstreams file '{}' is not valid UTF-8: {e}",
                path.display()
            ))
        })?;
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let cfg = Self::parse_str(raw, base_dir)?;
        Ok((cfg, raw_bytes))
    }

    pub fn parse_str(toml_str: &str, base_dir: &Path) -> Result<Self> {
        let mut cfg: UpstreamsConfig = toml::from_str(toml_str)
            .map_err(|e| Error::Config(format!("failed to parse upstreams TOML: {e}")))?;
        cfg.resolve_paths(base_dir);
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn resolve_paths(&mut self, base_dir: &Path) {
        for u in &mut self.upstreams {
            if let Some(p) = &u.tls.ca_cert {
                u.tls.ca_cert = Some(resolve_relative_path(base_dir, p));
            }
            if let Some(p) = &u.tls.client_cert {
                u.tls.client_cert = Some(resolve_relative_path(base_dir, p));
            }
            if let Some(p) = &u.tls.client_key {
                u.tls.client_key = Some(resolve_relative_path(base_dir, p));
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.upstreams.is_empty() {
            return Err(Error::Config(
                "upstreams config must contain at least one [[upstreams]] entry".into(),
            ));
        }

        if self.routing.failure_threshold == 0 {
            return Err(Error::Config(
                "routing.failure_threshold must be >= 1".into(),
            ));
        }
        self.routing.health_check.validate("routing.health_check")?;

        let mut names = HashSet::new();
        for u in &self.upstreams {
            if u.name.trim().is_empty() {
                return Err(Error::Config("upstream name cannot be empty".into()));
            }
            if !names.insert(u.name.clone()) {
                return Err(Error::Config(format!(
                    "duplicate upstream name '{}'",
                    u.name
                )));
            }
            // Validate host:port syntax.
            TargetAddr::parse_authority(&u.address).map_err(|e| {
                Error::Config(format!("upstream '{}' has invalid address: {e}", u.name))
            })?;

            if u.weight == 0 {
                return Err(Error::Config(format!(
                    "upstream '{}' weight must be >= 1",
                    u.name
                )));
            }
            if u.pool.min_connections == 0
                || u.pool.max_connections == 0
                || u.pool.min_connections > u.pool.max_connections
                || u.pool.max_streams_per_conn == 0
            {
                return Err(Error::Config(format!(
                    "upstream '{}' pool limits must satisfy 1 <= min_connections <= max_connections and max_streams_per_conn >= 1",
                    u.name
                )));
            }
            if u.tls.client_cert.is_some() != u.tls.client_key.is_some() {
                return Err(Error::Config(format!(
                    "upstream '{}' must configure both tls.client_cert and tls.client_key for mTLS",
                    u.name
                )));
            }
            let effective_hc = self
                .routing
                .health_check
                .apply_override(u.health_check.as_ref());
            effective_hc.validate(&format!("upstreams[{}].health_check", u.name))?;
        }
        Ok(())
    }
}

pub fn resolve_relative_path(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn inline_upstreams_disables_reload() {
        let toml = r#"
[[inbounds]]
name = "tproxy"
mode = "tproxy"
listen = "0.0.0.0:12345"

[[upstreams]]
name = "u1"
address = "127.0.0.1:8080"
protocol = "http1"
"#;
        let resolved = ClientConfig::parse_and_resolve(toml, Path::new(".")).unwrap();
        assert_eq!(resolved.upstreams_source, UpstreamsSource::Inline);
        assert!(!resolved.upstreams_source.is_reloadable());
        assert_eq!(resolved.upstreams.upstreams.len(), 1);
    }

    #[test]
    fn external_upstreams_file_enables_reload() {
        let dir = TempDir::new().unwrap();
        let up_path = dir.path().join("upstreams.toml");
        let mut f = std::fs::File::create(&up_path).unwrap();
        writeln!(
            f,
            r#"
[routing]
strategy = "round_robin"

[[upstreams]]
name = "h3-primary"
address = "proxy.example.com:443"
protocol = "http3"
fwmark = 1
"#
        )
        .unwrap();

        let main_toml = r#"
upstreams_file = "upstreams.toml"

[[inbounds]]
name = "redirect"
mode = "redirect"
listen = "127.0.0.1:12346"
"#;
        let resolved = ClientConfig::parse_and_resolve(main_toml, dir.path()).unwrap();
        assert!(resolved.upstreams_source.is_reloadable());
        assert_eq!(resolved.upstreams_source.path(), Some(up_path.as_path()));
        assert_eq!(
            resolved.upstreams.routing.strategy,
            BalanceStrategy::RoundRobin
        );
        assert_eq!(
            resolved.upstreams.upstreams[0].protocol,
            UpstreamProtocol::Http3
        );
    }

    #[test]
    fn reject_both_inline_and_external_upstreams() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("upstreams.toml"),
            r#"
[[upstreams]]
name = "u1"
address = "127.0.0.1:8080"
protocol = "http1"
"#,
        )
        .unwrap();

        let main_toml = r#"
upstreams_file = "upstreams.toml"

[[inbounds]]
name = "redirect"
mode = "redirect"
listen = "127.0.0.1:12346"

[[upstreams]]
name = "inline"
address = "127.0.0.1:8081"
protocol = "http1"
"#;
        let err = ClientConfig::parse_and_resolve(main_toml, dir.path()).unwrap_err();
        assert!(err.to_string().contains("cannot configure both"));
    }

    #[test]
    fn reject_mtls_with_only_cert() {
        let up_toml = r#"
[[upstreams]]
name = "u1"
address = "127.0.0.1:8443"
protocol = "http2"
[upstreams.tls]
client_cert = "/tmp/cert.pem"
"#;
        let err = UpstreamsConfig::parse_str(up_toml, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("mTLS"));
    }

    #[test]
    fn reject_misnested_upstreams_file_inside_log_section() {
        let bad_toml = r#"
[log]
level = "info"
upstreams_file = "upstreams.toml"

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "0.0.0.0:12345"
"#;
        let err = ClientConfig::parse_and_resolve(bad_toml, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn parse_and_validate_reload_hook_and_check_interval() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("upstreams.toml"),
            r#"
[[upstreams]]
name = "u1"
address = "127.0.0.1:8080"
protocol = "http1"
"#,
        )
        .unwrap();

        let main_toml = r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = true
debounce = "200ms"
check_interval = "45s"

[reload.pre_check_hook]
command = "./sync.sh"
args = ["--refresh"]
working_dir = "hooks"
timeout = "15s"
env = { MODE = "prod" }

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:12346"
"#;
        let resolved = ClientConfig::parse_and_resolve(main_toml, dir.path()).unwrap();
        assert_eq!(
            resolved.main.reload.check_interval,
            Some(Duration::from_secs(45))
        );
        let hook = resolved
            .main
            .reload
            .pre_check_hook
            .as_ref()
            .expect("pre_check_hook");
        assert_eq!(hook.command, "./sync.sh");
        assert_eq!(hook.args, vec!["--refresh"]);
        assert_eq!(hook.working_dir, Some(dir.path().join("hooks")));
        assert_eq!(hook.timeout, Duration::from_secs(15));
        assert_eq!(hook.env.get("MODE").map(String::as_str), Some("prod"));
    }

    #[test]
    fn reject_invalid_reload_hook_and_zero_check_interval() {
        let base_inbounds = r#"
[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:12346"

[[upstreams]]
name = "u1"
address = "127.0.0.1:8080"
protocol = "http1"
"#;

        let zero_interval = format!(
            r#"
[reload]
check_interval = "0s"
{base_inbounds}
"#
        );
        let err = ClientConfig::parse_and_resolve(&zero_interval, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("check_interval"));

        let empty_cmd = format!(
            r#"
[reload.pre_check_hook]
command = "   "
{base_inbounds}
"#
        );
        let err = ClientConfig::parse_and_resolve(&empty_cmd, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("command cannot be empty"));

        let zero_timeout = format!(
            r#"
[reload.pre_check_hook]
command = "true"
timeout = "0s"
{base_inbounds}
"#
        );
        let err = ClientConfig::parse_and_resolve(&zero_timeout, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("timeout"));

        let unknown_reload_field = format!(
            r#"
[reload]
check_intervl = "10s"
{base_inbounds}
"#
        );
        let err =
            ClientConfig::parse_and_resolve(&unknown_reload_field, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("unknown field"));

        let unknown_hook_field = format!(
            r#"
[reload.pre_check_hook]
command = "true"
workdir = "/tmp"
{base_inbounds}
"#
        );
        let err = ClientConfig::parse_and_resolve(&unknown_hook_field, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("unknown field"));

        let shell_with_args = format!(
            r#"
[reload.pre_check_hook]
command = "echo hi"
shell = true
args = ["--bad"]
{base_inbounds}
"#
        );
        let err = ClientConfig::parse_and_resolve(&shell_with_args, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("shell = true"));

        let empty_working_dir = format!(
            r#"
[reload.pre_check_hook]
command = "true"
working_dir = "  "
{base_inbounds}
"#
        );
        let err = ClientConfig::parse_and_resolve(&empty_working_dir, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("working_dir"));

        let bad_env_key = format!(
            r#"
[reload.pre_check_hook]
command = "true"
env = {{ "BAD=KEY" = "1" }}
{base_inbounds}
"#
        );
        let err = ClientConfig::parse_and_resolve(&bad_env_key, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("invalid variable name"));
    }

    #[test]
    fn health_check_defaults_and_per_upstream_overrides() {
        let up_toml = r#"
[routing]
strategy = "round_robin"

[routing.health_check]
enabled = true
interval = "10s"
unhealthy_interval = "3s"
timeout = "4s"
healthy_threshold = 2
unhealthy_threshold = 3

[[upstreams]]
name = "default-hc"
address = "127.0.0.1:8080"
protocol = "http1"

[[upstreams]]
name = "override-hc"
address = "127.0.0.1:8081"
protocol = "http2"
  [upstreams.health_check]
  mode = "handshake"
  interval = "20s"

[[upstreams]]
name = "disabled-hc"
address = "127.0.0.1:8082"
protocol = "http1"
  [upstreams.health_check]
  enabled = false
"#;
        let cfg = UpstreamsConfig::parse_str(up_toml, Path::new(".")).unwrap();
        assert!(cfg.routing.health_check.enabled);
        assert_eq!(cfg.routing.health_check.mode, HealthCheckMode::HttpGet);
        assert_eq!(cfg.routing.health_check.url, DEFAULT_HEALTH_CHECK_URL);
        assert_eq!(cfg.routing.health_check.expected_status, vec![200, 204]);
        assert!(cfg.routing.health_check.check_on_startup);

        let eff0 = cfg
            .routing
            .health_check
            .apply_override(cfg.upstreams[0].health_check.as_ref());
        assert!(eff0.enabled);
        assert_eq!(eff0.mode, HealthCheckMode::HttpGet);
        assert_eq!(eff0.url, "https://www.gstatic.com/generate_204");
        assert_eq!(eff0.effective_unhealthy_interval(), Duration::from_secs(3));

        let eff1 = cfg
            .routing
            .health_check
            .apply_override(cfg.upstreams[1].health_check.as_ref());
        assert!(eff1.enabled);
        assert_eq!(eff1.mode, HealthCheckMode::Handshake);
        assert_eq!(eff1.interval, Duration::from_secs(20));
        // Overriding `interval` without overriding `unhealthy_interval` resets inherited `unhealthy_interval`.
        assert_eq!(eff1.unhealthy_interval, None);
        assert_eq!(eff1.effective_unhealthy_interval(), Duration::from_secs(20));

        let eff2 = cfg
            .routing
            .health_check
            .apply_override(cfg.upstreams[2].health_check.as_ref());
        assert!(!eff2.enabled);
    }

    #[test]
    fn parse_http_probe_url_supports_http_https_ipv6_and_rejects_invalid() {
        let g = parse_http_probe_url(DEFAULT_HEALTH_CHECK_URL).unwrap();
        assert!(g.is_https);
        assert_eq!(g.target.to_authority(), "www.gstatic.com:443");
        assert_eq!(g.host_header, "www.gstatic.com");
        assert_eq!(g.path_and_query, "/generate_204");

        let custom = parse_http_probe_url("http://127.0.0.1:8888/healthz?probe=1").unwrap();
        assert!(!custom.is_https);
        assert_eq!(custom.target.to_authority(), "127.0.0.1:8888");
        assert_eq!(custom.host_header, "127.0.0.1:8888");
        assert_eq!(custom.path_and_query, "/healthz?probe=1");

        let query_only = parse_http_probe_url("http://example.com?probe=1").unwrap();
        assert_eq!(query_only.path_and_query, "/?probe=1");

        let frag_only = parse_http_probe_url("http://example.com#section").unwrap();
        assert_eq!(frag_only.path_and_query, "/");

        let ipv6 = parse_http_probe_url("http://[::1]:9000").unwrap();
        assert_eq!(ipv6.target.to_authority(), "[::1]:9000");
        assert_eq!(ipv6.host_header, "[::1]:9000");
        assert_eq!(ipv6.path_and_query, "/");

        assert!(parse_http_probe_url("ftp://example.com/a").is_err());
        let userinfo_err = parse_http_probe_url("http://user:secret_pw@example.com/").unwrap_err();
        assert!(!userinfo_err.to_string().contains("secret_pw"));
        assert!(parse_http_probe_url("http://example.com/\r\nX-Inject: 1").is_err());
        assert!(parse_http_probe_url("http://example.com:99999/healthz").is_err());
        assert!(parse_http_probe_url("http://example.com:abc/healthz").is_err());
        assert!(parse_http_probe_url("http://example.com:0/healthz").is_err());
        assert!(parse_http_probe_url("http://example.com/héllo").is_err());
        assert!(parse_http_probe_url("https://-bad.example.com/healthz").is_err());
    }

    #[test]
    fn reject_invalid_health_check_configs() {
        let missing_connect_target = r#"
[routing.health_check]
enabled = true
mode = "connect"

[[upstreams]]
name = "u1"
address = "127.0.0.1:8080"
protocol = "http1"
"#;
        let err = UpstreamsConfig::parse_str(missing_connect_target, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("target"));

        let empty_statuses = r#"
[routing.health_check]
enabled = true
mode = "http_get"
expected_status = []

[[upstreams]]
name = "u1"
address = "127.0.0.1:8080"
protocol = "http1"
"#;
        let err = UpstreamsConfig::parse_str(empty_statuses, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("expected_status"));

        let unknown_field = r#"
[routing.health_check]
enabled = true
unknown_key = 123

[[upstreams]]
name = "u1"
address = "127.0.0.1:8080"
protocol = "http1"
"#;
        let err = UpstreamsConfig::parse_str(unknown_field, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn balance_strategy_as_str_matches_serde() {
        for (variant, expected) in [
            (BalanceStrategy::Failover, "failover"),
            (BalanceStrategy::RoundRobin, "round_robin"),
            (BalanceStrategy::LeastConn, "least_conn"),
            (BalanceStrategy::Weighted, "weighted"),
        ] {
            assert_eq!(variant.as_str(), expected);
            let serialized = serde_json::to_string(&variant).unwrap();
            assert_eq!(serialized, format!("\"{expected}\""));
        }
    }
}
