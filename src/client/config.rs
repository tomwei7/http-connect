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
    Redirect,
    Tproxy,
}

impl InboundMode {
    pub fn as_str(&self) -> &'static str {
        match self {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub strategy: BalanceStrategy,
    pub max_retries: usize,
    pub failure_threshold: u32,
    #[serde(with = "humantime_serde")]
    pub cooldown: Duration,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            strategy: BalanceStrategy::Failover,
            max_retries: 2,
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        }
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
        if self.inbounds.is_empty() {
            return Err(Error::Config(
                "at least one [[inbounds]] listener must be configured".into(),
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
}
