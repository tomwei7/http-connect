pub mod balancer;
pub mod health;

use crate::client::config::{
    HealthCheckConfig, RoutingConfig, UpstreamConfig, UpstreamProtocol, UpstreamsConfig,
};
use crate::client::pool::PoolSnapshot;
use crate::client::pool::h2_pool::H2Pool;
use crate::client::pool::h3_pool::H3Pool;
use crate::client::upstream::balancer::{Balancer, CandidateMeta};
use crate::client::upstream::health::{
    ActiveHealthRuntime, InnerProbeTlsCache, ProbePlan, execute_http_get_over_tunnel,
};
pub use crate::client::upstream::health::{HealthCheckSnapshot, spawn_health_checks};
use crate::error::{Error, Result};
use crate::protocol::BoxTunnelStream;
use crate::protocol::auto::{build_auto_tls_config, connect_auto_tls};
use crate::protocol::h1::{build_https1_tls_config, connect_http1, connect_https1};
use crate::target::TargetAddr;
use crate::transport::socket::{SocketOptions, connect_tcp_host};
use crate::transport::tls::upstream_server_name;
use serde::Serialize;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;

enum UpstreamClient {
    Http1,
    Https1(Arc<rustls::ClientConfig>),
    H2(H2Pool),
    H3(H3Pool),
    Auto(Arc<rustls::ClientConfig>),
}

struct PassiveCircuitState {
    consecutive_failures: u32,
    unhealthy_until: Option<Instant>,
    /// Monotonically incremented each time the passive circuit breaker opens/extends.
    open_epoch: u64,
}

pub(crate) struct UpstreamRuntime {
    pub(crate) cfg: UpstreamConfig,
    client: UpstreamClient,
    pub(crate) active_health: Option<ActiveHealthRuntime>,
    passive: Mutex<PassiveCircuitState>,
    active_conns: Arc<AtomicUsize>,
    total_ok: AtomicU64,
    total_err: AtomicU64,
    avg_latency_ms: AtomicU64,
}

impl UpstreamRuntime {
    fn new(
        cfg: UpstreamConfig,
        global_hc: &HealthCheckConfig,
        tls_cache: &mut InnerProbeTlsCache,
    ) -> Result<Self> {
        let client = match cfg.protocol {
            UpstreamProtocol::Http1 => UpstreamClient::Http1,
            UpstreamProtocol::Https1 => UpstreamClient::Https1(build_https1_tls_config(&cfg)?),
            UpstreamProtocol::Http2 | UpstreamProtocol::H2c => {
                UpstreamClient::H2(H2Pool::new(cfg.clone())?)
            }
            UpstreamProtocol::Http3 => UpstreamClient::H3(H3Pool::new(cfg.clone())?),
            UpstreamProtocol::Auto => UpstreamClient::Auto(build_auto_tls_config(&cfg)?),
        };
        let effective_hc = global_hc.apply_override(cfg.health_check.as_ref());
        let active_health = if effective_hc.enabled {
            Some(ActiveHealthRuntime::new(effective_hc, tls_cache)?)
        } else {
            None
        };
        Ok(Self {
            cfg,
            client,
            active_health,
            passive: Mutex::new(PassiveCircuitState {
                consecutive_failures: 0,
                unhealthy_until: None,
                open_epoch: 0,
            }),
            active_conns: Arc::new(AtomicUsize::new(0)),
            total_ok: AtomicU64::new(0),
            total_err: AtomicU64::new(0),
            avg_latency_ms: AtomicU64::new(0),
        })
    }

    pub(crate) fn is_active_healthy(&self) -> bool {
        self.active_health
            .as_ref()
            .is_none_or(ActiveHealthRuntime::is_healthy)
    }

    pub(crate) fn is_passive_healthy(&self) -> bool {
        let st = self.passive.lock().unwrap_or_else(|e| e.into_inner());
        st.unhealthy_until
            .is_none_or(|until| Instant::now() >= until)
    }

    /// Returns `Some(open_epoch)` if the passive circuit breaker is currently open, else `None`.
    pub(crate) fn passive_open_epoch(&self) -> Option<u64> {
        let st = self.passive.lock().unwrap_or_else(|e| e.into_inner());
        if st
            .unhealthy_until
            .is_some_and(|until| Instant::now() < until)
        {
            Some(st.open_epoch)
        } else {
            None
        }
    }

    pub(crate) fn is_healthy(&self) -> bool {
        self.is_active_healthy() && self.is_passive_healthy()
    }

    /// Resets the passive circuit breaker ONLY if it is still open for `expected_epoch`.
    /// Never modifies passive failure counts while the circuit is closed.
    pub(crate) fn clear_passive_circuit_breaker(&self, expected_epoch: u64) -> bool {
        let mut st = self.passive.lock().unwrap_or_else(|e| e.into_inner());
        let is_open_for_epoch = st.open_epoch == expected_epoch
            && st
                .unhealthy_until
                .is_some_and(|until| Instant::now() < until);
        if is_open_for_epoch {
            st.unhealthy_until = None;
            st.consecutive_failures = 0;
            true
        } else {
            false
        }
    }

    fn record_success(&self, latency_ms: u64) {
        {
            let mut st = self.passive.lock().unwrap_or_else(|e| e.into_inner());
            st.consecutive_failures = 0;
            st.unhealthy_until = None;
        }
        self.total_ok.fetch_add(1, Ordering::Relaxed);
        // Simple exponential moving average (alpha = 0.25)
        let prev = self.avg_latency_ms.load(Ordering::Relaxed);
        let next = if prev == 0 {
            latency_ms
        } else {
            (prev * 3 + latency_ms) / 4
        };
        self.avg_latency_ms.store(next, Ordering::Relaxed);
    }

    fn record_failure(&self, threshold: u32, cooldown: Duration) {
        self.total_err.fetch_add(1, Ordering::Relaxed);
        let mut st = self.passive.lock().unwrap_or_else(|e| e.into_inner());
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if st.consecutive_failures >= threshold {
            st.unhealthy_until = Some(Instant::now() + cooldown);
            st.open_epoch = st.open_epoch.saturating_add(1);
            let failures = st.consecutive_failures;
            drop(st);
            tracing::warn!(
                upstream = %self.cfg.name,
                failures,
                cooldown_secs = cooldown.as_secs(),
                "upstream circuit breaker opened"
            );
        }
    }

    fn pool_snapshot(&self) -> PoolSnapshot {
        match &self.client {
            UpstreamClient::H2(p) => p.snapshot(),
            UpstreamClient::H3(p) => p.snapshot(),
            _ => PoolSnapshot::default(),
        }
    }

    async fn connect(&self, target: &TargetAddr) -> Result<(BoxTunnelStream, &'static str)> {
        match &self.client {
            UpstreamClient::Http1 => Ok((connect_http1(&self.cfg, target).await?, "http1")),
            UpstreamClient::Https1(tls) => Ok((
                connect_https1(&self.cfg, target, tls.clone()).await?,
                "https1",
            )),
            UpstreamClient::H2(pool) => {
                Ok((pool.open_tunnel(target).await?, self.cfg.protocol.as_str()))
            }
            UpstreamClient::H3(pool) => Ok((pool.open_tunnel(target).await?, "http3")),
            UpstreamClient::Auto(tls) => connect_auto_tls(&self.cfg, target, tls.clone()).await,
        }
    }

    /// Executes a single active health check probe without affecting business traffic counters
    /// or closed passive circuit-breaker failure counts.
    pub(crate) async fn run_active_probe(&self, hc: &ActiveHealthRuntime) -> Result<()> {
        let timeout = hc.cfg.timeout;
        match &hc.plan {
            ProbePlan::Handshake => self.probe_handshake(timeout).await,
            ProbePlan::Connect { target } => tokio::time::timeout(timeout, async {
                let (mut stream, _) = self.connect(target).await?;
                let _ = stream.shutdown().await;
                Ok(())
            })
            .await
            .map_err(|_| Error::Timeout("CONNECT health check timed out".into()))?,
            ProbePlan::HttpGet {
                parsed,
                expected_status,
                inner_tls,
            } => tokio::time::timeout(timeout, async {
                let (stream, _) = self.connect(&parsed.target).await?;
                execute_http_get_over_tunnel(stream, parsed, expected_status, inner_tls.clone())
                    .await
            })
            .await
            .map_err(|_| Error::Timeout("HTTP GET health check timed out".into()))?,
        }
    }

    async fn probe_handshake(&self, timeout: Duration) -> Result<()> {
        match &self.client {
            UpstreamClient::Http1 => tokio::time::timeout(timeout, async {
                let sock_opts = SocketOptions {
                    fwmark: self.cfg.fwmark,
                    interface: self.cfg.interface.clone(),
                    connect_timeout: timeout,
                    tcp_keepalive: false,
                };
                let mut stream = connect_tcp_host(&self.cfg.address, &sock_opts).await?;
                let _ = stream.shutdown().await;
                Ok(())
            })
            .await
            .map_err(|_| Error::Timeout("TCP handshake health check timed out".into()))?,
            UpstreamClient::Https1(tls) | UpstreamClient::Auto(tls) => {
                tokio::time::timeout(timeout, async {
                    let sock_opts = SocketOptions {
                        fwmark: self.cfg.fwmark,
                        interface: self.cfg.interface.clone(),
                        connect_timeout: timeout,
                        tcp_keepalive: false,
                    };
                    let tcp = connect_tcp_host(&self.cfg.address, &sock_opts).await?;
                    let server_name =
                        upstream_server_name(&self.cfg.address, self.cfg.tls.sni.as_deref())?;
                    let mut tls_stream = TlsConnector::from(tls.clone())
                        .connect(server_name, tcp)
                        .await
                        .map_err(|e| Error::Tls(format!("TLS handshake probe failed: {e}")))?;
                    let _ = tls_stream.shutdown().await;
                    Ok(())
                })
                .await
                .map_err(|_| Error::Timeout("TLS handshake health check timed out".into()))?
            }
            UpstreamClient::H2(pool) => pool.probe_handshake(timeout).await,
            UpstreamClient::H3(pool) => pool.probe_handshake(timeout).await,
        }
    }
}

/// RAII guard decrementing an upstream's active connection count when the tunnel closes.
pub struct UpstreamConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for UpstreamConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Established tunnel plus metadata returned by `UpstreamManager::connect`.
pub struct ConnectedTunnel {
    pub stream: BoxTunnelStream,
    pub upstream_name: String,
    pub upstream_addr: String,
    pub protocol: &'static str,
    pub connect_ms: u64,
    pub retries: usize,
    pub _guard: UpstreamConnGuard,
}

/// Live health & pool snapshot exposed to the Web Dashboard and Prometheus metrics.
#[derive(Debug, Clone, Serialize)]
pub struct UpstreamSnapshot {
    pub name: String,
    pub address: String,
    pub protocol: String,
    pub weight: u32,
    pub healthy: bool,
    pub health_status: String,
    pub consecutive_failures: u32,
    pub active_connections: usize,
    pub total_ok: u64,
    pub total_err: u64,
    pub avg_latency_ms: u64,
    pub pool: PoolSnapshot,
    pub health_check: Option<HealthCheckSnapshot>,
}

/// Manages one or more upstream HTTP CONNECT proxies with load balancing,
/// circuit breaking, active health checking, and automatic connect-phase retry/failover.
pub struct UpstreamManager {
    routing: RoutingConfig,
    pub(crate) upstreams: Vec<UpstreamRuntime>,
    balancer: Balancer,
}

impl UpstreamManager {
    pub fn from_config(cfg: &UpstreamsConfig) -> Result<Self> {
        cfg.validate()?;
        let mut upstreams = Vec::with_capacity(cfg.upstreams.len());
        let mut inner_tls_cache = InnerProbeTlsCache::default();
        for u in &cfg.upstreams {
            upstreams.push(UpstreamRuntime::new(
                u.clone(),
                &cfg.routing.health_check,
                &mut inner_tls_cache,
            )?);
        }
        Ok(Self {
            routing: cfg.routing.clone(),
            upstreams,
            balancer: Balancer::default(),
        })
    }

    pub fn routing(&self) -> &RoutingConfig {
        &self.routing
    }

    pub fn len(&self) -> usize {
        self.upstreams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.upstreams.is_empty()
    }

    /// Selects an upstream according to the configured strategy and establishes a CONNECT
    /// tunnel to `target`, retrying across other upstreams on failure up to `routing.max_retries`.
    pub async fn connect(&self, target: &TargetAddr) -> Result<ConnectedTunnel> {
        self.connect_with_deadline(target, None, |_| {}).await
    }

    /// A caller with an end-to-end deadline must leave time for remaining proxy candidates.
    pub(crate) async fn connect_with_deadline(
        &self,
        target: &TargetAddr,
        deadline: Option<tokio::time::Instant>,
        mut on_attempt: impl FnMut(&str),
    ) -> Result<ConnectedTunnel> {
        let metas: Vec<CandidateMeta> = self
            .upstreams
            .iter()
            .enumerate()
            .map(|(i, u)| CandidateMeta {
                index: i,
                weight: u.cfg.weight,
                active_conns: u.active_conns.load(Ordering::Relaxed),
                healthy: u.is_healthy(),
            })
            .collect();

        let order = self
            .balancer
            .ordered_candidates(self.routing.strategy, &metas);

        let max_attempts = self.routing.max_retries.saturating_add(1).min(order.len());
        let mut last_err: Option<Error> = None;

        for (attempt, &idx) in order.iter().take(max_attempts).enumerate() {
            let u = &self.upstreams[idx];
            let start = Instant::now();
            let connect = async {
                on_attempt(&u.cfg.name);
                u.connect(target).await
            };
            let connection = if let Some(deadline) = deadline {
                let now = tokio::time::Instant::now();
                let remaining = deadline.saturating_duration_since(now);
                if remaining.is_zero() {
                    break;
                }
                let candidates = u32::try_from(max_attempts - attempt).unwrap_or(u32::MAX);
                let attempt_deadline = now + remaining / candidates;
                tokio::time::timeout_at(attempt_deadline, connect)
                    .await
                    .unwrap_or_else(|_| {
                        Err(Error::Timeout(
                            "proxy CONNECT exceeded its query budget".into(),
                        ))
                    })
            } else {
                connect.await
            };
            match connection {
                Ok((stream, protocol)) => {
                    let connect_ms = start.elapsed().as_millis() as u64;
                    u.record_success(connect_ms);
                    u.active_conns.fetch_add(1, Ordering::Relaxed);
                    return Ok(ConnectedTunnel {
                        stream,
                        upstream_name: u.cfg.name.clone(),
                        upstream_addr: u.cfg.address.clone(),
                        protocol,
                        connect_ms,
                        retries: attempt,
                        _guard: UpstreamConnGuard {
                            counter: u.active_conns.clone(),
                        },
                    });
                }
                Err(e) => {
                    if is_target_level_rejection(&e) {
                        tracing::debug!(
                            upstream = %u.cfg.name,
                            target = %target,
                            error = %e,
                            "upstream rejected target (4xx); not tripping upstream circuit breaker"
                        );
                        return Err(e);
                    }
                    tracing::warn!(
                        upstream = %u.cfg.name,
                        target = %target,
                        attempt = attempt + 1,
                        error = %e,
                        "upstream CONNECT attempt failed"
                    );
                    u.record_failure(self.routing.failure_threshold, self.routing.cooldown);
                    last_err = Some(e);
                }
            }
        }

        Err(last_err
            .unwrap_or_else(|| Error::NoHealthyUpstream("all upstream attempts exhausted".into())))
    }

    /// Returns a consistent point-in-time snapshot of all configured upstreams.
    pub fn snapshots(&self) -> Vec<UpstreamSnapshot> {
        let now = Instant::now();
        self.upstreams
            .iter()
            .map(|u| {
                let hc_snap = u.active_health.as_ref().map(ActiveHealthRuntime::snapshot);
                let active_healthy = hc_snap.as_ref().is_none_or(|s| s.healthy);
                let (passive_healthy, consecutive_failures) = {
                    let st = u.passive.lock().unwrap_or_else(|e| e.into_inner());
                    let ok = st.unhealthy_until.is_none_or(|until| now >= until);
                    (ok, st.consecutive_failures)
                };
                let healthy = active_healthy && passive_healthy;
                let health_status = if !active_healthy {
                    "unhealthy"
                } else if !passive_healthy {
                    "circuit_open"
                } else {
                    "healthy"
                };
                UpstreamSnapshot {
                    name: u.cfg.name.clone(),
                    address: u.cfg.address.clone(),
                    protocol: u.cfg.protocol.as_str().to_string(),
                    weight: u.cfg.weight,
                    healthy,
                    health_status: health_status.to_string(),
                    consecutive_failures,
                    active_connections: u.active_conns.load(Ordering::Relaxed),
                    total_ok: u.total_ok.load(Ordering::Relaxed),
                    total_err: u.total_err.load(Ordering::Relaxed),
                    avg_latency_ms: u.avg_latency_ms.load(Ordering::Relaxed),
                    pool: u.pool_snapshot(),
                    health_check: hc_snap,
                }
            })
            .collect()
    }
}

/// Returns `true` when an error is a target-level HTTP 4xx rejection from a healthy upstream proxy
/// (e.g. `403 Forbidden` due to ACL or `400 Bad Request`), which should NOT trip the upstream
/// circuit breaker or be retried on other upstreams.
fn is_target_level_rejection(err: &Error) -> bool {
    matches!(
        err,
        Error::ConnectRejected { status, .. }
            if (400..500).contains(status) && !matches!(*status, 407 | 408 | 429)
    )
}
