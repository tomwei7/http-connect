pub mod balancer;

use crate::client::config::{RoutingConfig, UpstreamConfig, UpstreamProtocol, UpstreamsConfig};
use crate::client::pool::PoolSnapshot;
use crate::client::pool::h2_pool::H2Pool;
use crate::client::pool::h3_pool::H3Pool;
use crate::client::upstream::balancer::{Balancer, CandidateMeta};
use crate::error::{Error, Result};
use crate::protocol::BoxTunnelStream;
use crate::protocol::auto::{build_auto_tls_config, connect_auto_tls};
use crate::protocol::h1::{build_https1_tls_config, connect_http1, connect_https1};
use crate::target::TargetAddr;
use serde::Serialize;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

enum UpstreamClient {
    Http1,
    Https1(Arc<rustls::ClientConfig>),
    H2(H2Pool),
    H3(H3Pool),
    Auto(Arc<rustls::ClientConfig>),
}

struct UpstreamRuntime {
    cfg: UpstreamConfig,
    client: UpstreamClient,
    consecutive_failures: AtomicU32,
    unhealthy_until: Mutex<Option<Instant>>,
    active_conns: Arc<AtomicUsize>,
    total_ok: AtomicU64,
    total_err: AtomicU64,
    avg_latency_ms: AtomicU64,
}

impl UpstreamRuntime {
    fn new(cfg: UpstreamConfig) -> Result<Self> {
        let client = match cfg.protocol {
            UpstreamProtocol::Http1 => UpstreamClient::Http1,
            UpstreamProtocol::Https1 => UpstreamClient::Https1(build_https1_tls_config(&cfg)?),
            UpstreamProtocol::Http2 | UpstreamProtocol::H2c => {
                UpstreamClient::H2(H2Pool::new(cfg.clone())?)
            }
            UpstreamProtocol::Http3 => UpstreamClient::H3(H3Pool::new(cfg.clone())?),
            UpstreamProtocol::Auto => UpstreamClient::Auto(build_auto_tls_config(&cfg)?),
        };
        Ok(Self {
            cfg,
            client,
            consecutive_failures: AtomicU32::new(0),
            unhealthy_until: Mutex::new(None),
            active_conns: Arc::new(AtomicUsize::new(0)),
            total_ok: AtomicU64::new(0),
            total_err: AtomicU64::new(0),
            avg_latency_ms: AtomicU64::new(0),
        })
    }

    fn is_healthy(&self) -> bool {
        if let Ok(guard) = self.unhealthy_until.lock()
            && let Some(until) = *guard
        {
            return Instant::now() >= until;
        }
        true
    }

    fn record_success(&self, latency_ms: u64) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        if let Ok(mut guard) = self.unhealthy_until.lock() {
            *guard = None;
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
        let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= threshold
            && let Ok(mut guard) = self.unhealthy_until.lock()
        {
            *guard = Some(Instant::now() + cooldown);
            tracing::warn!(
                upstream = %self.cfg.name,
                failures = fails,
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
    pub consecutive_failures: u32,
    pub active_connections: usize,
    pub total_ok: u64,
    pub total_err: u64,
    pub avg_latency_ms: u64,
    pub pool: PoolSnapshot,
}

/// Manages one or more upstream HTTP CONNECT proxies with load balancing,
/// circuit breaking, and automatic connect-phase retry/failover.
pub struct UpstreamManager {
    routing: RoutingConfig,
    upstreams: Vec<UpstreamRuntime>,
    balancer: Balancer,
}

impl UpstreamManager {
    pub fn from_config(cfg: &UpstreamsConfig) -> Result<Self> {
        cfg.validate()?;
        let mut upstreams = Vec::with_capacity(cfg.upstreams.len());
        for u in &cfg.upstreams {
            upstreams.push(UpstreamRuntime::new(u.clone())?);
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

        let max_attempts = (1 + self.routing.max_retries).min(order.len());
        let mut last_err: Option<Error> = None;

        for (attempt, &idx) in order.iter().take(max_attempts).enumerate() {
            let u = &self.upstreams[idx];
            let start = Instant::now();
            match u.connect(target).await {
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

    /// Returns a point-in-time snapshot of all configured upstreams.
    pub fn snapshots(&self) -> Vec<UpstreamSnapshot> {
        self.upstreams
            .iter()
            .map(|u| UpstreamSnapshot {
                name: u.cfg.name.clone(),
                address: u.cfg.address.clone(),
                protocol: u.cfg.protocol.as_str().to_string(),
                weight: u.cfg.weight,
                healthy: u.is_healthy(),
                consecutive_failures: u.consecutive_failures.load(Ordering::Relaxed),
                active_connections: u.active_conns.load(Ordering::Relaxed),
                total_ok: u.total_ok.load(Ordering::Relaxed),
                total_err: u.total_err.load(Ordering::Relaxed),
                avg_latency_ms: u.avg_latency_ms.load(Ordering::Relaxed),
                pool: u.pool_snapshot(),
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
