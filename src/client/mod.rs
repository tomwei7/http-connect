pub mod cli;
pub mod config;
pub mod dns;
pub mod inbound;
pub mod iptables;
pub mod pool;
pub mod reload;
pub mod sniff;
pub mod upstream;

use crate::admin::{AdminState, spawn_admin_server};
use crate::audit::{AuditEvent, AuditLogger};
use crate::client::config::{InboundConfig, InboundMode, ResolvedClientConfig};
use crate::client::inbound::{InboundConnection, InboundListener, http_proxy, socks5};
use crate::client::iptables::IptablesGuard;
use crate::client::reload::UpstreamsReloader;
use crate::client::sniff::sniff_stream;
use crate::client::upstream::{ConnectedTunnel, UpstreamManager};
use crate::error::{Error, Result};
use crate::metrics::{
    ActiveConnLabels, BytesLabels, DurationLabels, Metrics, ResultLabels, TotalConnLabels,
    UpstreamOnlyLabels, UpstreamProtoLabels,
};
use crate::protocol::BoxTunnelStream;
use crate::relay::{RelayCounters, RelayOptions, relay_bidirectional};
use crate::state::{ConnRegistry, NewConnMeta};
use crate::target::TargetAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Shared handle to `hc-client`'s running subsystems (used by both the CLI binary and integration tests).
pub struct ClientRuntime {
    pub cfg: ResolvedClientConfig,
    pub metrics: Arc<Metrics>,
    pub audit: Arc<AuditLogger>,
    pub registry: Arc<ConnRegistry>,
    pub reloader: Arc<UpstreamsReloader>,
    pub admin_addr: Option<SocketAddr>,
    pub dns_addr: Option<SocketAddr>,
    pub bound_inbounds: Vec<(String, SocketAddr)>,
    pub cancel: CancellationToken,
    iptables_guard: Option<IptablesGuard>,
    conn_tracker: TaskTracker,
    tasks: JoinSet<()>,
}

impl ClientRuntime {
    /// Initializes and starts `hc-client` (listeners, optional iptables, file watcher, admin/dashboard/metrics).
    pub async fn start(cfg: ResolvedClientConfig) -> Result<Self> {
        cfg.main.validate_base()?;
        crate::common_config::init_crypto_provider();

        let metrics = Metrics::new();
        let audit = AuditLogger::for_runtime(&cfg.main.audit, &metrics)?;

        let registry = Arc::new(ConnRegistry::new());
        let initial_upstreams = cfg.upstreams.clone();
        let initial_mgr =
            tokio::task::spawn_blocking(move || UpstreamManager::from_config(&initial_upstreams))
                .await
                .map_err(|e| Error::Config(format!("failed to initialize upstreams: {e}")))??;
        let cancel = CancellationToken::new();
        let conn_tracker = TaskTracker::new();
        let reloader = UpstreamsReloader::with_reload_config(
            cfg.upstreams_source.clone(),
            initial_mgr,
            cfg.initial_upstreams_bytes.clone(),
            &cfg.main.reload,
            cancel.clone(),
            metrics.clone(),
            audit.clone(),
        );

        // Bind all configured proxy inbounds BEFORE touching iptables so bind errors
        // never leave dangling firewall rules.
        let mut bound_listeners = Vec::with_capacity(cfg.main.inbounds.len());
        let mut bound_inbounds = Vec::with_capacity(cfg.main.inbounds.len());
        let mut resolved_inbounds = Vec::with_capacity(cfg.main.inbounds.len());
        let mut listener_labels = Vec::with_capacity(cfg.main.inbounds.len());

        for in_cfg in &cfg.main.inbounds {
            let listener = InboundListener::bind(in_cfg)?;
            let actual_addr = listener.local_addr();
            tracing::info!(
                name = %in_cfg.name,
                mode = %in_cfg.mode.as_str(),
                listen = %actual_addr,
                sniff = in_cfg.sniff.enabled,
                "hc-client inbound listener ready"
            );
            bound_inbounds.push((in_cfg.name.clone(), actual_addr));
            let mut resolved_cfg = in_cfg.clone();
            resolved_cfg.listen = actual_addr;
            resolved_inbounds.push(resolved_cfg.clone());
            listener_labels.push(format!(
                "{} ({} @ {})",
                in_cfg.name,
                in_cfg.mode.as_str(),
                actual_addr
            ));
            bound_listeners.push((resolved_cfg, listener));
        }

        let dns_listener = match &cfg.main.dns {
            Some(config) => Some(
                dns::Listener::bind(
                    config.clone(),
                    reloader.clone(),
                    metrics.clone(),
                    audit.clone(),
                )
                .await?,
            ),
            None => None,
        };
        let dns_addr = dns_listener.as_ref().map(|listener| listener.addr);
        if let Some(addr) = dns_addr {
            listener_labels.push(format!("DNS (UDP/TCP @ {addr})"));
        }

        // Install optional automatic iptables rules using the actual bound listener addresses.
        let iptables_guard = IptablesGuard::install(&cfg.main.iptables, &resolved_inbounds)?;

        // Start Admin / Web Dashboard / Prometheus /metrics server.
        let admin_state = AdminState {
            role: "hc-client",
            listeners: listener_labels,
            registry: registry.clone(),
            audit: audit.clone(),
            metrics: metrics.clone(),
            reloader: Some(reloader.clone()),
            auth_token: cfg.main.admin.auth_token.clone(),
            dashboard_enabled: cfg.main.admin.dashboard,
            metrics_enabled: cfg.main.admin.metrics,
        };
        let admin_addr = spawn_admin_server(&cfg.main.admin, admin_state, cancel.clone()).await?;

        // Spawn background subsystems & accept loops only after all fallible startup steps succeed
        // so early errors never leak watchers, hooks, or samplers.
        let mut tasks = JoinSet::new();
        if let Some(listener) = dns_listener {
            tasks.spawn(listener.run(cancel.clone()));
        }
        registry.spawn_rate_sampler(cancel.clone());
        reloader.start_health_checks();
        reloader.spawn_watchers(&cfg.main.reload, cancel.clone(), &mut tasks);
        let relay_opts = cfg.main.relay.to_relay_options();

        for (in_cfg, listener) in bound_listeners {
            let reloader = reloader.clone();
            let registry = registry.clone();
            let audit = audit.clone();
            let metrics = metrics.clone();
            let cancel = cancel.clone();
            let tracker = conn_tracker.clone();

            tasks.spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = listener.accept_connection() => res,
                    };
                    match accepted {
                        Ok(acc) => {
                            let in_cfg = in_cfg.clone();
                            let reloader = reloader.clone();
                            let registry = registry.clone();
                            let audit = audit.clone();
                            let metrics = metrics.clone();
                            let cancel = cancel.clone();
                            let children = tracker.clone();
                            tracker.spawn(async move {
                                match acc {
                                    InboundConnection::Transparent(acc) => {
                                        handle_client_stream(
                                            acc.stream,
                                            acc.peer_addr,
                                            acc.orig_dst,
                                            in_cfg,
                                            relay_opts,
                                            reloader,
                                            registry,
                                            audit,
                                            metrics,
                                            cancel,
                                        )
                                        .await
                                    }
                                    InboundConnection::Proxy(stream, peer_addr) => {
                                        let flow = ClientFlow {
                                            request_id: None,
                                            inbound: in_cfg,
                                            peer_addr,
                                            orig_dst: None,
                                            sniff_protocol: None,
                                            sniffed_host: None,
                                            relay_opts,
                                            reloader,
                                            registry,
                                            audit,
                                            metrics,
                                            cancel,
                                        };
                                        if flow.inbound.mode == InboundMode::Socks5 {
                                            socks5::serve(stream, flow).await;
                                        } else if let Err(error) = http_proxy::serve(stream, flow, children).await {
                                            tracing::debug!(%peer_addr, %error, "HTTP proxy connection ended");
                                        }
                                    }
                                }
                            });
                        }
                        Err(Error::LoopDetected(orig_dst)) => {
                            tracing::warn!(
                                inbound = %in_cfg.name,
                                orig_dst = %orig_dst,
                                "rejected transparent proxy self-loop connection"
                            );
                            let mut ev =
                                AuditEvent::new("client", "connection_rejected", "loop_rejected");
                            ev.inbound = Some(in_cfg.name.clone());
                            ev.mode = Some(in_cfg.mode.as_str().into());
                            ev.orig_dst = Some(orig_dst.to_string());
                            ev.error = Some("loop detected".into());
                            audit.record(ev);
                        }
                        Err(e) => {
                            tracing::warn!(
                                inbound = %in_cfg.name,
                                error = %e,
                                "inbound accept error"
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        }
                    }
                }
            });
        }

        Ok(Self {
            cfg,
            metrics,
            audit,
            registry,
            reloader,
            admin_addr,
            bound_inbounds,
            dns_addr,
            cancel,
            iptables_guard,
            conn_tracker,
            tasks,
        })
    }

    /// Gracefully shuts down accept loops, waits up to `shutdown_grace` for active tunnels and
    /// health-check probes to stop cleanly, and cleans up automatic iptables rules.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        self.conn_tracker.close();
        self.audit
            .finish_shutdown(self.cfg.main.relay.shutdown_grace, async {
                while self.tasks.join_next().await.is_some() {}
                self.reloader.wait_health_checks_stopped().await;
                self.conn_tracker.wait().await;
            })
            .await;
        if let Some(mut guard) = self.iptables_guard.take() {
            guard.cleanup();
        }
    }
}

/// Processes a single accepted inbound stream through sniffing -> upstream CONNECT -> bidirectional relay.
///
/// Exposed publicly so integration tests can feed synthetic streams directly into the full client pipeline.
#[allow(clippy::too_many_arguments)]
pub async fn handle_client_stream<S>(
    stream: S,
    peer_addr: SocketAddr,
    orig_dst: SocketAddr,
    inbound: InboundConfig,
    relay_opts: RelayOptions,
    reloader: Arc<UpstreamsReloader>,
    registry: Arc<ConnRegistry>,
    audit: Arc<AuditLogger>,
    metrics: Arc<Metrics>,
    cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let total_start = Instant::now();
    // 1. Optional TLS SNI / HTTP Host sniffing.
    let (prefixed_stream, target, sniff_outcome) =
        sniff_stream(stream, orig_dst, &inbound.sniff).await;

    metrics
        .sniff_total
        .get_or_create(&ResultLabels {
            result: sniff_outcome.protocol_label().to_string(),
        })
        .inc();

    let sniffed_host = sniff_outcome.host().map(|s| s.to_string());

    let flow = ClientFlow {
        request_id: None,
        inbound,
        peer_addr,
        orig_dst: Some(orig_dst),
        sniff_protocol: Some(sniff_outcome.protocol_label()),
        sniffed_host,
        relay_opts,
        reloader,
        registry,
        audit,
        metrics,
        cancel,
    };
    if let Ok(connected) = flow.connect(&target, total_start).await {
        flow.relay(
            std::future::ready(Ok(prefixed_stream)),
            target,
            connected,
            total_start,
        )
        .await;
    }
}

#[derive(Clone)]
struct ClientFlow {
    request_id: Option<String>,
    inbound: InboundConfig,
    peer_addr: SocketAddr,
    orig_dst: Option<SocketAddr>,
    sniff_protocol: Option<&'static str>,
    sniffed_host: Option<String>,
    relay_opts: RelayOptions,
    reloader: Arc<UpstreamsReloader>,
    registry: Arc<ConnRegistry>,
    audit: Arc<AuditLogger>,
    metrics: Arc<Metrics>,
    cancel: CancellationToken,
}

impl ClientFlow {
    async fn connect(&self, target: &TargetAddr, total_start: Instant) -> Result<ConnectedTunnel> {
        // 2. Acquire upstream CONNECT tunnel from the currently active (hot-reloadable) UpstreamManager.
        let mgr = self.reloader.current();
        match mgr.connect(target).await {
            Ok(c) => Ok(c),
            Err(e) => {
                tracing::warn!(
                    inbound = %self.inbound.name,
                    peer = %self.peer_addr,
                    target = %target,
                    error = %e,
                    "failed to establish upstream CONNECT tunnel"
                );
                self.metrics
                    .connections_total
                    .get_or_create(&TotalConnLabels {
                        inbound: self.inbound.name.clone(),
                        mode: self.inbound.mode.as_str().into(),
                        upstream: "none".into(),
                        protocol: "none".into(),
                        result: "connect_error".into(),
                    })
                    .inc();

                let mut ev = AuditEvent::new("client", "connect_failed", "upstream_error");
                ev.request_id.clone_from(&self.request_id);
                ev.inbound = Some(self.inbound.name.clone());
                ev.mode = Some(self.inbound.mode.as_str().into());
                ev.client_addr = Some(self.peer_addr.to_string());
                ev.orig_dst = self.orig_dst.map(|a| a.to_string());
                ev.sniff_protocol = self.sniff_protocol.map(str::to_owned);
                ev.sniffed_host = self.sniffed_host.clone();
                ev.target = Some(target.to_authority());
                ev.duration_ms = Some(total_start.elapsed().as_millis() as u64);
                ev.error = Some(e.to_string());
                self.audit.record(ev);
                Err(e)
            }
        }
    }

    async fn relay<S: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        downstream: impl Future<Output = Result<S>>,
        target: TargetAddr,
        connected: ConnectedTunnel,
        total_start: Instant,
    ) {
        let _ = self
            .with_tunnel(
                target,
                connected,
                total_start,
                |remote, counters, cancel| async move {
                    let stream = tokio::select! {
                        result = downstream => result?,
                        _ = cancel.cancelled() => return Err(Error::Terminated),
                    };
                    relay_bidirectional(stream, remote, self.relay_opts, counters, cancel)
                        .await
                        .map(|_| ())
                },
            )
            .await;
    }

    async fn with_tunnel<F, Fut>(
        &self,
        target: TargetAddr,
        connected: ConnectedTunnel,
        total_start: Instant,
        run: F,
    ) -> Result<()>
    where
        F: FnOnce(BoxTunnelStream, RelayCounters, CancellationToken) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        if connected.retries > 0 {
            self.metrics
                .upstream_retries_total
                .get_or_create(&UpstreamOnlyLabels {
                    upstream: connected.upstream_name.clone(),
                })
                .inc_by(connected.retries as u64);
        }

        self.metrics
            .upstream_handshake_duration_seconds
            .get_or_create(&UpstreamProtoLabels {
                upstream: connected.upstream_name.clone(),
                protocol: connected.protocol.to_string(),
            })
            .observe(connected.connect_ms as f64 / 1000.0);

        // 3. Register active connection & wire live Prometheus byte counters.
        // `conn_cancel` is a child token of `cancel`, so no extra watcher task is needed.
        let active_labels = ActiveConnLabels {
            inbound: self.inbound.name.clone(),
            mode: self.inbound.mode.as_str().into(),
            upstream: connected.upstream_name.clone(),
            protocol: connected.protocol.to_string(),
        };
        let active_gauge = self
            .metrics
            .connections_active
            .get_or_create(&active_labels)
            .clone();
        active_gauge.inc();

        let tx_counter = self
            .metrics
            .bytes_total
            .get_or_create(&BytesLabels {
                direction: "tx".into(),
                inbound: self.inbound.name.clone(),
                upstream: connected.upstream_name.clone(),
                protocol: connected.protocol.to_string(),
            })
            .clone();
        let rx_counter = self
            .metrics
            .bytes_total
            .get_or_create(&BytesLabels {
                direction: "rx".into(),
                inbound: self.inbound.name.clone(),
                upstream: connected.upstream_name.clone(),
                protocol: connected.protocol.to_string(),
            })
            .clone();

        let (conn_id, counters, conn_cancel) = self.registry.register(
            NewConnMeta {
                inbound: self.inbound.name.clone(),
                mode: self.inbound.mode.as_str().into(),
                client_addr: self.peer_addr.to_string(),
                orig_dst: self.orig_dst.map(|a| a.to_string()),
                sniffed_host: self.sniffed_host.clone(),
                target: target.to_authority(),
                upstream: Some(connected.upstream_name.clone()),
                username: None,
                protocol: connected.protocol.to_string(),
            },
            &self.cancel,
            Some(Arc::new(move |n| {
                tx_counter.inc_by(n);
            })),
            Some(Arc::new(move |n| {
                rx_counter.inc_by(n);
            })),
        );

        let relay_res = run(connected.stream, counters.clone(), conn_cancel).await;
        self.registry.unregister(conn_id);
        active_gauge.dec();
        drop(connected._guard);

        let duration_ms = total_start.elapsed().as_millis() as u64;
        let bytes_tx = counters.tx.load(Ordering::Relaxed);
        let bytes_rx = counters.rx.load(Ordering::Relaxed);

        let (result_label, event_name, status_str, err_msg) = match &relay_res {
            Ok(_) => ("ok", "connection_closed", "ok", None),
            Err(Error::Terminated) => (
                "terminated",
                "connection_terminated",
                "terminated",
                Some("terminated by admin/shutdown".into()),
            ),
            Err(Error::Timeout(m)) => ("timeout", "connection_closed", "timeout", Some(m.clone())),
            Err(e) => (
                "relay_error",
                "connection_closed",
                "error",
                Some(e.to_string()),
            ),
        };

        self.metrics
            .connections_total
            .get_or_create(&TotalConnLabels {
                inbound: self.inbound.name.clone(),
                mode: self.inbound.mode.as_str().into(),
                upstream: connected.upstream_name.clone(),
                protocol: connected.protocol.to_string(),
                result: result_label.into(),
            })
            .inc();
        self.metrics
            .connection_duration_seconds
            .get_or_create(&DurationLabels {
                inbound: self.inbound.name.clone(),
                upstream: connected.upstream_name.clone(),
                protocol: connected.protocol.to_string(),
            })
            .observe(duration_ms as f64 / 1000.0);

        let mut ev = AuditEvent::new("client", event_name, status_str);
        ev.request_id.clone_from(&self.request_id);
        ev.conn_id = Some(conn_id);
        ev.inbound = Some(self.inbound.name.clone());
        ev.mode = Some(self.inbound.mode.as_str().into());
        ev.client_addr = Some(self.peer_addr.to_string());
        ev.orig_dst = self.orig_dst.map(|a| a.to_string());
        ev.sniff_protocol = self.sniff_protocol.map(str::to_owned);
        ev.sniffed_host = self.sniffed_host.clone();
        ev.target = Some(target.to_authority());
        ev.upstream = Some(connected.upstream_name);
        ev.protocol = Some(connected.protocol.to_string());
        ev.connect_ms = Some(connected.connect_ms);
        ev.duration_ms = Some(duration_ms);
        ev.bytes_tx = Some(bytes_tx);
        ev.bytes_rx = Some(bytes_rx);
        ev.error = err_msg;
        self.audit.record(ev);
        relay_res
    }
}
