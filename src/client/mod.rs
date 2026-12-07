pub mod cli;
pub mod config;
pub mod inbound;
pub mod iptables;
pub mod pool;
pub mod reload;
pub mod sniff;
pub mod upstream;

use crate::admin::{AdminState, spawn_admin_server};
use crate::audit::{AuditEvent, AuditLogger};
use crate::client::config::{InboundConfig, ResolvedClientConfig};
use crate::client::inbound::InboundListener;
use crate::client::iptables::IptablesGuard;
use crate::client::reload::UpstreamsReloader;
use crate::client::sniff::sniff_stream;
use crate::client::upstream::UpstreamManager;
use crate::error::{Error, Result};
use crate::metrics::{
    ActiveConnLabels, BytesLabels, DurationLabels, EventLabels, Metrics, ResultLabels,
    TotalConnLabels, UpstreamOnlyLabels, UpstreamProtoLabels,
};
use crate::relay::{RelayOptions, relay_bidirectional};
use crate::state::{ConnRegistry, NewConnMeta};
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
    pub bound_inbounds: Vec<(String, SocketAddr)>,
    pub cancel: CancellationToken,
    iptables_guard: Option<IptablesGuard>,
    conn_tracker: TaskTracker,
    tasks: JoinSet<()>,
}

impl ClientRuntime {
    /// Initializes and starts `hc-client` (listeners, optional iptables, file watcher, admin/dashboard/metrics).
    pub async fn start(cfg: ResolvedClientConfig) -> Result<Self> {
        crate::common_config::init_crypto_provider();

        let metrics = Metrics::new();
        let m_emit = metrics.clone();
        let m_drop = metrics.clone();
        let audit = AuditLogger::new(
            &cfg.main.audit,
            Some(Arc::new(move |ev: &str| {
                m_emit
                    .audit_events_total
                    .get_or_create(&EventLabels {
                        event: ev.to_string(),
                    })
                    .inc();
            })),
            Some(Arc::new(move || {
                m_drop.audit_dropped_total.inc();
            })),
        )?;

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

        // Bind all configured transparent proxy inbounds BEFORE touching iptables so bind errors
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
                        res = listener.accept() => res,
                    };
                    match accepted {
                        Ok(acc) => {
                            let in_cfg = in_cfg.clone();
                            let reloader = reloader.clone();
                            let registry = registry.clone();
                            let audit = audit.clone();
                            let metrics = metrics.clone();
                            let cancel = cancel.clone();
                            tracker.spawn(async move {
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
                                .await;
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
        let grace = self.cfg.main.relay.shutdown_grace;
        let _ = tokio::time::timeout(grace, async {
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
    let mode_str = inbound.mode.as_str().to_string();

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

    // 2. Acquire upstream CONNECT tunnel from the currently active (hot-reloadable) UpstreamManager.
    let mgr = reloader.current();
    let connected = match mgr.connect(&target).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                inbound = %inbound.name,
                peer = %peer_addr,
                target = %target,
                error = %e,
                "failed to establish upstream CONNECT tunnel"
            );
            metrics
                .connections_total
                .get_or_create(&TotalConnLabels {
                    inbound: inbound.name.clone(),
                    mode: mode_str.clone(),
                    upstream: "none".into(),
                    protocol: "none".into(),
                    result: "connect_error".into(),
                })
                .inc();

            let mut ev = AuditEvent::new("client", "connect_failed", "upstream_error");
            ev.inbound = Some(inbound.name.clone());
            ev.mode = Some(mode_str);
            ev.client_addr = Some(peer_addr.to_string());
            ev.orig_dst = Some(orig_dst.to_string());
            ev.sniff_protocol = Some(sniff_outcome.protocol_label().into());
            ev.sniffed_host = sniffed_host;
            ev.target = Some(target.to_authority());
            ev.duration_ms = Some(total_start.elapsed().as_millis() as u64);
            ev.error = Some(e.to_string());
            audit.record(ev);
            return;
        }
    };

    if connected.retries > 0 {
        metrics
            .upstream_retries_total
            .get_or_create(&UpstreamOnlyLabels {
                upstream: connected.upstream_name.clone(),
            })
            .inc_by(connected.retries as u64);
    }

    metrics
        .upstream_handshake_duration_seconds
        .get_or_create(&UpstreamProtoLabels {
            upstream: connected.upstream_name.clone(),
            protocol: connected.protocol.to_string(),
        })
        .observe(connected.connect_ms as f64 / 1000.0);

    // 3. Register active connection & wire live Prometheus byte counters.
    // `conn_cancel` is a child token of `cancel`, so no extra watcher task is needed.
    let active_labels = ActiveConnLabels {
        inbound: inbound.name.clone(),
        mode: mode_str.clone(),
        upstream: connected.upstream_name.clone(),
        protocol: connected.protocol.to_string(),
    };
    let active_gauge = metrics
        .connections_active
        .get_or_create(&active_labels)
        .clone();
    active_gauge.inc();

    let tx_counter = metrics
        .bytes_total
        .get_or_create(&BytesLabels {
            direction: "tx".into(),
            inbound: inbound.name.clone(),
            upstream: connected.upstream_name.clone(),
            protocol: connected.protocol.to_string(),
        })
        .clone();
    let rx_counter = metrics
        .bytes_total
        .get_or_create(&BytesLabels {
            direction: "rx".into(),
            inbound: inbound.name.clone(),
            upstream: connected.upstream_name.clone(),
            protocol: connected.protocol.to_string(),
        })
        .clone();

    let (conn_id, counters, conn_cancel) = registry.register(
        NewConnMeta {
            inbound: inbound.name.clone(),
            mode: mode_str.clone(),
            client_addr: peer_addr.to_string(),
            orig_dst: Some(orig_dst.to_string()),
            sniffed_host: sniffed_host.clone(),
            target: target.to_authority(),
            upstream: Some(connected.upstream_name.clone()),
            username: None,
            protocol: connected.protocol.to_string(),
        },
        &cancel,
        Some(Arc::new(move |n| {
            tx_counter.inc_by(n);
        })),
        Some(Arc::new(move |n| {
            rx_counter.inc_by(n);
        })),
    );

    // 4. Bidirectional relay.
    let relay_res = relay_bidirectional(
        prefixed_stream,
        connected.stream,
        relay_opts,
        counters.clone(),
        conn_cancel,
    )
    .await;
    registry.unregister(conn_id);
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

    metrics
        .connections_total
        .get_or_create(&TotalConnLabels {
            inbound: inbound.name.clone(),
            mode: mode_str.clone(),
            upstream: connected.upstream_name.clone(),
            protocol: connected.protocol.to_string(),
            result: result_label.into(),
        })
        .inc();
    metrics
        .connection_duration_seconds
        .get_or_create(&DurationLabels {
            inbound: inbound.name.clone(),
            upstream: connected.upstream_name.clone(),
            protocol: connected.protocol.to_string(),
        })
        .observe(duration_ms as f64 / 1000.0);

    let mut ev = AuditEvent::new("client", event_name, status_str);
    ev.conn_id = Some(conn_id);
    ev.inbound = Some(inbound.name.clone());
    ev.mode = Some(mode_str);
    ev.client_addr = Some(peer_addr.to_string());
    ev.orig_dst = Some(orig_dst.to_string());
    ev.sniff_protocol = Some(sniff_outcome.protocol_label().into());
    ev.sniffed_host = sniffed_host;
    ev.target = Some(target.to_authority());
    ev.upstream = Some(connected.upstream_name);
    ev.protocol = Some(connected.protocol.to_string());
    ev.connect_ms = Some(connected.connect_ms);
    ev.duration_ms = Some(duration_ms);
    ev.bytes_tx = Some(bytes_tx);
    ev.bytes_rx = Some(bytes_rx);
    ev.error = err_msg;
    audit.record(ev);
}
