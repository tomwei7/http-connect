pub mod auth;
pub mod cli;
pub mod config;
pub mod h1;
pub mod h2;
pub mod h3;

use crate::admin::{AdminState, spawn_admin_server};
use crate::audit::{AuditEvent, AuditLogger};
use crate::error::{Error, Result};
use crate::metrics::{
    ActiveConnLabels, BytesLabels, DurationLabels, EventLabels, Metrics, TotalConnLabels,
};
use crate::relay::RelayCounters;
use crate::server::auth::{ProxyAuthorizer, TargetAcl};
use crate::server::config::{ServerConfig, ServerListenerConfig, ServerProtocol};
use crate::server::h1::{
    ServerContext, ServerTunnelOutcome, TunnelCloseReason, handle_http1_connection,
};
use crate::server::h2::{ServerStreamHooks, handle_h2_connection};
use crate::server::h3::handle_h3_connection;
use crate::state::{ConnRegistry, NewConnMeta};
use crate::target::{TargetAddr, normalize_socket_addr};
use crate::transport::socket::SocketOptions;
use crate::transport::tls::build_server_tls_config;
use quinn::crypto::rustls::QuicServerConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Server-side hooks recording active connections, live Prometheus metrics, and JSONL audit events.
struct TelemetryServerHooks {
    listener_name: String,
    mode: String,
    registry: Arc<ConnRegistry>,
    audit: Arc<AuditLogger>,
    metrics: Arc<Metrics>,
}

impl ServerStreamHooks for TelemetryServerHooks {
    fn on_established(
        &self,
        peer_addr: SocketAddr,
        protocol: &'static str,
        target: &TargetAddr,
        username: Option<&str>,
        parent_cancel: &CancellationToken,
    ) -> (u64, RelayCounters, CancellationToken) {
        let active_labels = ActiveConnLabels {
            inbound: self.listener_name.clone(),
            mode: self.mode.clone(),
            upstream: "direct".into(),
            protocol: protocol.to_string(),
        };
        self.metrics
            .connections_active
            .get_or_create(&active_labels)
            .inc();

        let tx_counter = self
            .metrics
            .bytes_total
            .get_or_create(&BytesLabels {
                direction: "tx".into(),
                inbound: self.listener_name.clone(),
                upstream: "direct".into(),
                protocol: protocol.to_string(),
            })
            .clone();
        let rx_counter = self
            .metrics
            .bytes_total
            .get_or_create(&BytesLabels {
                direction: "rx".into(),
                inbound: self.listener_name.clone(),
                upstream: "direct".into(),
                protocol: protocol.to_string(),
            })
            .clone();

        self.registry.register(
            NewConnMeta {
                inbound: self.listener_name.clone(),
                mode: self.mode.clone(),
                client_addr: peer_addr.to_string(),
                orig_dst: None,
                sniffed_host: None,
                target: target.to_authority(),
                upstream: None,
                username: username.map(|s| s.to_string()),
                protocol: protocol.to_string(),
            },
            parent_cancel,
            Some(Arc::new(move |n| {
                tx_counter.inc_by(n);
            })),
            Some(Arc::new(move |n| {
                rx_counter.inc_by(n);
            })),
        )
    }

    fn on_finished(
        &self,
        conn_id: Option<u64>,
        peer_addr: SocketAddr,
        protocol: &'static str,
        outcome: &ServerTunnelOutcome,
        duration_ms: u64,
    ) {
        if let Some(id) = conn_id {
            self.registry.unregister(id);
            self.metrics
                .connections_active
                .get_or_create(&ActiveConnLabels {
                    inbound: self.listener_name.clone(),
                    mode: self.mode.clone(),
                    upstream: "direct".into(),
                    protocol: protocol.to_string(),
                })
                .dec();
        }

        let (result, status_str, event_name) = match (outcome.status_code, outcome.close_reason) {
            (200, TunnelCloseReason::Ok) => ("ok", "ok", "connection_closed"),
            (200, TunnelCloseReason::Terminated) => {
                ("terminated", "terminated", "connection_terminated")
            }
            (200, TunnelCloseReason::Timeout) => ("timeout", "timeout", "connection_closed"),
            (200, _) => ("relay_error", "error", "connection_closed"),
            (407, _) => ("auth_failed", "auth_failed", "connect_rejected"),
            (403, _) => ("acl_denied", "acl_denied", "connect_rejected"),
            (408, _) => ("handshake_timeout", "timeout", "connect_failed"),
            _ => ("rejected", "rejected", "connect_failed"),
        };

        self.metrics
            .connections_total
            .get_or_create(&TotalConnLabels {
                inbound: self.listener_name.clone(),
                mode: self.mode.clone(),
                upstream: "direct".into(),
                protocol: protocol.to_string(),
                result: result.into(),
            })
            .inc();

        self.metrics
            .connection_duration_seconds
            .get_or_create(&DurationLabels {
                inbound: self.listener_name.clone(),
                upstream: "direct".into(),
                protocol: protocol.to_string(),
            })
            .observe(duration_ms as f64 / 1000.0);

        let mut ev = AuditEvent::new("server", event_name, status_str);
        ev.conn_id = conn_id;
        ev.inbound = Some(self.listener_name.clone());
        ev.mode = Some(self.mode.clone());
        ev.client_addr = Some(peer_addr.to_string());
        ev.target = outcome.target.as_ref().map(|t| t.to_authority());
        ev.protocol = Some(protocol.to_string());
        ev.username = outcome.username.clone();
        ev.status_code = Some(outcome.status_code);
        ev.connect_ms = Some(outcome.connect_ms);
        ev.duration_ms = Some(duration_ms);
        ev.bytes_tx = Some(outcome.stats.bytes_tx);
        ev.bytes_rx = Some(outcome.stats.bytes_rx);
        ev.error = outcome.error.clone();
        self.audit.record(ev);
    }
}

/// Running `hc-server` instance serving HTTP/1.x, HTTPS/1.x, HTTP/2, H2C, and HTTP/3 CONNECT.
pub struct ServerRuntime {
    pub cfg: ServerConfig,
    pub metrics: Arc<Metrics>,
    pub audit: Arc<AuditLogger>,
    pub registry: Arc<ConnRegistry>,
    pub admin_addr: Option<SocketAddr>,
    pub bound_listeners: Vec<(String, ServerProtocol, SocketAddr)>,
    pub cancel: CancellationToken,
    conn_tracker: TaskTracker,
    tasks: JoinSet<()>,
}

impl ServerRuntime {
    pub async fn start(cfg: ServerConfig) -> Result<Self> {
        crate::common_config::init_crypto_provider();
        cfg.validate()?;

        let metrics = Metrics::new();
        let m_emit = metrics.clone();
        let m_drop = metrics.clone();
        let audit = AuditLogger::new(
            &cfg.audit,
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
        let cancel = CancellationToken::new();
        let conn_tracker = TaskTracker::new();
        registry.spawn_rate_sampler(cancel.clone());

        let handshake_timeout = if cfg.outbound.connect_timeout.is_zero() {
            Duration::from_secs(15)
        } else {
            cfg.outbound
                .connect_timeout
                .clamp(Duration::from_secs(2), Duration::from_secs(30))
        };

        let ctx = Arc::new(ServerContext {
            authorizer: Arc::new(ProxyAuthorizer::new(&cfg.auth)),
            acl: Arc::new(TargetAcl::new(cfg.acl.clone())),
            outbound_opts: SocketOptions {
                fwmark: cfg.outbound.fwmark,
                interface: cfg.outbound.interface.clone(),
                connect_timeout: cfg.outbound.connect_timeout,
                tcp_keepalive: true,
            },
            relay_opts: cfg.relay.to_relay_options(),
            handshake_timeout,
        });

        let mut tasks = JoinSet::new();
        let mut bound_listeners = Vec::with_capacity(cfg.listeners.len());
        let mut listener_labels = Vec::with_capacity(cfg.listeners.len());

        for lcfg in &cfg.listeners {
            let hooks = Arc::new(TelemetryServerHooks {
                listener_name: lcfg.name.clone(),
                mode: lcfg.protocol.as_str().to_string(),
                registry: registry.clone(),
                audit: audit.clone(),
                metrics: metrics.clone(),
            });

            let bound = spawn_listener(
                lcfg,
                ctx.clone(),
                hooks,
                cancel.clone(),
                conn_tracker.clone(),
                &mut tasks,
            )
            .await?;

            tracing::info!(
                name = %lcfg.name,
                protocol = %lcfg.protocol.as_str(),
                listen = %bound,
                "hc-server listener ready"
            );
            bound_listeners.push((lcfg.name.clone(), lcfg.protocol, bound));
            listener_labels.push(format!(
                "{} ({} @ {})",
                lcfg.name,
                lcfg.protocol.as_str(),
                bound
            ));
        }

        let admin_state = AdminState {
            role: "hc-server",
            listeners: listener_labels,
            registry: registry.clone(),
            audit: audit.clone(),
            metrics: metrics.clone(),
            reloader: None,
            auth_token: cfg.admin.auth_token.clone(),
            dashboard_enabled: cfg.admin.dashboard,
            metrics_enabled: cfg.admin.metrics,
        };
        let admin_addr = spawn_admin_server(&cfg.admin, admin_state, cancel.clone()).await?;

        Ok(Self {
            cfg,
            metrics,
            audit,
            registry,
            admin_addr,
            bound_listeners,
            cancel,
            conn_tracker,
            tasks,
        })
    }

    /// Gracefully stops accept loops and waits up to `shutdown_grace` for active tunnels to
    /// finish closing and flushing their final audit events.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        self.conn_tracker.close();
        let grace = self.cfg.relay.shutdown_grace;
        let _ = tokio::time::timeout(grace, async {
            while self.tasks.join_next().await.is_some() {}
            self.conn_tracker.wait().await;
        })
        .await;
    }
}

async fn spawn_listener(
    lcfg: &ServerListenerConfig,
    ctx: Arc<ServerContext>,
    hooks: Arc<TelemetryServerHooks>,
    cancel: CancellationToken,
    tracker: TaskTracker,
    tasks: &mut JoinSet<()>,
) -> Result<SocketAddr> {
    match lcfg.protocol {
        ServerProtocol::Http1 => {
            let listener = TcpListener::bind(lcfg.listen).await?;
            let bound = listener.local_addr()?;
            tasks.spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = listener.accept() => res,
                    };
                    if let Ok((stream, peer)) = accepted {
                        let _ = stream.set_nodelay(true);
                        let peer = normalize_socket_addr(peer);
                        let ctx = ctx.clone();
                        let hooks = hooks.clone();
                        let cancel = cancel.clone();
                        tracker.spawn(async move {
                            run_h1_with_hooks(stream, peer, "http1", ctx, hooks, cancel).await;
                        });
                    }
                }
            });
            Ok(bound)
        }
        ServerProtocol::H2c => {
            let listener = TcpListener::bind(lcfg.listen).await?;
            let bound = listener.local_addr()?;
            tasks.spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = listener.accept() => res,
                    };
                    if let Ok((stream, peer)) = accepted {
                        let _ = stream.set_nodelay(true);
                        let peer = normalize_socket_addr(peer);
                        let ctx = ctx.clone();
                        let hooks: Arc<dyn ServerStreamHooks> = hooks.clone();
                        let cancel = cancel.clone();
                        tracker.spawn(async move {
                            handle_h2_connection(stream, peer, "h2c", ctx, hooks, cancel).await;
                        });
                    }
                }
            });
            Ok(bound)
        }
        ServerProtocol::Https | ServerProtocol::Http2 => {
            let tls_cfg = lcfg.tls.as_ref().ok_or_else(|| {
                Error::Config(format!("listener '{}' requires TLS config", lcfg.name))
            })?;
            let alpn: &[&[u8]] = match lcfg.protocol {
                ServerProtocol::Https => &[b"h2", b"http/1.1"],
                ServerProtocol::Http2 => &[b"h2"],
                _ => unreachable!(),
            };
            let rustls_cfg = build_server_tls_config(tls_cfg, alpn)?;
            let acceptor = TlsAcceptor::from(rustls_cfg);
            let listener = TcpListener::bind(lcfg.listen).await?;
            let bound = listener.local_addr()?;
            let force_h2 = lcfg.protocol == ServerProtocol::Http2;

            tasks.spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = listener.accept() => res,
                    };
                    if let Ok((stream, peer)) = accepted {
                        let _ = stream.set_nodelay(true);
                        let peer = normalize_socket_addr(peer);
                        let acceptor = acceptor.clone();
                        let ctx = ctx.clone();
                        let hooks = hooks.clone();
                        let cancel = cancel.clone();
                        tracker.spawn(async move {
                            let tls_stream = match tokio::time::timeout(
                                ctx.handshake_timeout,
                                acceptor.accept(stream),
                            )
                            .await
                            {
                                Ok(Ok(s)) => s,
                                Ok(Err(e)) => {
                                    tracing::debug!(peer = %peer, error = %e, "server TLS accept failed");
                                    return;
                                }
                                Err(_) => {
                                    tracing::debug!(peer = %peer, "server TLS handshake timed out");
                                    return;
                                }
                            };
                            let is_h2 = force_h2
                                || tls_stream
                                    .get_ref()
                                    .1
                                    .alpn_protocol()
                                    .is_some_and(|p| p == b"h2");
                            if is_h2 {
                                let dyn_hooks: Arc<dyn ServerStreamHooks> = hooks;
                                handle_h2_connection(
                                    tls_stream, peer, "http2", ctx, dyn_hooks, cancel,
                                )
                                .await;
                            } else {
                                run_h1_with_hooks(
                                    tls_stream, peer, "https1", ctx, hooks, cancel,
                                )
                                .await;
                            }
                        });
                    }
                }
            });
            Ok(bound)
        }
        ServerProtocol::Http3 => {
            let tls_cfg = lcfg.tls.as_ref().ok_or_else(|| {
                Error::Config(format!("listener '{}' requires TLS config", lcfg.name))
            })?;
            let rustls_cfg = build_server_tls_config(tls_cfg, &[b"h3"])?;
            let quic_crypto = QuicServerConfig::try_from(rustls_cfg)
                .map_err(|e| Error::Tls(format!("failed to create QUIC server TLS config: {e}")))?;
            let mut transport = quinn::TransportConfig::default();
            transport.max_concurrent_bidi_streams(256u32.into());
            transport.keep_alive_interval(Some(Duration::from_secs(20)));
            transport.stream_receive_window(quinn::VarInt::from_u32(4 * 1024 * 1024));
            transport.receive_window(quinn::VarInt::MAX);
            transport.send_window(16 * 1024 * 1024);
            let mut ack_freq = quinn::AckFrequencyConfig::default();
            ack_freq
                .ack_eliciting_threshold(quinn::VarInt::from_u32(10))
                .max_ack_delay(Some(Duration::from_millis(5)));
            transport.ack_frequency_config(Some(ack_freq));
            let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
            server_cfg.transport_config(Arc::new(transport));

            let udp_sock = crate::transport::socket::bind_server_udp_for_quic(lcfg.listen)?;
            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server_cfg),
                udp_sock,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| Error::Http3(format!("failed to bind QUIC endpoint: {e}")))?;
            let bound = endpoint.local_addr()?;

            tasks.spawn(async move {
                loop {
                    let incoming = tokio::select! {
                        _ = cancel.cancelled() => {
                            endpoint.close(0u32.into(), b"server shutdown");
                            let _ = tokio::time::timeout(
                                Duration::from_millis(500),
                                endpoint.wait_idle(),
                            )
                            .await;
                            break;
                        }
                        inc = endpoint.accept() => inc,
                    };
                    let Some(connecting) = incoming else {
                        break;
                    };
                    let ctx = ctx.clone();
                    let hooks: Arc<dyn ServerStreamHooks> = hooks.clone();
                    let cancel = cancel.clone();
                    tracker.spawn(async move {
                        match tokio::time::timeout(ctx.handshake_timeout, connecting).await {
                            Ok(Ok(conn)) => {
                                let peer = normalize_socket_addr(conn.remote_address());
                                handle_h3_connection(conn, peer, ctx, hooks, cancel).await;
                            }
                            Ok(Err(e)) => {
                                tracing::debug!(error = %e, "QUIC incoming handshake failed");
                            }
                            Err(_) => {
                                tracing::debug!("QUIC incoming handshake timed out");
                            }
                        }
                    });
                }
            });
            Ok(bound)
        }
    }
}

async fn run_h1_with_hooks<S>(
    stream: S,
    peer: SocketAddr,
    protocol: &'static str,
    ctx: Arc<ServerContext>,
    hooks: Arc<TelemetryServerHooks>,
    cancel: CancellationToken,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let start = Instant::now();
    let conn_id_slot = Arc::new(std::sync::Mutex::new(None::<u64>));
    let slot_cb = conn_id_slot.clone();
    let hooks_cb = hooks.clone();

    let outcome = handle_http1_connection(
        stream,
        peer,
        ctx,
        move |target, user, parent_cancel| {
            let (id, counters, conn_cancel) =
                hooks_cb.on_established(peer, protocol, target, user, parent_cancel);
            if let Ok(mut g) = slot_cb.lock() {
                *g = Some(id);
            }
            (counters, conn_cancel)
        },
        cancel,
    )
    .await;

    let conn_id = conn_id_slot.lock().ok().and_then(|g| *g);
    hooks.on_finished(
        conn_id,
        peer,
        protocol,
        &outcome,
        start.elapsed().as_millis() as u64,
    );
}
