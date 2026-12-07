use crate::client::config::{UpstreamConfig, UpstreamProtocol};
use crate::client::pool::PoolSnapshot;
use crate::error::{Error, Result};
use crate::protocol::BoxTunnelStream;
use crate::protocol::h2::StreamCounterGuard;
use crate::protocol::h3::open_h3_tunnel;
use crate::target::TargetAddr;
use crate::transport::socket::{SocketOptions, bind_udp_for_quic, resolve_host_port};
use crate::transport::tls::{build_client_tls_config, upstream_server_name};
use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;
use tokio::sync::Mutex;

struct H3ConnEntry {
    _endpoint: quinn::Endpoint,
    quinn_conn: quinn::Connection,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    active_streams: Arc<AtomicUsize>,
    alive: Arc<AtomicBool>,
    last_used: std::sync::Mutex<Instant>,
}

impl H3ConnEntry {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && self.quinn_conn.close_reason().is_none()
    }

    fn is_usable(&self, max_streams: usize, idle_timeout: std::time::Duration) -> bool {
        if !self.is_alive() {
            return false;
        }
        let active = self.active_streams.load(Ordering::Relaxed);
        if active >= max_streams {
            return false;
        }
        if active == 0
            && !idle_timeout.is_zero()
            && let Ok(last) = self.last_used.lock()
            && last.elapsed() > idle_timeout
        {
            return false;
        }
        true
    }

    fn touch(&self) {
        if let Ok(mut last) = self.last_used.lock() {
            *last = Instant::now();
        }
    }
}

/// Multiplexed HTTP/3 (QUIC / TLS 1.3) CONNECT connection pool with `SO_MARK` UDP sockets,
/// QUIC keepalive, serialized cold-start dialing, multi-address fallback, and transparent reconnect.
pub struct H3Pool {
    upstream: UpstreamConfig,
    quic_client_config: quinn::ClientConfig,
    entries: Mutex<Vec<Arc<H3ConnEntry>>>,
    /// Serializes new-connection dialing to prevent cold-start thundering herds.
    dial_lock: Mutex<()>,
}

impl H3Pool {
    pub fn new(upstream: UpstreamConfig) -> Result<Self> {
        if upstream.protocol != UpstreamProtocol::Http3 {
            return Err(Error::Config(format!(
                "H3Pool only supports http3, got {}",
                upstream.protocol.as_str()
            )));
        }

        let rustls_cfg = build_client_tls_config(&upstream.tls, &[b"h3"])?;
        let quic_crypto = QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| Error::Tls(format!("failed to create QUIC client TLS config: {e}")))?;

        let mut transport = quinn::TransportConfig::default();
        if !upstream.pool.keepalive_interval.is_zero() {
            transport.keep_alive_interval(Some(upstream.pool.keepalive_interval));
        }
        if !upstream.pool.idle_timeout.is_zero()
            && let Ok(idle) = upstream.pool.idle_timeout.try_into()
        {
            transport.max_idle_timeout(Some(idle));
        }
        let max_bidi = (upstream.pool.max_streams_per_conn as u32).max(16);
        transport.max_concurrent_bidi_streams(max_bidi.into());
        transport.stream_receive_window(quinn::VarInt::from_u32(4 * 1024 * 1024));
        transport.receive_window(quinn::VarInt::MAX);
        transport.send_window(16 * 1024 * 1024);
        let mut ack_freq = quinn::AckFrequencyConfig::default();
        ack_freq
            .ack_eliciting_threshold(quinn::VarInt::from_u32(10))
            .max_ack_delay(Some(std::time::Duration::from_millis(5)));
        transport.ack_frequency_config(Some(ack_freq));

        let mut quic_client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
        quic_client_config.transport_config(Arc::new(transport));

        Ok(Self {
            upstream,
            quic_client_config,
            entries: Mutex::new(Vec::new()),
            dial_lock: Mutex::new(()),
        })
    }

    pub fn snapshot(&self) -> PoolSnapshot {
        match self.entries.try_lock() {
            Ok(guard) => {
                let mut active_connections = 0usize;
                let mut active_streams = 0usize;
                for e in guard.iter() {
                    if e.is_alive() {
                        active_connections += 1;
                    }
                    active_streams += e.active_streams.load(Ordering::Relaxed);
                }
                PoolSnapshot {
                    active_connections,
                    active_streams,
                }
            }
            Err(_) => PoolSnapshot::default(),
        }
    }

    pub async fn open_tunnel(&self, target: &TargetAddr) -> Result<BoxTunnelStream> {
        // Attempt 1: try an existing healthy pooled QUIC connection.
        if let Some(entry) = self.pick_existing().await {
            match self.open_on_entry(&entry, target).await {
                Ok(stream) => return Ok(stream),
                Err(OpenStreamErr::ConnDead(e)) => {
                    tracing::debug!(
                        upstream = %self.upstream.name,
                        error = %e,
                        "pooled H3/QUIC connection failed; evicting and reconnecting"
                    );
                    entry.alive.store(false, Ordering::Release);
                    self.prune_dead().await;
                }
                Err(OpenStreamErr::StreamOnly(e)) => return Err(e),
            }
        }

        // Attempt 2: serialize dialing to avoid cold-start thundering herd and enforce max_connections.
        let entry = {
            let _dial_guard = self.dial_lock.lock().await;
            if let Some(existing) = self.pick_existing().await {
                existing
            } else if let Some(fallback) = self.pick_least_loaded_if_at_cap().await {
                fallback
            } else {
                let fresh = self.dial_new_connection().await?;
                let mut guard = self.entries.lock().await;
                guard.retain(|e| e.is_alive());
                if guard.len() < self.upstream.pool.max_connections {
                    guard.push(fresh.clone());
                } else if let Some((idx, _)) = guard
                    .iter()
                    .enumerate()
                    .find(|(_, e)| e.active_streams.load(Ordering::Relaxed) == 0)
                {
                    guard[idx] = fresh.clone();
                }
                fresh
            }
        };

        match self.open_on_entry(&entry, target).await {
            Ok(stream) => Ok(stream),
            Err(OpenStreamErr::ConnDead(e)) => {
                entry.alive.store(false, Ordering::Release);
                self.prune_dead().await;
                Err(e)
            }
            Err(OpenStreamErr::StreamOnly(e)) => Err(e),
        }
    }

    async fn pick_existing(&self) -> Option<Arc<H3ConnEntry>> {
        let mut guard = self.entries.lock().await;
        let idle = self.upstream.pool.idle_timeout;
        let max_streams = self.upstream.pool.max_streams_per_conn;

        guard.retain(|e| {
            if !e.is_alive() {
                return false;
            }
            let active = e.active_streams.load(Ordering::Relaxed);
            if active == 0
                && !idle.is_zero()
                && let Ok(last) = e.last_used.lock()
                && last.elapsed() > idle
            {
                e.alive.store(false, Ordering::Release);
                return false;
            }
            true
        });

        let target_min = self
            .upstream
            .pool
            .min_connections
            .min(self.upstream.pool.max_connections);
        if guard.len() < target_min
            && guard
                .iter()
                .all(|e| e.active_streams.load(Ordering::Relaxed) > 0)
        {
            return None;
        }

        guard
            .iter()
            .filter(|e| e.is_usable(max_streams, idle))
            .min_by_key(|e| e.active_streams.load(Ordering::Relaxed))
            .cloned()
    }

    async fn pick_least_loaded_if_at_cap(&self) -> Option<Arc<H3ConnEntry>> {
        let mut guard = self.entries.lock().await;
        guard.retain(|e| e.is_alive());
        if guard.len() < self.upstream.pool.max_connections {
            return None;
        }
        if guard
            .iter()
            .any(|e| e.active_streams.load(Ordering::Relaxed) == 0)
        {
            return None;
        }
        guard
            .iter()
            .min_by_key(|e| e.active_streams.load(Ordering::Relaxed))
            .cloned()
    }

    async fn prune_dead(&self) {
        let mut guard = self.entries.lock().await;
        guard.retain(|e| e.is_alive());
    }

    async fn open_on_entry(
        &self,
        entry: &Arc<H3ConnEntry>,
        target: &TargetAddr,
    ) -> std::result::Result<BoxTunnelStream, OpenStreamErr> {
        let guard = StreamCounterGuard::new(entry.active_streams.clone());
        let mut send_req = entry.send_request.clone();

        // A per-stream CONNECT timeout (slow target) must NOT tear down the healthy QUIC connection.
        let stream = tokio::time::timeout(
            self.upstream.connect_timeout,
            open_h3_tunnel(
                &mut send_req,
                target,
                self.upstream.auth.as_ref(),
                &self.upstream.headers,
                Some(guard),
            ),
        )
        .await
        .map_err(|_| {
            OpenStreamErr::StreamOnly(Error::Timeout("H3 CONNECT handshake timed out".into()))
        })?
        .map_err(|e| {
            if !entry.is_alive() || is_connection_fatal(&e) {
                OpenStreamErr::ConnDead(e)
            } else {
                OpenStreamErr::StreamOnly(e)
            }
        })?;

        entry.touch();
        Ok(Box::pin(stream))
    }

    async fn dial_new_connection(&self) -> Result<Arc<H3ConnEntry>> {
        let addrs =
            resolve_host_port(&self.upstream.address, self.upstream.connect_timeout).await?;
        let server_name =
            upstream_server_name(&self.upstream.address, self.upstream.tls.sni.as_deref())?;
        let sni_str = server_name.to_str().into_owned();

        let sock_opts = SocketOptions {
            fwmark: self.upstream.fwmark,
            interface: self.upstream.interface.clone(),
            connect_timeout: self.upstream.connect_timeout,
            tcp_keepalive: false,
        };

        let mut last_err: Option<Error> = None;
        for remote_addr in addrs {
            match self
                .dial_single_addr(remote_addr, &sni_str, &sock_opts)
                .await
            {
                Ok(entry) => return Ok(entry),
                Err(e) => {
                    tracing::debug!(
                        upstream = %self.upstream.name,
                        addr = %remote_addr,
                        error = %e,
                        "QUIC/H3 dial attempt failed; trying next resolved address if any"
                    );
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            Error::Http3(format!(
                "failed to establish QUIC connection to {}",
                self.upstream.address
            ))
        }))
    }

    async fn dial_single_addr(
        &self,
        remote_addr: std::net::SocketAddr,
        sni_str: &str,
        sock_opts: &SocketOptions,
    ) -> Result<Arc<H3ConnEntry>> {
        let udp_socket = bind_udp_for_quic(remote_addr.is_ipv6(), sock_opts)?;

        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            udp_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| Error::Http3(format!("failed to create QUIC endpoint: {e}")))?;
        endpoint.set_default_client_config(self.quic_client_config.clone());

        let connecting = endpoint
            .connect(remote_addr, sni_str)
            .map_err(|e| Error::Http3(format!("QUIC connect setup failed: {e}")))?;

        let quinn_conn = tokio::time::timeout(self.upstream.connect_timeout, connecting)
            .await
            .map_err(|_| Error::Timeout("QUIC handshake timed out".into()))?
            .map_err(|e| Error::Http3(format!("QUIC handshake failed: {e}")))?;

        let h3_conn = h3_quinn::Connection::new(quinn_conn.clone());
        let (mut driver, send_request) =
            tokio::time::timeout(self.upstream.connect_timeout, h3::client::new(h3_conn))
                .await
                .map_err(|_| Error::Timeout("H3 connection init timed out".into()))?
                .map_err(|e| Error::Http3(format!("H3 connection init failed: {e}")))?;

        let alive = Arc::new(AtomicBool::new(true));
        let alive_clone = alive.clone();
        let upstream_name = self.upstream.name.clone();
        tokio::spawn(async move {
            let err = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            tracing::debug!(upstream = %upstream_name, error = %err, "H3 connection driver exited");
            alive_clone.store(false, Ordering::Release);
        });

        Ok(Arc::new(H3ConnEntry {
            _endpoint: endpoint,
            quinn_conn,
            send_request,
            active_streams: Arc::new(AtomicUsize::new(0)),
            alive,
            last_used: std::sync::Mutex::new(Instant::now()),
        }))
    }

    /// Performs an isolated QUIC/TLS 1.3 (`h3` ALPN) handshake probe with configured `fwmark`/`interface`.
    pub async fn probe_handshake(&self, timeout: std::time::Duration) -> Result<()> {
        tokio::time::timeout(timeout, async {
            let addrs = resolve_host_port(&self.upstream.address, timeout).await?;
            let server_name =
                upstream_server_name(&self.upstream.address, self.upstream.tls.sni.as_deref())?;
            let sni_str = server_name.to_str().into_owned();
            let sock_opts = SocketOptions {
                fwmark: self.upstream.fwmark,
                interface: self.upstream.interface.clone(),
                connect_timeout: timeout,
                tcp_keepalive: false,
            };

            let addr_count = addrs.len().max(1) as u32;
            let per_addr_timeout = if addr_count > 1 {
                (timeout / addr_count).max(std::time::Duration::from_millis(250))
            } else {
                timeout
            };

            let mut last_err: Option<Error> = None;
            for remote_addr in addrs {
                let udp_socket = match bind_udp_for_quic(remote_addr.is_ipv6(), &sock_opts) {
                    Ok(s) => s,
                    Err(e) => {
                        last_err = Some(e);
                        continue;
                    }
                };
                let mut endpoint = match quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    None,
                    udp_socket,
                    Arc::new(quinn::TokioRuntime),
                ) {
                    Ok(ep) => ep,
                    Err(e) => {
                        last_err =
                            Some(Error::Http3(format!("failed to create QUIC endpoint: {e}")));
                        continue;
                    }
                };
                endpoint.set_default_client_config(self.quic_client_config.clone());
                let connecting = match endpoint.connect(remote_addr, &sni_str) {
                    Ok(c) => c,
                    Err(e) => {
                        last_err = Some(Error::Http3(format!("QUIC connect setup failed: {e}")));
                        continue;
                    }
                };
                match tokio::time::timeout(per_addr_timeout, connecting).await {
                    Ok(Ok(conn)) => {
                        conn.close(0u32.into(), b"health_check");
                        return Ok(());
                    }
                    Ok(Err(e)) => {
                        last_err = Some(Error::Http3(format!("QUIC handshake failed: {e}")));
                    }
                    Err(_) => {
                        last_err = Some(Error::Timeout(format!(
                            "QUIC handshake to {remote_addr} timed out"
                        )));
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| {
                Error::Http3(format!(
                    "QUIC handshake probe failed for {}",
                    self.upstream.address
                ))
            }))
        })
        .await
        .map_err(|_| Error::Timeout("H3 handshake health check timed out".into()))?
    }
}

enum OpenStreamErr {
    ConnDead(Error),
    StreamOnly(Error),
}

fn is_connection_fatal(err: &Error) -> bool {
    matches!(err, Error::Http3(_) | Error::Io(_) | Error::Tls(_))
}
