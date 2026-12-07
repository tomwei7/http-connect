use crate::client::config::{UpstreamConfig, UpstreamProtocol};
use crate::client::pool::PoolSnapshot;
use crate::error::{Error, Result};
use crate::protocol::BoxTunnelStream;
use crate::protocol::h2::{StreamCounterGuard, open_h2_tunnel};
use crate::target::TargetAddr;
use crate::transport::socket::{SocketOptions, connect_tcp_host};
use crate::transport::tls::{build_client_tls_config, upstream_server_name};
use bytes::Bytes;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

struct H2ConnEntry {
    send_request: h2::client::SendRequest<Bytes>,
    active_streams: Arc<AtomicUsize>,
    alive: Arc<AtomicBool>,
    last_used: std::sync::Mutex<Instant>,
}

impl H2ConnEntry {
    fn is_usable(&self, max_streams: usize, idle_timeout: std::time::Duration) -> bool {
        if !self.alive.load(Ordering::Acquire) {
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

/// Multiplexed HTTP/2 (`h2` over TLS or `h2c` cleartext) CONNECT connection pool
/// with PING keepalive, GOAWAY draining, serialized cold-start dialing, and transparent reconnect.
pub struct H2Pool {
    upstream: UpstreamConfig,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    entries: Mutex<Vec<Arc<H2ConnEntry>>>,
    /// Serializes new-connection dialing to prevent cold-start thundering herds.
    dial_lock: Mutex<()>,
}

impl H2Pool {
    pub fn new(upstream: UpstreamConfig) -> Result<Self> {
        let tls_config = match upstream.protocol {
            UpstreamProtocol::Http2 => Some(build_client_tls_config(&upstream.tls, &[b"h2"])?),
            UpstreamProtocol::H2c => None,
            other => {
                return Err(Error::Config(format!(
                    "H2Pool only supports http2/h2c, got {}",
                    other.as_str()
                )));
            }
        };
        Ok(Self {
            upstream,
            tls_config,
            entries: Mutex::new(Vec::new()),
            dial_lock: Mutex::new(()),
        })
    }

    /// Returns a live snapshot of active H2 connections and multiplexed streams.
    pub fn snapshot(&self) -> PoolSnapshot {
        match self.entries.try_lock() {
            Ok(guard) => {
                let mut active_connections = 0usize;
                let mut active_streams = 0usize;
                for e in guard.iter() {
                    if e.alive.load(Ordering::Relaxed) {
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

    /// Opens a multiplexed HTTP/2 CONNECT tunnel to `target`, reusing an existing pooled
    /// connection when possible or dialing a new one (with automatic reconnect on stale pool entries).
    pub async fn open_tunnel(&self, target: &TargetAddr) -> Result<BoxTunnelStream> {
        // Attempt 1: try an existing healthy pooled connection without taking `dial_lock`.
        if let Some(entry) = self.pick_existing().await {
            match self.open_on_entry(&entry, target).await {
                Ok(stream) => return Ok(stream),
                Err(OpenStreamErr::ConnDead(e)) => {
                    tracing::debug!(
                        upstream = %self.upstream.name,
                        error = %e,
                        "pooled H2 connection failed; evicting and reconnecting"
                    );
                    entry.alive.store(false, Ordering::Release);
                    self.prune_dead().await;
                }
                Err(OpenStreamErr::StreamOnly(e)) => return Err(e),
            }
        }

        // Attempt 2: acquire `dial_lock`, re-check pool (avoids cold-start thundering herd),
        // and either reuse a newly dialed connection or dial a fresh one respecting `max_connections`.
        let entry = {
            let _dial_guard = self.dial_lock.lock().await;
            if let Some(existing) = self.pick_existing().await {
                existing
            } else {
                // If already at `max_connections` with all connections alive & busy, reuse least-loaded
                // instead of exceeding `max_connections`.
                if let Some(fallback) = self.pick_least_loaded_if_at_cap().await {
                    fallback
                } else {
                    let fresh = self.dial_new_connection().await?;
                    let mut guard = self.entries.lock().await;
                    guard.retain(|e| e.alive.load(Ordering::Acquire));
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

    async fn pick_existing(&self) -> Option<Arc<H2ConnEntry>> {
        let mut guard = self.entries.lock().await;
        let idle = self.upstream.pool.idle_timeout;
        let max_streams = self.upstream.pool.max_streams_per_conn;

        // Evict dead or idle-expired connections with 0 active streams.
        guard.retain(|e| {
            let alive = e.alive.load(Ordering::Acquire);
            if !alive {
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

        // If configured to stripe across `min_connections` and all current connections are busy,
        // signal caller to dial an additional connection up to `min_connections`.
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

        // Pick the usable connection with the fewest active streams (spreads load evenly).
        guard
            .iter()
            .filter(|e| e.is_usable(max_streams, idle))
            .min_by_key(|e| e.active_streams.load(Ordering::Relaxed))
            .cloned()
    }

    async fn pick_least_loaded_if_at_cap(&self) -> Option<Arc<H2ConnEntry>> {
        let mut guard = self.entries.lock().await;
        guard.retain(|e| e.alive.load(Ordering::Acquire));
        if guard.len() < self.upstream.pool.max_connections {
            return None;
        }
        // Only return a fallback if none are idle (idle entries can be replaced).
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
        guard.retain(|e| e.alive.load(Ordering::Acquire));
    }

    async fn open_on_entry(
        &self,
        entry: &Arc<H2ConnEntry>,
        target: &TargetAddr,
    ) -> std::result::Result<BoxTunnelStream, OpenStreamErr> {
        let guard = StreamCounterGuard::new(entry.active_streams.clone());
        let send_req = entry.send_request.clone();

        // Failing `send_req.ready()` indicates the underlying H2 connection cannot accept streams.
        let mut ready = tokio::time::timeout(self.upstream.connect_timeout, send_req.ready())
            .await
            .map_err(|_| {
                OpenStreamErr::ConnDead(Error::Timeout("H2 send_request ready timed out".into()))
            })?
            .map_err(|e| {
                OpenStreamErr::ConnDead(Error::Http2(format!("H2 connection not ready: {e}")))
            })?;

        // Per-stream CONNECT timeout (e.g. upstream dialing a slow target) must NOT kill the
        // healthy shared H2 connection serving other active tunnels.
        let stream = tokio::time::timeout(
            self.upstream.connect_timeout,
            open_h2_tunnel(
                &mut ready,
                target,
                self.upstream.auth.as_ref(),
                &self.upstream.headers,
                Some(guard),
            ),
        )
        .await
        .map_err(|_| {
            OpenStreamErr::StreamOnly(Error::Timeout("H2 CONNECT handshake timed out".into()))
        })?
        .map_err(|e| {
            if is_connection_fatal(&e) {
                OpenStreamErr::ConnDead(e)
            } else {
                OpenStreamErr::StreamOnly(e)
            }
        })?;

        entry.touch();
        Ok(Box::pin(stream))
    }

    async fn dial_new_connection(&self) -> Result<Arc<H2ConnEntry>> {
        let sock_opts = SocketOptions {
            fwmark: self.upstream.fwmark,
            interface: self.upstream.interface.clone(),
            connect_timeout: self.upstream.connect_timeout,
            tcp_keepalive: true,
        };
        let tcp = connect_tcp_host(&self.upstream.address, &sock_opts).await?;
        let alive = Arc::new(AtomicBool::new(true));
        let keepalive = self.upstream.pool.keepalive_interval;
        let upstream_name = self.upstream.name.clone();

        let send_request = if let Some(tls_cfg) = &self.tls_config {
            let server_name =
                upstream_server_name(&self.upstream.address, self.upstream.tls.sni.as_deref())?;
            let connector = TlsConnector::from(tls_cfg.clone());
            let tls = tokio::time::timeout(
                self.upstream.connect_timeout,
                connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| Error::Timeout("H2 TLS handshake timed out".into()))?
            .map_err(|e| Error::Tls(format!("H2 TLS handshake failed: {e}")))?;

            let (send_req, mut conn) = tokio::time::timeout(
                self.upstream.connect_timeout,
                h2::client::Builder::new()
                    .max_frame_size(64 * 1024)
                    .initial_window_size(4 * 1024 * 1024)
                    .initial_connection_window_size(16 * 1024 * 1024)
                    .handshake(tls),
            )
            .await
            .map_err(|_| Error::Timeout("H2 handshake timed out".into()))?
            .map_err(|e| Error::Http2(format!("H2 handshake failed: {e}")))?;

            let ping_pong = conn.ping_pong();
            spawn_h2_driver(conn, ping_pong, alive.clone(), keepalive, upstream_name);
            send_req
        } else {
            // Cleartext HTTP/2 (h2c prior knowledge)
            let (send_req, mut conn) = tokio::time::timeout(
                self.upstream.connect_timeout,
                h2::client::Builder::new()
                    .max_frame_size(64 * 1024)
                    .initial_window_size(4 * 1024 * 1024)
                    .initial_connection_window_size(16 * 1024 * 1024)
                    .handshake(tcp),
            )
            .await
            .map_err(|_| Error::Timeout("H2C handshake timed out".into()))?
            .map_err(|e| Error::Http2(format!("H2C handshake failed: {e}")))?;

            let ping_pong = conn.ping_pong();
            spawn_h2_driver(conn, ping_pong, alive.clone(), keepalive, upstream_name);
            send_req
        };

        Ok(Arc::new(H2ConnEntry {
            send_request,
            active_streams: Arc::new(AtomicUsize::new(0)),
            alive,
            last_used: std::sync::Mutex::new(Instant::now()),
        }))
    }

    /// Performs an isolated HTTP/2 (`h2` over TLS or `h2c`) handshake + PING round-trip probe.
    pub async fn probe_handshake(&self, timeout: std::time::Duration) -> Result<()> {
        tokio::time::timeout(timeout, async {
            let sock_opts = SocketOptions {
                fwmark: self.upstream.fwmark,
                interface: self.upstream.interface.clone(),
                connect_timeout: timeout,
                tcp_keepalive: false,
            };
            let tcp = connect_tcp_host(&self.upstream.address, &sock_opts).await?;
            if let Some(tls_cfg) = &self.tls_config {
                let server_name =
                    upstream_server_name(&self.upstream.address, self.upstream.tls.sni.as_deref())?;
                let tls = TlsConnector::from(tls_cfg.clone())
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| Error::Tls(format!("H2 TLS handshake failed: {e}")))?;
                h2_ping_once(tls).await
            } else {
                h2_ping_once(tcp).await
            }
        })
        .await
        .map_err(|_| Error::Timeout("H2 handshake health check timed out".into()))?
    }
}

async fn h2_ping_once<T>(io: T) -> Result<()>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (_send_req, mut conn) = h2::client::Builder::new()
        .handshake::<T, Bytes>(io)
        .await
        .map_err(|e| Error::Http2(format!("H2 handshake failed: {e}")))?;
    let mut ping_pong = conn
        .ping_pong()
        .ok_or_else(|| Error::Http2("H2 connection did not expose ping_pong".into()))?;
    let ping_fut = ping_pong.ping(h2::Ping::opaque());
    tokio::pin!(ping_fut);
    tokio::pin!(conn);

    tokio::select! {
        res = &mut ping_fut => {
            res.map(|_| ()).map_err(|e| Error::Http2(format!("H2 PING failed: {e}")))
        }
        res = &mut conn => {
            match res {
                Ok(()) => Err(Error::Http2("H2 connection closed before PING reply".into())),
                Err(e) => Err(Error::Http2(format!("H2 driver error during probe: {e}"))),
            }
        }
    }
}

enum OpenStreamErr {
    /// Underlying pooled H2 connection is dead/broken and should be evicted.
    ConnDead(Error),
    /// Only this individual stream failed (e.g. target timeout or HTTP 403/407/502).
    StreamOnly(Error),
}

fn spawn_h2_driver<T>(
    conn: h2::client::Connection<T, Bytes>,
    ping_pong: Option<h2::PingPong>,
    alive: Arc<AtomicBool>,
    keepalive: std::time::Duration,
    upstream_name: String,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let alive_for_ping = alive.clone();
    let ping_handle = if !keepalive.is_zero() {
        ping_pong.map(|mut pp| {
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(keepalive);
                ticker.tick().await; // skip initial immediate tick
                loop {
                    ticker.tick().await;
                    if !alive_for_ping.load(Ordering::Acquire) {
                        break;
                    }
                    let res = tokio::time::timeout(
                        keepalive.min(std::time::Duration::from_secs(10)),
                        pp.ping(h2::Ping::opaque()),
                    )
                    .await;
                    if !matches!(res, Ok(Ok(_))) {
                        alive_for_ping.store(false, Ordering::Release);
                        break;
                    }
                }
            })
        })
    } else {
        None
    };

    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(upstream = %upstream_name, error = %e, "H2 connection driver exited");
        }
        alive.store(false, Ordering::Release);
        if let Some(h) = ping_handle {
            h.abort();
        }
    });
}

fn is_connection_fatal(err: &Error) -> bool {
    matches!(err, Error::Http2(_) | Error::Io(_) | Error::Tls(_))
}
