use super::config::{DnsConfig, Endpoint};
use super::wire::Packet;
use super::wire::{MAX_MESSAGE, Request, read_frame, write_frame};
use crate::audit::PendingAudit;
use crate::client::reload::Generation;
use crate::client::upstream::{ConnectedTunnel, UpstreamManager};
use crate::common_config::ClientTlsConfig;
use crate::error::{Error, Result};
use crate::transport::tls::build_client_tls_config;
use crate::transport::tls::tls_server_name;
use bytes::Bytes;
use futures_util::FutureExt;
use h2::client::SendRequest;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::time::Instant;

const IDLE: Duration = Duration::from_secs(30);
const DNS_MEDIA: &str = "application/dns-message";

pub(super) struct Answer {
    pub bytes: Vec<u8>,
    pub message: Packet,
    pub age: u32,
}

type Exchange<T> = std::result::Result<T, &'static str>;

pub(super) struct QueryContext<'a> {
    pub deadline: Instant,
    pub audit: &'a mut Option<PendingAudit>,
}

impl QueryContext<'_> {
    async fn connect(
        &mut self,
        manager: &UpstreamManager,
        target: &crate::target::TargetAddr,
    ) -> Exchange<ConnectedTunnel> {
        manager
            .connect_with_deadline(target, Some(self.deadline), |name| self.via(name))
            .await
            .map_err(connect_error)
    }

    fn via(&mut self, upstream: &str) {
        if let Some(audit) = self.audit.as_mut() {
            audit.event().upstream = Some(upstream.to_owned());
        }
    }
}

fn connect_error(error: Error) -> &'static str {
    match error {
        Error::Timeout(_) => "timeout",
        _ => "connect",
    }
}

pub(super) struct Resolver {
    endpoint: Endpoint,
    tls: Option<Arc<rustls::ClientConfig>>,
    pool_limit: usize,
    timeout: Duration,
}

pub(crate) struct DnsPool {
    tcp_idle: Mutex<Vec<(Instant, ConnectedTunnel)>>,
    tcp_slots: Semaphore,
    doh: AsyncMutex<Option<Arc<Session>>>,
}

impl DnsPool {
    pub(super) async fn close(&self) {
        self.tcp_idle.lock().unwrap().clear();
        let session = self.doh.lock().await.take();
        if let Some(session) = session
            && let Ok(mut session) = Arc::try_unwrap(session)
        {
            session.driver.abort();
            let _ = (&mut session.driver).await;
        }
    }
    pub(super) fn expire_idle(&self) {
        self.tcp_idle
            .lock()
            .unwrap()
            .retain(|(since, _)| since.elapsed() < IDLE);
    }
}

struct Session {
    upstream: String,
    sender: SendRequest<Bytes>,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl Resolver {
    pub fn new(cfg: &DnsConfig) -> Result<Self> {
        let endpoint = cfg.endpoint()?;
        let tls = if endpoint.https_uri.is_some() {
            Some(build_client_tls_config(
                &ClientTlsConfig {
                    ca_cert: cfg.ca_cert.clone(),
                    ..Default::default()
                },
                &[b"h2"],
            )?)
        } else {
            None
        };
        Ok(Self {
            endpoint,
            tls,
            pool_limit: cfg.max_inflight.min(8),
            timeout: cfg.timeout,
        })
    }

    pub fn target(&self) -> &crate::target::TargetAddr {
        &self.endpoint.target
    }

    pub fn transport(&self) -> &'static str {
        if self.tls.is_some() { "doh" } else { "tcp" }
    }

    pub async fn exchange(
        &self,
        generation: &Generation,
        request: &Request,
        bytes: Vec<u8>,
        ctx: &mut QueryContext<'_>,
    ) -> Exchange<Answer> {
        let manager = &generation.manager;
        let pool = generation.dns_pool.get_or_init(|| DnsPool {
            tcp_idle: Mutex::new(Vec::new()),
            tcp_slots: Semaphore::new(self.pool_limit),
            doh: AsyncMutex::new(None),
        });
        match &self.endpoint.https_uri {
            Some(uri) => self.doh(pool, manager, uri, request, bytes, ctx).await,
            None => self.tcp(pool, manager, request, &bytes, ctx).await,
        }
    }

    async fn tcp(
        &self,
        pool: &DnsPool,
        manager: &UpstreamManager,
        req: &Request,
        data: &[u8],
        ctx: &mut QueryContext<'_>,
    ) -> Exchange<Answer> {
        let _slot = pool.tcp_slots.acquire().await.map_err(|_| "closed")?;
        let idle = {
            let mut idle = pool.tcp_idle.lock().unwrap();
            std::iter::from_fn(|| idle.pop()).find_map(|(since, mut conn)| {
                // EOF, an error, or unexpected unread data invalidates an idle connection.
                (since.elapsed() < IDLE && conn.stream.read(&mut [0]).now_or_never().is_none())
                    .then_some(conn)
            })
        };
        let mut conn = match idle {
            Some(conn) => {
                ctx.via(&conn.upstream_name);
                conn
            }
            None => ctx.connect(manager, &self.endpoint.target).await?,
        };
        write_frame(&mut conn.stream, data)
            .await
            .map_err(|_| "io")?;
        let bytes = read_frame(&mut conn.stream)
            .await
            .map_err(|_| "io")?
            .ok_or("io")?;
        let message = req.validate(&bytes, req.id, 0).ok_or("invalid_response")?;
        pool.tcp_idle.lock().unwrap().push((Instant::now(), conn));
        Ok(Answer {
            bytes,
            message,
            age: 0,
        })
    }

    async fn new_session(
        &self,
        manager: &UpstreamManager,
        ctx: &mut QueryContext<'_>,
    ) -> Exchange<Arc<Session>> {
        let tunnel = ctx.connect(manager, &self.endpoint.target).await?;
        let name = tls_server_name(&self.endpoint.target.host_str()).map_err(|_| "tls")?;
        let tls = tokio_rustls::TlsConnector::from(self.tls.clone().expect("DoH TLS config"))
            .connect(name, tunnel.stream)
            .await
            .map_err(|_| "tls")?;
        if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err("alpn");
        }
        let (sender, mut conn) = h2::client::Builder::new()
            .enable_push(false)
            .max_header_list_size(16 * 1024)
            .handshake(tls)
            .await
            .map_err(|_| "http2")?;
        // The h2 handshake sends our preface. Drive a PING round trip before publishing
        // the session so a peer stalled before SETTINGS cannot poison the pool.
        let mut pings = conn.ping_pong().ok_or("http2")?;
        tokio::select! {
            pong = pings.ping(h2::Ping::opaque()) => pong.map_err(|_| "http2")?,
            _ = &mut conn => return Err("http2"),
        };
        let probe_timeout = self.timeout;
        let driver = tokio::spawn(async move {
            let _guard = tunnel._guard;
            let probe = async {
                loop {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    if !matches!(
                        tokio::time::timeout(probe_timeout, pings.ping(h2::Ping::opaque())).await,
                        Ok(Ok(_))
                    ) {
                        break;
                    }
                }
            };
            tokio::select! { _ = conn => {}, _ = probe => {} }
        });
        Ok(Arc::new(Session {
            sender,
            driver,
            upstream: tunnel.upstream_name,
        }))
    }

    async fn session(
        &self,
        pool: &DnsPool,
        manager: &UpstreamManager,
        ctx: &mut QueryContext<'_>,
    ) -> Exchange<Arc<Session>> {
        let mut slot = pool.doh.lock().await;
        if let Some(session) = slot.as_ref()
            && !session.driver.is_finished()
        {
            return Ok(session.clone());
        }
        let session = self.new_session(manager, ctx).await?;
        *slot = Some(session.clone());
        Ok(session)
    }

    async fn doh(
        &self,
        pool: &DnsPool,
        manager: &UpstreamManager,
        uri: &http::Uri,
        req: &Request,
        mut bytes: Vec<u8>,
        ctx: &mut QueryContext<'_>,
    ) -> Exchange<Answer> {
        let mut session = self.session(pool, manager, ctx).await?;
        ctx.via(&session.upstream);
        let mut sender = match session.sender.clone().ready().await {
            Ok(sender) => sender,
            Err(_) => {
                // GOAWAY before stream creation is safe to retry on a new session.
                let mut slot = pool.doh.lock().await;
                if slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, &session)) {
                    *slot = None;
                }
                drop(slot);
                if let Some(audit) = ctx.audit.as_mut() {
                    audit.event().upstream = None;
                }
                session = self.session(pool, manager, ctx).await?;
                ctx.via(&session.upstream);
                session.sender.clone().ready().await.map_err(|_| "http2")?
            }
        };
        let headers = http::Request::post(uri)
            .version(http::Version::HTTP_2)
            .header(http::header::CONTENT_TYPE, DNS_MEDIA)
            .header(http::header::ACCEPT, DNS_MEDIA)
            .body(())
            .map_err(|_| "http2")?;
        let (response, mut stream) = sender.send_request(headers, false).map_err(|_| "http2")?;
        bytes[..2].fill(0);
        stream
            .send_data(Bytes::from(bytes), true)
            .map_err(|_| "http2")?;
        let response = response.await.map_err(|_| "http2")?;
        if !response.status().is_success() {
            return Err("http_status");
        }
        let media = response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next());
        if !media.is_some_and(|m| m.trim().eq_ignore_ascii_case(DNS_MEDIA)) {
            return Err("content_type");
        }
        let age = match response.headers().get(http::header::AGE) {
            Some(raw) => {
                let digits = raw.to_str().map_err(|_| "http_headers")?;
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("http_headers");
                }
                digits.parse().unwrap_or(u32::MAX)
            }
            None => 0,
        };
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|_| "http2")?;
            if chunk.len() > MAX_MESSAGE - bytes.len() {
                return Err("oversize");
            }
            bytes.extend_from_slice(&chunk);
            body.flow_control()
                .release_capacity(chunk.len())
                .map_err(|_| "http2")?;
        }
        let message = req.validate(&bytes, 0, age).ok_or("invalid_response")?;
        Ok(Answer {
            bytes,
            message,
            age,
        })
    }
}
