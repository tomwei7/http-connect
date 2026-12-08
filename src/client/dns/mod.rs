mod config;
mod outbound;
mod udp;
mod wire;

pub use config::DnsConfig;
pub(crate) use outbound::DnsPool;

use super::reload::Generation;
use super::reload::UpstreamsReloader;
use crate::error::{Error, Result};
use crate::metrics::{DnsLabels, Metrics};
use domain::base::iana::OptRcode;
use outbound::Resolver;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use wire::{Reject, Request, read_frame, write_frame};

pub(super) struct Listener {
    pub addr: SocketAddr,
    udp: Arc<udp::Socket>,
    tcp: TcpListener,
    service: Arc<Service>,
}

struct Service {
    config: DnsConfig,
    resolver: Resolver,
    reloader: Arc<UpstreamsReloader>,
    metrics: Arc<Metrics>,
    inflight: Arc<Semaphore>,
}

struct Exchange {
    request: Request,
    generation: Arc<Generation>,
    _permit: OwnedSemaphorePermit,
    metrics: Arc<Metrics>,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.metrics.dns_inflight.dec();
    }
}

impl Listener {
    pub async fn bind(
        config: DnsConfig,
        reloader: Arc<UpstreamsReloader>,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        config.validate()?;
        let options = config.clone();
        let resolver = tokio::task::spawn_blocking(move || Resolver::new(&options))
            .await
            .map_err(|e| Error::Config(format!("DNS initialization failed: {e}")))??;
        let tcp = TcpListener::bind(config.listen).await?;
        let addr = tcp.local_addr()?;
        let udp = Arc::new(udp::Socket::bind(addr).await?);
        tracing::info!(listen = %addr, resolver = %resolver.target(), transport = resolver.transport(), "DNS listener ready (UDP/TCP)");
        let inflight = Arc::new(Semaphore::new(config.max_inflight));
        Ok(Self {
            addr,
            udp,
            tcp,
            service: Arc::new(Service {
                config,
                resolver,
                reloader,
                metrics,
                inflight,
            }),
        })
    }

    pub async fn run(self, cancel: CancellationToken) {
        let clients = Arc::new(Semaphore::new(self.service.config.max_inflight));
        let mut buffer = vec![0; wire::MAX_MESSAGE];
        let mut tasks = JoinSet::new();
        let mut reap = tokio::time::interval(Duration::from_secs(15));
        loop {
            while tasks.try_join_next().is_some() {}
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = reap.tick() => {
                    if let Some(pool) = self.service.reloader.generation().dns_pool.get() { pool.expire_idle(); }
                }
                received = self.udp.recv(&mut buffer) => {
                    let Ok(meta) = received else { continue };
                    if !self.service.config.permits(meta.addr) { continue; }
                    // Linux GRO can deliver several datagrams in one read.
                    for data in buffer[..meta.len].chunks(meta.stride.max(1)) {
                        self.receive_udp(data, meta, &mut tasks);
                    }
                }
                accepted = self.tcp.accept() => {
                    let Ok((stream, peer)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    };
                    if !self.service.config.permits(peer) { continue; }
                    if let Ok(permit) = clients.clone().try_acquire_owned() {
                        let svc = self.service.clone();
                        tasks.spawn(async move { let _client = permit; svc.serve_tcp(stream).await; });
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
        tasks.shutdown().await;
        if let Some(pool) = self.service.reloader.generation().dns_pool.get() {
            pool.close().await;
        }
    }

    fn receive_udp(&self, data: &[u8], meta: quinn::udp::RecvMeta, tasks: &mut JoinSet<()>) {
        let start = Instant::now();
        match self.service.admit(data, "udp", start) {
            Ok(exchange) => {
                let bytes = data.to_vec();
                let socket = self.udp.clone();
                let svc = self.service.clone();
                tasks.spawn(async move {
                    let reply = svc.answer(&exchange, bytes, "udp", start).await;
                    let _ =
                        timeout_at(start + svc.config.timeout, socket.reply(&meta, &reply)).await;
                });
            }
            Err(Some(reply)) => {
                let _ = self.udp.try_reply(&meta, &reply);
            }
            Err(None) => {}
        }
    }
}

impl Service {
    fn record(&self, inbound: &'static str, result: &'static str, start: Instant) {
        self.metrics
            .dns_queries
            .get_or_create(&DnsLabels {
                inbound,
                resolver: self.resolver.transport(),
                result,
            })
            .inc();
        self.metrics
            .dns_duration
            .observe(start.elapsed().as_secs_f64());
    }

    fn admit(
        &self,
        bytes: &[u8],
        inbound: &'static str,
        start: Instant,
    ) -> std::result::Result<Exchange, Option<Vec<u8>>> {
        let admission = match self.inflight.clone().try_acquire_owned() {
            Ok(permit) => Request::parse(bytes).map(|request| (request, permit)),
            Err(_) => Err(Request::overloaded(bytes)),
        };
        let (request, permit) = match admission {
            Ok(admitted) => admitted,
            Err(Reject::Drop) => return Err(None),
            Err(Reject::Reply(reply, kind)) => {
                self.record(inbound, kind, start);
                return Err(Some(reply));
            }
        };
        self.metrics.dns_inflight.inc();
        Ok(Exchange {
            request,
            generation: self.reloader.generation(),
            _permit: permit,
            metrics: self.metrics.clone(),
        })
    }

    async fn answer(
        &self,
        exchange: &Exchange,
        bytes: Vec<u8>,
        inbound: &'static str,
        start: Instant,
    ) -> Vec<u8> {
        let request = &exchange.request;
        let deadline = start + self.config.timeout;
        let result = timeout_at(
            deadline,
            self.resolver
                .exchange(&exchange.generation, request, bytes, deadline),
        )
        .await
        .unwrap_or(Err("timeout"))
        .map(|answer| {
            let kind = match answer.message.rcode {
                OptRcode::NXDOMAIN => "nxdomain",
                OptRcode::NOERROR => "ok",
                OptRcode::SERVFAIL => "resolver_servfail",
                OptRcode::REFUSED => "refused",
                _ => "other_rcode",
            };
            let (reply, truncated) =
                request.deliver(answer.bytes, &answer.message, answer.age, inbound == "udp");
            if truncated {
                self.metrics.dns_truncated.inc();
            }
            (reply, kind)
        });
        let (reply, kind) = result.unwrap_or_else(|kind| (request.servfail(), kind));
        self.record(inbound, kind, start);
        reply
    }

    async fn serve_tcp(&self, mut stream: TcpStream) {
        while let Ok(Ok(bytes)) = timeout(self.config.timeout, read_frame(&mut stream)).await {
            let start = Instant::now();
            let reply = match self.admit(&bytes, "tcp", start) {
                Ok(exchange) => self.answer(&exchange, bytes, "tcp", start).await,
                Err(Some(reply)) => reply,
                Err(None) => return,
            };
            if !matches!(
                timeout_at(
                    start + self.config.timeout,
                    write_frame(&mut stream, &reply)
                )
                .await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    }
}
