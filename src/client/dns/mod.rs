mod config;
mod outbound;
mod udp;
mod wire;

pub use config::DnsConfig;
pub(crate) use outbound::DnsPool;

use super::reload::Generation;
use super::reload::UpstreamsReloader;
use crate::audit::AuditLogger;
use crate::audit::{AuditEvent, DnsQueryFields, PendingAudit};
use crate::error::{Error, Result};
use crate::metrics::{DnsLabels, Metrics};
use domain::base::iana::OptRcode;
use outbound::{QueryContext, Resolver};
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
    audit: Arc<AuditLogger>,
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

enum Admission {
    Forward(Exchange),
    Reply(Vec<u8>, &'static str),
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
        audit: Arc<AuditLogger>,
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
                audit,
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
                    if !self.service.config.permits(meta.addr) {
                        self.service.drop_input("udp", "acl_denied");
                        continue;
                    }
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
                    if !self.service.config.permits(peer) {
                        self.service.drop_input("tcp", "acl_denied");
                        continue;
                    }
                    if let Ok(permit) = clients.clone().try_acquire_owned() {
                        let svc = self.service.clone();
                        tasks.spawn(async move { let _client = permit; svc.serve_tcp(stream, peer).await; });
                    } else {
                        self.service.drop_input("tcp", "connection_limit");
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
        let Some(admission) = self.service.admit(data, "udp", start) else {
            return;
        };
        let mut audit = self.service.start_audit(data, meta.addr, "udp", start);
        match admission {
            Admission::Forward(exchange) => {
                let bytes = data.to_vec();
                let socket = self.udp.clone();
                let svc = self.service.clone();
                tasks.spawn(async move {
                    let reply = svc.answer(&exchange, bytes, "udp", start, &mut audit).await;
                    let sent = matches!(
                        timeout_at(start + svc.config.timeout, socket.reply(&meta, &reply)).await,
                        Ok(Ok(()))
                    );
                    svc.finish_audit(audit, &reply, sent);
                });
            }
            Admission::Reply(reply, reason) => {
                if let Some(audit) = &mut audit {
                    audit.event().reason = Some(reason);
                }
                let sent = self.udp.try_reply(&meta, &reply).is_ok();
                self.service.finish_audit(audit, &reply, sent);
            }
        }
    }
}

impl Service {
    fn start_audit(
        &self,
        query: &[u8],
        peer: SocketAddr,
        transport: &'static str,
        start: Instant,
    ) -> Option<PendingAudit> {
        if !self.audit.dns.enabled {
            return None;
        }
        // Unidentifiable messages are counted; avoid a per-packet audit allocation for them.
        let (qname, qtype) = wire::audit_question(query)?;
        let mut event = AuditEvent::new("client", "dns_query", "cancelled");
        event.client_addr = Some(peer.to_string());
        event.dns = Some(Box::new(DnsQueryFields {
            transport,
            resolver: self.resolver.target().to_string(),
            resolver_transport: self.resolver.transport(),
            qname: Some(qname),
            qtype: Some(qtype),
            rcode: None,
            answer_count: None,
            truncated: None,
            delivery: "no_reply",
            answer_ips: None,
            answer_ips_omitted: None,
        }));
        Some(PendingAudit::new(&self.audit, start.into_std(), event))
    }

    fn finish_audit(&self, audit: Option<PendingAudit>, reply: &[u8], sent: bool) {
        if let Some(mut audit) = audit {
            let event = audit.event();
            event.status = if sent { "responded" } else { "write_failed" }.into();
            let fields = event.dns.as_mut().expect("DNS audit fields");
            wire::audit_response(reply, fields, self.audit.dns.include_answer_ips);
            fields.delivery = if sent { "sent" } else { "write_failed" };
        }
    }

    fn drop_input(&self, inbound: &'static str, result: &'static str) {
        self.metrics
            .dns_dropped
            .get_or_create(&DnsLabels {
                inbound,
                resolver: self.resolver.transport(),
                result,
            })
            .inc();
    }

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

    fn admit(&self, bytes: &[u8], inbound: &'static str, start: Instant) -> Option<Admission> {
        let admission = match self.inflight.clone().try_acquire_owned() {
            Ok(permit) => Request::parse(bytes).map(|request| (request, permit)),
            Err(_) => Err(Request::overloaded(bytes)),
        };
        let (request, permit) = match admission {
            Ok(admitted) => admitted,
            Err(Reject::Drop) => {
                self.drop_input(inbound, "invalid");
                return None;
            }
            Err(Reject::Reply(reply, kind)) => {
                self.record(inbound, kind, start);
                return Some(Admission::Reply(reply, kind));
            }
        };
        self.metrics.dns_inflight.inc();
        Some(Admission::Forward(Exchange {
            request,
            generation: self.reloader.generation(),
            _permit: permit,
            metrics: self.metrics.clone(),
        }))
    }

    async fn answer(
        &self,
        exchange: &Exchange,
        bytes: Vec<u8>,
        inbound: &'static str,
        start: Instant,
        audit: &mut Option<PendingAudit>,
    ) -> Vec<u8> {
        let request = &exchange.request;
        let deadline = start + self.config.timeout;
        let result = timeout_at(
            deadline,
            self.resolver.exchange(
                &exchange.generation,
                request,
                bytes,
                &mut QueryContext { deadline, audit },
            ),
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
        if let Some(audit) = audit {
            audit.event().reason = Some(kind);
        }
        reply
    }

    async fn serve_tcp(&self, mut stream: TcpStream, peer: SocketAddr) {
        loop {
            let bytes = match timeout(self.config.timeout, read_frame(&mut stream)).await {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidData => {
                    self.drop_input("tcp", "invalid_frame");
                    return;
                }
                _ => return,
            };
            let start = Instant::now();
            let Some(admission) = self.admit(&bytes, "tcp", start) else {
                return;
            };
            let mut audit = self.start_audit(&bytes, peer, "tcp", start);
            let reply = match admission {
                Admission::Forward(exchange) => {
                    self.answer(&exchange, bytes, "tcp", start, &mut audit)
                        .await
                }
                Admission::Reply(reply, reason) => {
                    if let Some(audit) = &mut audit {
                        audit.event().reason = Some(reason);
                    }
                    reply
                }
            };
            let sent = matches!(
                timeout_at(
                    start + self.config.timeout,
                    write_frame(&mut stream, &reply)
                )
                .await,
                Ok(Ok(()))
            );
            self.finish_audit(audit, &reply, sent);
            if !sent {
                break;
            }
        }
    }
}
