//! HTTP/1.1 forward proxy. Only the configured upstream transport supplies proxy credentials.
use crate::audit::{AuditEvent, HttpRequestFields, PendingAudit};
use crate::client::ClientFlow;
use crate::client::upstream::ConnectedTunnel;
use crate::error::Error;
use crate::protocol::BoxTunnelStream;
use crate::relay::RelayCounters;
use crate::target::TargetAddr;
use axum::body::Body;
use futures_util::{StreamExt, stream};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version, header,
};
use hyper::body::{Body as _, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::future::poll_fn;
use std::os::fd::AsFd;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_util::io::{InspectReader, InspectWriter};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

pub(in crate::client) async fn serve(
    stream: TcpStream,
    flow: ClientFlow,
    tasks: TaskTracker,
) -> std::io::Result<()> {
    // With half-close enabled Hyper waits for the pending response after a FIN.
    // Monitor socket errors separately so a reset can still cancel that request.
    let errors = TcpStream::from_std(stream.as_fd().try_clone_to_owned()?.into())?;
    let cancel = flow.cancel.clone();
    let metrics = flow.metrics.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let mut flow = flow.clone();
        let tasks = tasks.clone();
        async move {
            let started = Instant::now();
            let connect = req.method() == Method::CONNECT;
            let mut audit = flow.audit.http.enabled.then(|| {
                let mut event = AuditEvent::new("client", "http_request", "cancelled");
                flow.request_id = Some(flow.audit.next_request_id());
                event.request_id = flow.request_id;
                event.client_addr = Some(flow.peer_addr.to_string());
                event.inbound = Some(flow.inbound.name.clone());
                event.mode = Some("http".into());
                event.http = Some(Box::new(HttpRequestFields {
                    method: req.method().to_string(),
                    path: (flow.audit.http.include_path
                        && !connect
                        && req.uri().path().starts_with('/'))
                    .then(|| req.uri().path().to_owned()),
                    status_source: None,
                }));
                PendingAudit::new(&flow.audit, started, event)
            });
            let result = forward(req, flow, tasks, started, &mut audit).await;
            let (response, source, reason) = match result {
                Ok(response) if connect => (response, "proxy", "tunnel_established"),
                Ok(response) => (response, "origin", "origin_response"),
                Err(rejection) => (empty_response(rejection.code), "proxy", rejection.reason),
            };
            if let Some(audit) = audit.as_mut() {
                let event = audit.event();
                event.status = "responded".into();
                event.status_code = Some(response.status().as_u16());
                event.reason = Some(reason);
                event.http.as_mut().unwrap().status_source = Some(source);
            }
            Ok::<_, Infallible>(response)
        }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .half_close(true)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .max_buf_size(32 * 1024)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = errors.ready(Interest::ERROR) => {}
        result = conn => {
            if let Err(error) = result && error.is_parse() {
                metrics.http_parse_errors.inc();
            }
        }
    }
    Ok(())
}

fn empty_response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

struct Rejection {
    code: StatusCode,
    reason: &'static str,
}

impl From<StatusCode> for Rejection {
    fn from(code: StatusCode) -> Self {
        let reason = match code {
            StatusCode::BAD_REQUEST => "invalid_request",
            StatusCode::NOT_IMPLEMENTED => "unsupported_request",
            _ => "invalid_origin_response",
        };
        Self { code, reason }
    }
}

fn gateway_error(error: Error) -> StatusCode {
    match error {
        Error::AclDenied(_) | Error::ConnectRejected { status: 403, .. } => StatusCode::FORBIDDEN,
        Error::Timeout(_) | Error::ConnectRejected { status: 504, .. } => {
            StatusCode::GATEWAY_TIMEOUT
        }
        _ => StatusCode::BAD_GATEWAY,
    }
}

fn strip_hop_headers(headers: &mut HeaderMap) -> Result<(), StatusCode> {
    // Hyper decodes the chunk framing. Other transfer codings would need a decoder.
    let mut codings = headers.get_all(header::TRANSFER_ENCODING).iter();
    if let Some(value) = codings.next()
        && (!value.as_bytes().eq_ignore_ascii_case(b"chunked") || codings.next().is_some())
    {
        return Err(StatusCode::NOT_IMPLEMENTED);
    }
    let mut nominated = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        for token in value
            .to_str()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .split(',')
        {
            if !token.trim().is_empty() {
                nominated.push(
                    HeaderName::from_bytes(token.trim().as_bytes())
                        .map_err(|_| StatusCode::BAD_REQUEST)?,
                );
            }
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    Ok(())
}

// Forward only data frames. Trailers can also carry hop-specific credentials.
fn data_body(incoming: Incoming) -> Body {
    if incoming.is_end_stream() {
        Body::empty()
    } else {
        Body::from_stream(Body::new(incoming).into_data_stream())
    }
}

async fn connect_origin(
    flow: &ClientFlow,
    target: &TargetAddr,
    started: Instant,
    audit: &mut Option<PendingAudit>,
) -> Result<ConnectedTunnel, Rejection> {
    let tunnel = flow.connect(target, started).await.map_err(|e| Rejection {
        code: gateway_error(e),
        reason: "upstream_connect_failed",
    })?;
    if let Some(audit) = audit {
        let event = audit.event();
        event.upstream = Some(tunnel.upstream_name.clone());
        event.protocol = Some(tunnel.protocol.to_owned());
    }
    Ok(tunnel)
}

async fn forward(
    mut req: Request<Incoming>,
    mut flow: ClientFlow,
    tasks: TaskTracker,
    started: Instant,
    audit: &mut Option<PendingAudit>,
) -> Result<Response<Body>, Rejection> {
    let uri = req.uri();
    let authority = uri.authority().ok_or(StatusCode::BAD_REQUEST)?;
    if authority.as_str().contains('@') {
        return Err(StatusCode::BAD_REQUEST.into());
    }

    let connect = req.method() == Method::CONNECT;
    if !connect && uri.scheme_str() != Some("http") {
        return Err(StatusCode::BAD_REQUEST.into());
    }
    let destination = if !connect && authority.host() == authority.as_str() {
        format!("{authority}:80")
    } else {
        authority.to_string()
    };
    let parsed_target = TargetAddr::parse_authority(&destination);
    if let (Some(audit), Ok(target)) = (audit.as_mut(), &parsed_target) {
        audit.event().target = Some(target.to_authority());
    }
    if !connect && req.headers().contains_key(header::UPGRADE) {
        return Err(StatusCode::NOT_IMPLEMENTED.into());
    }
    let target = parsed_target.map_err(|_| StatusCode::BAD_REQUEST)?;
    if connect {
        if uri.scheme().is_some()
            || uri.path_and_query().is_some()
            || req.headers().contains_key(header::TRANSFER_ENCODING)
            || req
                .headers()
                .get(header::CONTENT_LENGTH)
                .is_some_and(|v| v != "0")
        {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        let tunnel = connect_origin(&flow, &target, started, audit).await?;
        let upgrade = hyper::upgrade::on(&mut req);
        tasks.spawn(async move {
            let upgraded = tokio::select! {
                _ = flow.cancel.cancelled() => return,
                result = upgrade => result,
            };
            if let Ok(stream) = upgraded {
                flow.relay(TokioIo::new(stream), target, tunnel, started)
                    .await;
            }
        });
        return Ok(empty_response(StatusCode::OK));
    }

    let host = HeaderValue::from_str(authority.as_str()).map_err(|_| StatusCode::BAD_REQUEST)?;
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    let path = Uri::builder()
        .path_and_query(path)
        .build()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    *req.uri_mut() = path;
    *req.version_mut() = Version::HTTP_11;
    strip_hop_headers(req.headers_mut())?;
    req.headers_mut().insert(header::HOST, host);
    if !req.body().is_end_stream() && !req.headers().contains_key(header::CONTENT_LENGTH) {
        req.headers_mut().insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    // Each origin connection belongs to exactly one request. The downstream may stay alive.
    req.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    let tunnel = connect_origin(&flow, &target, started, audit).await?;
    flow.cancel = flow.cancel.child_token();
    let request_guard = flow.cancel.clone().drop_guard();
    let idle_timeout = flow.relay_opts.idle_timeout;
    let (ready_tx, ready_rx) = oneshot::channel();
    let (done_tx, done_rx) = oneshot::channel();
    tasks.spawn(async move {
        let result = flow
            .with_tunnel(target, tunnel, started, |remote, counters, cancel| {
                drive_origin(remote, counters, cancel, idle_timeout, ready_tx)
            })
            .await;
        let _ = done_tx.send(result);
    });
    let mut sender = ready_rx.await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let response = sender.send_request(req.map(data_body)).await;
    drop(sender);
    let mut resp = match response {
        Ok(resp) => resp,
        Err(_) => {
            let error = done_rx.await.ok().and_then(Result::err);
            return Err(Rejection {
                code: error.map_or(StatusCode::BAD_GATEWAY, gateway_error),
                reason: "origin_io",
            });
        }
    };
    if resp.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED
        || resp.status() == StatusCode::SWITCHING_PROTOCOLS
    {
        return Err(StatusCode::BAD_GATEWAY.into());
    }
    strip_hop_headers(resp.headers_mut()).map_err(|_| StatusCode::BAD_GATEWAY)?;
    // Hyper frames the downstream response for this hop, including a detectable
    // incomplete chunked body for HTTP/1.1 clients of close-delimited origins.
    *resp.version_mut() = Version::HTTP_11;
    Ok(resp.map(|body| {
        if body.is_end_stream() {
            return Body::empty();
        }
        // Keep cancellation bound to the response until its body is consumed or dropped.
        let state = (Body::new(body).into_data_stream(), request_guard);
        Body::from_stream(stream::unfold(state, |(mut data, guard)| async move {
            data.next().await.map(|item| (item, (data, guard)))
        }))
    }))
}

async fn drive_origin(
    remote: BoxTunnelStream,
    counters: RelayCounters,
    cancel: CancellationToken,
    idle_timeout: Duration,
    ready: oneshot::Sender<hyper::client::conn::http1::SendRequest<Body>>,
) -> crate::error::Result<()> {
    let rx = counters.clone();
    let tx = counters.clone();
    let reader = InspectReader::new(remote, move |data| rx.record_rx(data.len() as u64));
    let io = InspectWriter::new(reader, move |data| tx.record_tx(data.len() as u64));
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| Error::Http1(e.to_string()))?;
    ready.send(sender).map_err(|_| Error::Terminated)?;

    tokio::pin!(connection);
    let idle = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle);
    let transferred = || {
        counters
            .tx
            .load(Ordering::Relaxed)
            .wrapping_add(counters.rx.load(Ordering::Relaxed))
    };
    // The connection future owns the tunnel. Dropping it on failure aborts the
    // Incoming body through Hyper's dispatcher, without synthesizing a clean EOF.
    let drive = poll_fn(|cx| {
        let before = transferred();
        if let Poll::Ready(result) = connection.as_mut().poll(cx) {
            return Poll::Ready(result.map_err(|e| Error::Http1(e.to_string())));
        }
        if !idle_timeout.is_zero() {
            if transferred() != before {
                idle.as_mut()
                    .reset(tokio::time::Instant::now() + idle_timeout);
            }
            if idle.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(Error::Timeout("origin idle timeout".into())));
            }
        }
        Poll::Pending
    });
    tokio::select! {
        biased;
        result = drive => result,
        _ = cancel.cancelled() => Err(Error::Terminated),
    }
}
