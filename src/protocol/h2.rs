use crate::common_config::BasicAuthConfig;
use crate::error::{Error, Result};
use crate::protocol::headers::encode_basic_auth;
use crate::target::TargetAddr;
use bytes::{Buf, Bytes, BytesMut};
use http::header::{HeaderName, HeaderValue, PROXY_AUTHORIZATION};
use http::{Method, Request, Uri};
use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const H2_RESERVE_CHUNK: usize = 256 * 1024;
const H2_SLAB_CAPACITY: usize = 256 * 1024;

/// RAII guard that decrements a pool's active stream counter when dropped.
#[derive(Debug)]
pub struct StreamCounterGuard {
    counter: Arc<AtomicUsize>,
}

impl StreamCounterGuard {
    pub fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for StreamCounterGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Bidirectional `AsyncRead + AsyncWrite` adapter over an HTTP/2 `CONNECT` stream
/// (used identically by both `hc-client` and `hc-server`).
pub struct H2TunnelStream {
    recv: h2::RecvStream,
    recv_buf: Bytes,
    send: h2::SendStream<Bytes>,
    write_slab: BytesMut,
    shutdown_sent: bool,
    _guard: Option<StreamCounterGuard>,
}

impl H2TunnelStream {
    pub fn new(
        recv: h2::RecvStream,
        send: h2::SendStream<Bytes>,
        guard: Option<StreamCounterGuard>,
    ) -> Self {
        Self {
            recv,
            recv_buf: Bytes::new(),
            send,
            write_slab: BytesMut::with_capacity(H2_SLAB_CAPACITY),
            shutdown_sent: false,
            _guard: guard,
        }
    }

    fn freeze_slice(&mut self, data: &[u8]) -> Bytes {
        if self.write_slab.capacity() < data.len() {
            self.write_slab = BytesMut::with_capacity(H2_SLAB_CAPACITY.max(data.len()));
        }
        self.write_slab.extend_from_slice(data);
        self.write_slab.split().freeze()
    }
}

impl AsyncRead for H2TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.recv_buf.is_empty() {
                let n = self.recv_buf.len().min(buf.remaining());
                buf.put_slice(&self.recv_buf[..n]);
                self.recv_buf.advance(n);
                return Poll::Ready(Ok(()));
            }

            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())), // EOF
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(format!("h2 recv error: {e}"))));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    self.recv_buf = chunk;
                }
            }
        }
    }
}

impl AsyncWrite for H2TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let avail = self.send.capacity();
        if avail > 0 {
            let n = avail.min(buf.len());
            let payload = self.freeze_slice(&buf[..n]);
            self.send
                .send_data(payload, false)
                .map_err(|e| io::Error::other(format!("h2 send_data error: {e}")))?;
            return Poll::Ready(Ok(n));
        }

        let reserve = buf.len().max(H2_RESERVE_CHUNK);
        self.send.reserve_capacity(reserve);
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 send stream closed",
            ))),
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::other(format!("h2 capacity error: {e}"))))
            }
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(buf.len());
                if n == 0 {
                    self.send.reserve_capacity(reserve);
                    return Poll::Pending;
                }
                let payload = self.freeze_slice(&buf[..n]);
                self.send
                    .send_data(payload, false)
                    .map_err(|e| io::Error::other(format!("h2 send_data error: {e}")))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

/// Builds an RFC 9113 §8.5 compliant HTTP/2 `CONNECT` request (authority-form URI:
/// `:method = CONNECT`, `:authority = host:port`, no `:scheme` or `:path`).
pub fn build_h2_connect_request(
    target: &TargetAddr,
    auth: Option<&BasicAuthConfig>,
    extra_headers: &BTreeMap<String, String>,
) -> Result<Request<()>> {
    let authority = target.to_authority();
    let uri = Uri::builder()
        .authority(authority.as_str())
        .build()
        .map_err(|e| Error::Http2(format!("invalid CONNECT authority '{authority}': {e}")))?;

    let mut builder = Request::builder().method(Method::CONNECT).uri(uri);

    let mut has_proxy_auth = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        if k.eq_ignore_ascii_case("proxy-authorization") {
            has_proxy_auth = true;
        }
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| Error::Http2(format!("invalid header name '{k}': {e}")))?;
        let val = HeaderValue::from_str(v)
            .map_err(|e| Error::Http2(format!("invalid header value for '{k}': {e}")))?;
        builder = builder.header(name, val);
    }

    if !has_proxy_auth && let Some(a) = auth {
        let encoded = encode_basic_auth(a);
        let val = HeaderValue::from_str(&encoded)
            .map_err(|e| Error::Http2(format!("invalid proxy-authorization header: {e}")))?;
        builder = builder.header(PROXY_AUTHORIZATION, val);
    }

    builder
        .body(())
        .map_err(|e| Error::Http2(format!("failed to build HTTP/2 CONNECT request: {e}")))
}

/// Sends an HTTP/2 `CONNECT` request on an already-ready `SendRequest` and wraps the
/// resulting bidirectional stream into `H2TunnelStream`.
pub async fn open_h2_tunnel(
    send_request: &mut h2::client::SendRequest<Bytes>,
    target: &TargetAddr,
    auth: Option<&BasicAuthConfig>,
    extra_headers: &BTreeMap<String, String>,
    guard: Option<StreamCounterGuard>,
) -> Result<H2TunnelStream> {
    let req = build_h2_connect_request(target, auth, extra_headers)?;
    let (resp_fut, send_stream) = send_request
        .send_request(req, false)
        .map_err(|e| Error::Http2(format!("h2 send_request failed: {e}")))?;

    let resp = resp_fut
        .await
        .map_err(|e| Error::Http2(format!("h2 response future failed: {e}")))?;

    let status = resp.status();
    if status.is_success() {
        let recv_stream = resp.into_body();
        Ok(H2TunnelStream::new(recv_stream, send_stream, guard))
    } else if status.as_u16() == 407 {
        Err(Error::AuthFailed)
    } else {
        Err(Error::ConnectRejected {
            status: status.as_u16(),
            reason: status.canonical_reason().unwrap_or("").to_string(),
        })
    }
}
