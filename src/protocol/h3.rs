use crate::common_config::BasicAuthConfig;
use crate::error::{Error, Result};
use crate::protocol::h2::StreamCounterGuard;
use crate::protocol::headers::encode_basic_auth;
use crate::target::TargetAddr;
use bytes::{Buf, Bytes, BytesMut};
use http::header::{HeaderName, HeaderValue, PROXY_AUTHORIZATION};
use http::{Method, Request, Uri};
use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::ReusableBoxFuture;

const H3_MAX_WRITE_CHUNK: usize = 64 * 1024;
const H3_SLAB_CAPACITY: usize = 256 * 1024;

type H3ClientSend = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type H3ClientRecv = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
type H3SendFuture = ReusableBoxFuture<
    'static,
    (
        H3ClientSend,
        std::result::Result<(), h3::error::StreamError>,
    ),
>;

enum H3SendPhase {
    Idle,
    Sending(usize),
    Finishing,
    Closed,
}

/// Bidirectional `AsyncRead + AsyncWrite` adapter over an HTTP/3 `CONNECT` bidirectional stream.
///
/// Drives `h3_recv.poll_recv_data()` and `h3_send.send_data()` / `finish()` directly with zero
/// background tasks, zero intermediate channels, and a reusable `BytesMut` write slab +
/// `ReusableBoxFuture` to avoid per-write allocations and keep payloads cache-hot.
pub struct H3TunnelStream {
    h3_recv: H3ClientRecv,
    recv_buf: Bytes,
    recv_eof: bool,
    h3_send: Option<H3ClientSend>,
    send_phase: H3SendPhase,
    send_fut: H3SendFuture,
    write_slab: BytesMut,
    _guard: Option<StreamCounterGuard>,
}

impl H3TunnelStream {
    fn poll_sending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let n = match self.send_phase {
            H3SendPhase::Sending(n) => n,
            _ => return Poll::Ready(Ok(0)),
        };
        match self.send_fut.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((h3_send, Ok(()))) => {
                self.h3_send = Some(h3_send);
                self.send_phase = H3SendPhase::Idle;
                Poll::Ready(Ok(n))
            }
            Poll::Ready((_, Err(e))) => {
                self.send_phase = H3SendPhase::Closed;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("h3 send_data failed: {e}"),
                )))
            }
        }
    }
}

impl AsyncRead for H3TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.recv_eof && self.recv_buf.is_empty() {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.recv_buf.is_empty() {
                let n = self.recv_buf.len().min(buf.remaining());
                buf.put_slice(&self.recv_buf[..n]);
                self.recv_buf.advance(n);
                return Poll::Ready(Ok(()));
            }

            match self.h3_recv.poll_recv_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(None)) => {
                    self.recv_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(Some(mut chunk))) => {
                    if !chunk.has_remaining() {
                        continue;
                    }
                    while chunk.has_remaining() && buf.remaining() > 0 {
                        let src = chunk.chunk();
                        let n = src.len().min(buf.remaining());
                        buf.put_slice(&src[..n]);
                        chunk.advance(n);
                    }
                    if chunk.has_remaining() {
                        self.recv_buf = chunk.copy_to_bytes(chunk.remaining());
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => {
                    self.recv_eof = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("h3 recv_data failed: {e}"),
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for H3TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if matches!(self.send_phase, H3SendPhase::Sending(_)) {
            return self.poll_sending(cx);
        }

        let Some(mut h3_send) = (match self.send_phase {
            H3SendPhase::Idle => self.h3_send.take(),
            _ => None,
        }) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h3 send stream closed",
            )));
        };

        let n = buf.len().min(H3_MAX_WRITE_CHUNK);
        if self.write_slab.capacity() < n {
            self.write_slab = BytesMut::with_capacity(H3_SLAB_CAPACITY.max(n));
        }
        self.write_slab.extend_from_slice(&buf[..n]);
        let item = self.write_slab.split().freeze();

        self.send_fut.set(async move {
            let res = h3_send.send_data(item).await;
            (h3_send, res)
        });
        self.send_phase = H3SendPhase::Sending(n);
        self.poll_sending(cx)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.send_phase, H3SendPhase::Sending(_)) {
            return self.poll_sending(cx).map_ok(|_| ());
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.send_phase, H3SendPhase::Sending(_)) {
            match self.poll_sending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }

        if matches!(self.send_phase, H3SendPhase::Idle)
            && let Some(mut h3_send) = self.h3_send.take()
        {
            self.send_fut.set(async move {
                let res = h3_send.finish().await;
                (h3_send, res)
            });
            self.send_phase = H3SendPhase::Finishing;
        }

        if matches!(self.send_phase, H3SendPhase::Finishing) {
            match self.send_fut.poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((_, Ok(()))) => {
                    self.send_phase = H3SendPhase::Closed;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready((_, Err(e))) => {
                    self.send_phase = H3SendPhase::Closed;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("h3 finish failed: {e}"),
                    )));
                }
            }
        }

        Poll::Ready(Ok(()))
    }
}

/// Wraps a client-side `h3::client::RequestStream` after receiving a 2xx `CONNECT` response.
pub fn client_stream_to_tunnel(
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    guard: Option<StreamCounterGuard>,
) -> H3TunnelStream {
    let (h3_send, h3_recv) = stream.split();
    H3TunnelStream {
        h3_recv,
        recv_buf: Bytes::new(),
        recv_eof: false,
        h3_send: Some(h3_send),
        send_phase: H3SendPhase::Idle,
        send_fut: ReusableBoxFuture::new(std::future::pending()),
        write_slab: BytesMut::with_capacity(H3_SLAB_CAPACITY),
        _guard: guard,
    }
}

/// Builds an HTTP/3 `CONNECT` request with authority and optional Basic Auth + custom headers.
pub fn build_h3_connect_request(
    target: &TargetAddr,
    auth: Option<&BasicAuthConfig>,
    extra_headers: &BTreeMap<String, String>,
) -> Result<Request<()>> {
    let authority = target.to_authority();
    let uri = Uri::builder()
        .authority(authority.as_str())
        .build()
        .map_err(|e| Error::Http3(format!("invalid CONNECT authority '{authority}': {e}")))?;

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
            .map_err(|e| Error::Http3(format!("invalid header name '{k}': {e}")))?;
        let val = HeaderValue::from_str(v)
            .map_err(|e| Error::Http3(format!("invalid header value for '{k}': {e}")))?;
        builder = builder.header(name, val);
    }

    if !has_proxy_auth && let Some(a) = auth {
        let encoded = encode_basic_auth(a);
        let val = HeaderValue::from_str(&encoded)
            .map_err(|e| Error::Http3(format!("invalid proxy-authorization header: {e}")))?;
        builder = builder.header(PROXY_AUTHORIZATION, val);
    }

    builder
        .body(())
        .map_err(|e| Error::Http3(format!("failed to build HTTP/3 CONNECT request: {e}")))
}

/// Opens a new HTTP/3 `CONNECT` tunnel stream over an active `h3::client::SendRequest`.
pub async fn open_h3_tunnel(
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    target: &TargetAddr,
    auth: Option<&BasicAuthConfig>,
    extra_headers: &BTreeMap<String, String>,
    guard: Option<StreamCounterGuard>,
) -> Result<H3TunnelStream> {
    let req = build_h3_connect_request(target, auth, extra_headers)?;
    let mut stream = send_request
        .send_request(req)
        .await
        .map_err(|e| Error::Http3(format!("h3 send_request failed: {e}")))?;

    let resp = stream
        .recv_response()
        .await
        .map_err(|e| Error::Http3(format!("h3 recv_response failed: {e}")))?;

    let status = resp.status();
    if status.is_success() {
        Ok(client_stream_to_tunnel(stream, guard))
    } else if status.as_u16() == 407 {
        Err(Error::AuthFailed)
    } else {
        Err(Error::ConnectRejected {
            status: status.as_u16(),
            reason: status.canonical_reason().unwrap_or("").to_string(),
        })
    }
}
