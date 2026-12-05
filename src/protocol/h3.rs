use crate::common_config::BasicAuthConfig;
use crate::error::{Error, Result};
use crate::protocol::h2::StreamCounterGuard;
use crate::protocol::headers::encode_basic_auth;
use crate::target::TargetAddr;
use bytes::{Buf, Bytes};
use http::header::{HeaderName, HeaderValue, PROXY_AUTHORIZATION};
use http::{Method, Request, Uri};
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const H3_BRIDGE_BUFFER_BYTES: usize = 64 * 1024;

/// Bidirectional `AsyncRead + AsyncWrite` adapter over an HTTP/3 `CONNECT` bidirectional stream.
///
/// Bridges `h3`'s async `send_data` / `finish` / `recv_data` APIs through a bounded
/// `tokio::io::DuplexStream` with full backpressure. `poll_shutdown` waits until the write pump
/// has drained all buffered bytes into QUIC `DATA` frames and completed `h3_send.finish()`.
pub struct H3TunnelStream {
    duplex: DuplexStream,
    duplex_shutdown_done: bool,
    write_done_rx: Option<oneshot::Receiver<()>>,
    _guard: Option<StreamCounterGuard>,
    read_task: JoinHandle<()>,
}

impl Drop for H3TunnelStream {
    fn drop(&mut self) {
        // Dropping `self.duplex` closes the bridge reader cleanly so the write pump can flush
        // and exit naturally without aborting in-flight QUIC frames; abort only the read pump.
        self.read_task.abort();
    }
}

impl AsyncRead for H3TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.duplex).poll_read(cx, buf)
    }
}

impl AsyncWrite for H3TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.duplex).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.duplex).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.duplex_shutdown_done {
            match Pin::new(&mut self.duplex).poll_shutdown(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    self.duplex_shutdown_done = true;
                }
            }
        }

        if let Some(rx) = self.write_done_rx.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(_) => {
                    self.write_done_rx = None;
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
    let (mut h3_send, mut h3_recv) = stream.split();
    let (client_end, bridge_end) = tokio::io::duplex(H3_BRIDGE_BUFFER_BYTES);
    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_end);
    let (write_done_tx, write_done_rx) = oneshot::channel();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match bridge_read.read(&mut buf).await {
                Ok(0) => {
                    if let Err(e) = h3_send.finish().await {
                        tracing::debug!(error = %e, "h3 client send finish error");
                    }
                    break;
                }
                Ok(n) => {
                    if let Err(e) = h3_send.send_data(Bytes::copy_from_slice(&buf[..n])).await {
                        tracing::debug!(error = %e, "h3 client send_data error");
                        break;
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "h3 client bridge_read error");
                    break;
                }
            }
        }
        let _ = write_done_tx.send(());
    });

    let read_task = tokio::spawn(async move {
        loop {
            match h3_recv.recv_data().await {
                Ok(Some(mut chunk)) => {
                    while chunk.has_remaining() {
                        let slice = chunk.chunk();
                        if bridge_write.write_all(slice).await.is_err() {
                            return;
                        }
                        let len = slice.len();
                        chunk.advance(len);
                    }
                }
                Ok(None) => {
                    let _ = bridge_write.shutdown().await;
                    break;
                }
                Err(e) => {
                    tracing::debug!(error = %e, "h3 client recv_data error");
                    let _ = bridge_write.shutdown().await;
                    break;
                }
            }
        }
    });

    H3TunnelStream {
        duplex: client_end,
        duplex_shutdown_done: false,
        write_done_rx: Some(write_done_rx),
        _guard: guard,
        read_task,
    }
}

/// Wraps a server-side `h3::server::RequestStream` after sending a 200 `CONNECT` response.
pub fn server_stream_to_tunnel(
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> H3TunnelStream {
    let (mut h3_send, mut h3_recv) = stream.split();
    let (client_end, bridge_end) = tokio::io::duplex(H3_BRIDGE_BUFFER_BYTES);
    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_end);
    let (write_done_tx, write_done_rx) = oneshot::channel();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match bridge_read.read(&mut buf).await {
                Ok(0) => {
                    if let Err(e) = h3_send.finish().await {
                        tracing::debug!(error = %e, "h3 server send finish error");
                    }
                    break;
                }
                Ok(n) => {
                    if let Err(e) = h3_send.send_data(Bytes::copy_from_slice(&buf[..n])).await {
                        tracing::debug!(error = %e, "h3 server send_data error");
                        break;
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "h3 server bridge_read error");
                    break;
                }
            }
        }
        let _ = write_done_tx.send(());
    });

    let read_task = tokio::spawn(async move {
        loop {
            match h3_recv.recv_data().await {
                Ok(Some(mut chunk)) => {
                    while chunk.has_remaining() {
                        let slice = chunk.chunk();
                        if bridge_write.write_all(slice).await.is_err() {
                            return;
                        }
                        let len = slice.len();
                        chunk.advance(len);
                    }
                }
                Ok(None) => {
                    let _ = bridge_write.shutdown().await;
                    break;
                }
                Err(e) => {
                    tracing::debug!(error = %e, "h3 server recv_data error");
                    let _ = bridge_write.shutdown().await;
                    break;
                }
            }
        }
    });

    H3TunnelStream {
        duplex: client_end,
        duplex_shutdown_done: false,
        write_done_rx: Some(write_done_rx),
        _guard: None,
        read_task,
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
