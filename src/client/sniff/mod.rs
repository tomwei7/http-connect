pub mod http;
pub mod tls;

use crate::client::config::{SniffConfig, SniffProtocol};
use crate::target::{TargetAddr, validate_domain};
use bytes::{Buf, BytesMut};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// Outcome of protocol sniffing on a newly accepted stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffOutcome {
    Disabled,
    Tls(String),
    Http(String),
    Timeout,
    None,
}

impl SniffOutcome {
    pub fn protocol_label(&self) -> &'static str {
        match self {
            SniffOutcome::Disabled => "disabled",
            SniffOutcome::Tls(_) => "tls",
            SniffOutcome::Http(_) => "http",
            SniffOutcome::Timeout => "timeout",
            SniffOutcome::None => "none",
        }
    }

    pub fn host(&self) -> Option<&str> {
        match self {
            SniffOutcome::Tls(h) | SniffOutcome::Http(h) => Some(h.as_str()),
            _ => None,
        }
    }
}

/// Parser step status for incremental protocol sniffing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseStatus {
    Found(String),
    NeedMoreData,
    NotMatched,
}

/// Stream wrapper that replays already-buffered bytes before reading from `inner`.
#[derive(Debug)]
pub struct PrefixedStream<S> {
    prefix: BytesMut,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: BytesMut, inner: S) -> Self {
        Self { prefix, inner }
    }

    pub fn empty(inner: S) -> Self {
        Self {
            prefix: BytesMut::new(),
            inner,
        }
    }

    pub fn into_inner(self) -> (BytesMut, S) {
        (self.prefix, self.inner)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Attempts to sniff TLS SNI or HTTP/1.x Host header from `stream` without losing any bytes.
/// Falls back cleanly to `TargetAddr::Ip(orig_dst)` on timeout or unrecognized protocols
/// (e.g. server-speaks-first protocols like SSH/SMTP).
pub async fn sniff_stream<S>(
    mut stream: S,
    orig_dst: SocketAddr,
    cfg: &SniffConfig,
) -> (PrefixedStream<S>, TargetAddr, SniffOutcome)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !cfg.enabled || cfg.protocols.is_empty() {
        return (
            PrefixedStream::empty(stream),
            TargetAddr::Ip(orig_dst),
            SniffOutcome::Disabled,
        );
    }

    let max_bytes = cfg.max_bytes.max(512);
    let mut buf = BytesMut::with_capacity(max_bytes.min(4096));
    let mut tmp = [0u8; 1024];

    let check_tls = cfg.protocols.contains(&SniffProtocol::Tls);
    let check_http = cfg.protocols.contains(&SniffProtocol::Http);

    let deadline = tokio::time::Instant::now() + cfg.timeout;
    let mut timed_out = false;

    loop {
        if buf.len() >= max_bytes {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            timed_out = true;
            break;
        }

        let to_read = tmp.len().min(max_bytes - buf.len());
        match tokio::time::timeout(remaining, stream.read(&mut tmp[..to_read])).await {
            Ok(Ok(0)) => break, // EOF
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                let mut any_need_more = false;

                if check_tls {
                    match tls::parse_tls_sni(&buf) {
                        ParseStatus::Found(host) => {
                            if is_usable_domain(&host) {
                                let host = host.to_ascii_lowercase();
                                let target = TargetAddr::Domain(host.clone(), orig_dst.port());
                                return (
                                    PrefixedStream::new(buf, stream),
                                    target,
                                    SniffOutcome::Tls(host),
                                );
                            }
                            break;
                        }
                        ParseStatus::NeedMoreData => any_need_more = true,
                        ParseStatus::NotMatched => {}
                    }
                }

                if check_http {
                    match http::parse_http_host(&buf) {
                        ParseStatus::Found(host) => {
                            if is_usable_domain(&host) {
                                let host = host.to_ascii_lowercase();
                                let target = TargetAddr::Domain(host.clone(), orig_dst.port());
                                return (
                                    PrefixedStream::new(buf, stream),
                                    target,
                                    SniffOutcome::Http(host),
                                );
                            }
                            break;
                        }
                        ParseStatus::NeedMoreData => any_need_more = true,
                        ParseStatus::NotMatched => {}
                    }
                }

                if !any_need_more {
                    break;
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {
                timed_out = true;
                break;
            }
        }
    }

    let outcome = if timed_out {
        SniffOutcome::Timeout
    } else {
        SniffOutcome::None
    };
    (
        PrefixedStream::new(buf, stream),
        TargetAddr::Ip(orig_dst),
        outcome,
    )
}

fn is_usable_domain(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    validate_domain(host).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn sniff_http_host_and_replays_exact_bytes() {
        let (mut client, server) = tokio::io::duplex(2048);
        let payload =
            b"GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\nUser-Agent: test\r\n\r\n";
        client.write_all(payload).await.unwrap();

        let cfg = SniffConfig {
            enabled: true,
            timeout: Duration::from_millis(200),
            max_bytes: 2048,
            protocols: vec![SniffProtocol::Tls, SniffProtocol::Http],
        };
        let orig: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let (mut prefixed, target, outcome) = sniff_stream(server, orig, &cfg).await;

        assert_eq!(target, TargetAddr::Domain("example.com".into(), 80));
        assert_eq!(outcome, SniffOutcome::Http("example.com".into()));

        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        prefixed.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn sniff_times_out_for_server_first_protocol() {
        let (_client, server) = tokio::io::duplex(1024);
        let cfg = SniffConfig {
            enabled: true,
            timeout: Duration::from_millis(50),
            max_bytes: 1024,
            protocols: vec![SniffProtocol::Tls, SniffProtocol::Http],
        };
        let orig: SocketAddr = "1.2.3.4:22".parse().unwrap();
        let (_prefixed, target, outcome) = sniff_stream(server, orig, &cfg).await;
        assert_eq!(target, TargetAddr::Ip(orig));
        assert_eq!(outcome, SniffOutcome::Timeout);
    }
}
