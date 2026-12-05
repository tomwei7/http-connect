use crate::client::config::UpstreamConfig;
use crate::client::sniff::PrefixedStream;
use crate::common_config::BasicAuthConfig;
use crate::error::{Error, Result};
use crate::protocol::headers::encode_basic_auth;
use crate::protocol::{BoxTunnelStream, TunnelStream};
use crate::target::TargetAddr;
use crate::transport::socket::{SocketOptions, connect_tcp_host};
use crate::transport::tls::{build_client_tls_config, upstream_server_name};
use bytes::BytesMut;
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;

const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

/// Performs an HTTP/1.1 `CONNECT` handshake over an already-connected byte stream (TCP or TLS),
/// preserving any trailing bytes coalesced right after `\r\n\r\n` inside `PrefixedStream`.
pub async fn handshake_http1_connect<S>(
    mut stream: S,
    target: &TargetAddr,
    auth: Option<&BasicAuthConfig>,
    extra_headers: &BTreeMap<String, String>,
) -> Result<PrefixedStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let authority = target.to_authority();
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");

    let mut has_proxy_auth = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        if k.eq_ignore_ascii_case("proxy-authorization") {
            has_proxy_auth = true;
        }
        // Guard against CRLF header injection.
        let clean_k = k.replace(['\r', '\n'], "");
        let clean_v = v.replace(['\r', '\n'], "");
        req.push_str(&format!("{clean_k}: {clean_v}\r\n"));
    }

    if !has_proxy_auth && let Some(a) = auth {
        req.push_str(&format!(
            "Proxy-Authorization: {}\r\n",
            encode_basic_auth(a)
        ));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 1024];

    loop {
        if buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(Error::Http1(
                "CONNECT response headers exceeded 16 KiB".into(),
            ));
        }

        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(&buf) {
            Ok(httparse::Status::Complete(header_len)) => {
                let status = resp.code.unwrap_or(0);
                let reason = resp.reason.unwrap_or("").to_string();
                if (200..300).contains(&status) {
                    let _ = buf.split_to(header_len);
                    return Ok(PrefixedStream::new(buf, stream));
                }
                if status == 407 {
                    return Err(Error::AuthFailed);
                }
                return Err(Error::ConnectRejected { status, reason });
            }
            Ok(httparse::Status::Partial) => {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(Error::Http1(
                        "upstream closed connection before completing CONNECT response".into(),
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(e) => {
                return Err(Error::Http1(format!(
                    "malformed HTTP/1.x CONNECT response: {e}"
                )));
            }
        }
    }
}

/// Establishes a plain TCP HTTP/1.1 CONNECT tunnel.
pub async fn connect_http1(
    upstream: &UpstreamConfig,
    target: &TargetAddr,
) -> Result<BoxTunnelStream> {
    let sock_opts = SocketOptions {
        fwmark: upstream.fwmark,
        interface: upstream.interface.clone(),
        connect_timeout: upstream.connect_timeout,
        tcp_keepalive: true,
    };
    let tcp = connect_tcp_host(&upstream.address, &sock_opts).await?;
    let tunnel = tokio::time::timeout(
        upstream.connect_timeout,
        handshake_http1_connect(tcp, target, upstream.auth.as_ref(), &upstream.headers),
    )
    .await
    .map_err(|_| Error::Timeout("HTTP/1.1 CONNECT handshake timed out".into()))??;
    Ok(Box::pin(tunnel))
}

/// Establishes a TLS (HTTPS) HTTP/1.1 CONNECT tunnel using a pre-built `rustls::ClientConfig`.
pub async fn connect_https1(
    upstream: &UpstreamConfig,
    target: &TargetAddr,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<BoxTunnelStream> {
    let sock_opts = SocketOptions {
        fwmark: upstream.fwmark,
        interface: upstream.interface.clone(),
        connect_timeout: upstream.connect_timeout,
        tcp_keepalive: true,
    };
    let tcp = connect_tcp_host(&upstream.address, &sock_opts).await?;
    let server_name = upstream_server_name(&upstream.address, upstream.tls.sni.as_deref())?;
    let connector = TlsConnector::from(tls_config);

    let tls_stream = tokio::time::timeout(
        upstream.connect_timeout,
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| Error::Timeout("HTTPS/1.1 TLS handshake timed out".into()))?
    .map_err(|e| Error::Tls(format!("TLS handshake failed: {e}")))?;

    let tunnel = tokio::time::timeout(
        upstream.connect_timeout,
        handshake_http1_connect(
            tls_stream,
            target,
            upstream.auth.as_ref(),
            &upstream.headers,
        ),
    )
    .await
    .map_err(|_| Error::Timeout("HTTPS/1.1 CONNECT handshake timed out".into()))??;

    Ok(Box::pin(tunnel))
}

/// Convenience helper that builds a fresh TLS config for `https1`.
pub fn build_https1_tls_config(upstream: &UpstreamConfig) -> Result<Arc<rustls::ClientConfig>> {
    build_client_tls_config(&upstream.tls, &[b"http/1.1"])
}

#[allow(dead_code)]
fn _assert_tunnel<T: TunnelStream>() {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn preserves_coalesced_payload_bytes_after_200_response() {
        let (client_side, mut proxy_side) = tokio::io::duplex(2048);

        let proxy_task = tokio::spawn(async move {
            let mut req = vec![0u8; 512];
            let n = proxy_side.read(&mut req).await.unwrap();
            let req_str = String::from_utf8_lossy(&req[..n]);
            assert!(req_str.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            assert!(req_str.contains("Proxy-Authorization: Basic "));
            assert!(req_str.contains("X-Custom: ok\r\n"));

            // Send HTTP 200 response + immediate target bytes in a single write.
            proxy_side
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nHELLO_TARGET")
                .await
                .unwrap();
        });

        let target = TargetAddr::Domain("example.com".into(), 443);
        let auth = BasicAuthConfig {
            username: "u".into(),
            password: "p".into(),
        };
        let mut headers = BTreeMap::new();
        headers.insert("X-Custom".into(), "ok".into());

        let mut tunnel = handshake_http1_connect(client_side, &target, Some(&auth), &headers)
            .await
            .unwrap();

        let mut data = vec![0u8; 12];
        tunnel.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"HELLO_TARGET");
        proxy_task.await.unwrap();
    }
}
