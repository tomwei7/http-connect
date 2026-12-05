use crate::client::config::UpstreamConfig;
use crate::error::{Error, Result};
use crate::protocol::BoxTunnelStream;
use crate::protocol::h1::handshake_http1_connect;
use crate::protocol::h2::open_h2_tunnel;
use crate::target::TargetAddr;
use crate::transport::socket::{SocketOptions, connect_tcp_host};
use crate::transport::tls::{build_client_tls_config, upstream_server_name};
use std::sync::Arc;
use tokio_rustls::TlsConnector;

/// Builds a TLS `ClientConfig` advertising ALPN `["h2", "http/1.1"]`.
pub fn build_auto_tls_config(upstream: &UpstreamConfig) -> Result<Arc<rustls::ClientConfig>> {
    build_client_tls_config(&upstream.tls, &[b"h2", b"http/1.1"])
}

/// Connects via TLS with ALPN `["h2", "http/1.1"]` and uses whichever protocol the server negotiates.
/// Returns `(stream, negotiated_protocol_label)`.
pub async fn connect_auto_tls(
    upstream: &UpstreamConfig,
    target: &TargetAddr,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<(BoxTunnelStream, &'static str)> {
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
    .map_err(|_| Error::Timeout("auto TLS handshake timed out".into()))?
    .map_err(|e| Error::Tls(format!("auto TLS handshake failed: {e}")))?;

    let negotiated_h2 = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .is_some_and(|p| p == b"h2");

    if negotiated_h2 {
        let (send_req, conn) = tokio::time::timeout(
            upstream.connect_timeout,
            h2::client::Builder::new()
                .max_frame_size(64 * 1024)
                .initial_window_size(4 * 1024 * 1024)
                .initial_connection_window_size(16 * 1024 * 1024)
                .handshake(tls_stream),
        )
        .await
        .map_err(|_| Error::Timeout("auto HTTP/2 handshake timed out".into()))?
        .map_err(|e| Error::Http2(format!("auto HTTP/2 handshake failed: {e}")))?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut ready = send_req
            .ready()
            .await
            .map_err(|e| Error::Http2(format!("h2 send_request not ready: {e}")))?;

        let tunnel = tokio::time::timeout(
            upstream.connect_timeout,
            open_h2_tunnel(
                &mut ready,
                target,
                upstream.auth.as_ref(),
                &upstream.headers,
                None,
            ),
        )
        .await
        .map_err(|_| Error::Timeout("auto HTTP/2 CONNECT timed out".into()))??;

        Ok((Box::pin(tunnel), "http2"))
    } else {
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
        .map_err(|_| Error::Timeout("auto HTTPS/1.1 CONNECT timed out".into()))??;

        Ok((Box::pin(tunnel), "https1"))
    }
}
