use http_connect::client::{ClientRuntime, config::ClientConfig};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

struct Fixture {
    client: ClientRuntime,
    upstream: TcpListener,
    addr: SocketAddr,
}

impl Fixture {
    async fn new(idle: &str) -> Self {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = format!(
            r#"
[admin]
enabled = false
[audit.http]
enabled = true
[relay]
idle_timeout = "{idle}"
[[inbounds]]
name = "local"
mode = "http"
listen = "127.0.0.1:0"
[[upstreams]]
name = "fixture"
protocol = "http1"
address = "{}"
"#,
            upstream.local_addr().unwrap()
        );
        let config = ClientConfig::parse_and_resolve(&config, std::path::Path::new(".")).unwrap();
        let client = ClientRuntime::start(config).await.unwrap();
        let addr = client.bound_inbounds[0].1;
        Self {
            client,
            upstream,
            addr,
        }
    }

    // Return both ends after the proxy has established the CONNECT tunnel and forwarded the GET.
    async fn request(&self) -> (TcpStream, TcpStream) {
        timeout(Duration::from_secs(3), async {
            let mut downstream = TcpStream::connect(self.addr).await.unwrap();
            downstream.write_all(b"GET http://example.test./data HTTP/1.1\r\nHost: example.test.\r\nConnection: close\r\n\r\n").await.unwrap();
            let (upstream, _) = self.upstream.accept().await.unwrap();
            let mut upstream = BufReader::new(upstream);
            assert!(read_head(&mut upstream).await.starts_with("CONNECT example.test.:80 "));
            upstream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            assert!(read_head(&mut upstream).await.starts_with("GET /data HTTP/1.1"));
            (downstream, upstream.into_inner())
        }).await.expect("request did not reach the origin")
    }
}

async fn read_head(stream: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    loop {
        assert!(
            stream.read_line(&mut head).await.unwrap() > 0,
            "EOF inside headers"
        );
        if head.ends_with("\r\n\r\n") {
            return head;
        }
    }
}

#[tokio::test]
async fn idle_before_headers_returns_gateway_timeout() {
    let fixture = Fixture::new("250ms").await;
    let (downstream, _origin) = fixture.request().await;
    let head = timeout(
        Duration::from_secs(3),
        read_head(&mut BufReader::new(downstream)),
    )
    .await
    .unwrap();
    assert!(head.starts_with("HTTP/1.1 504 "), "{head}");
    fixture.client.shutdown().await;
}

#[tokio::test]
async fn idle_during_close_delimited_body_aborts_chunked_response() {
    let fixture = Fixture::new("250ms").await;
    let (downstream, mut origin) = fixture.request().await;
    origin
        .write_all(b"HTTP/1.0 200 OK\r\n\r\nfirst")
        .await
        .unwrap();
    let mut downstream = BufReader::new(downstream);
    let head = read_head(&mut downstream).await;
    assert!(
        head.to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "{head}"
    );
    let mut wire = Vec::new();
    timeout(Duration::from_secs(3), downstream.read_to_end(&mut wire))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wire, b"5\r\nfirst\r\n"); // No terminating zero chunk.
    let audit = fixture.client.audit.clone();
    fixture.client.shutdown().await;
    let requests = audit.recent_filtered(10, Some("http_request"));
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.status_code, Some(200));
    assert!(request.http.as_ref().unwrap().path.is_none());
    let connections = audit.recent_filtered(10, Some("connection_closed"));
    assert!(
        connections
            .iter()
            .any(|c| c.request_id == request.request_id && c.status == "timeout")
    );
}

#[tokio::test]
async fn an_active_close_delimited_download_finishes_with_a_final_chunk() {
    let fixture = Fixture::new("500ms").await;
    let (downstream, mut origin) = fixture.request().await;
    origin.write_all(b"HTTP/1.0 200 OK\r\n\r\n").await.unwrap();
    let mut downstream = BufReader::new(downstream);
    assert!(
        read_head(&mut downstream)
            .await
            .starts_with("HTTP/1.1 200 ")
    );
    // Total duration exceeds the idle timeout, with progress between each chunk.
    for byte in b"abcd" {
        origin.write_all(&[*byte]).await.unwrap();
        let mut chunk = [0; 6];
        timeout(Duration::from_secs(2), downstream.read_exact(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&chunk, &[b'1', b'\r', b'\n', *byte, b'\r', b'\n']);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    origin.shutdown().await.unwrap();
    let mut end = String::new();
    timeout(Duration::from_secs(2), downstream.read_to_string(&mut end))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(end, "0\r\n\r\n");
    fixture.client.shutdown().await;
}

#[tokio::test]
async fn half_closed_request_receives_delayed_response() {
    let fixture = Fixture::new("3s").await;
    let (mut downstream, mut origin) = fixture.request().await;
    downstream.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        .await
        .unwrap();
    let mut response = String::new();
    timeout(
        Duration::from_secs(2),
        downstream.read_to_string(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200 ") && response.ends_with("\r\n\r\nOK"),
        "{response}"
    );
    fixture.client.shutdown().await;
}

#[tokio::test]
async fn client_reset_releases_pending_and_streaming_requests_without_idle_timer() {
    let fixture = Fixture::new("0s").await;
    for send_headers in [false, true] {
        let (downstream, mut origin) = fixture.request().await;
        if send_headers {
            origin
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nprefix")
                .await
                .unwrap();
        }
        let mut downstream = BufReader::new(downstream);
        if send_headers {
            read_head(&mut downstream).await;
        }
        assert_eq!(fixture.client.registry.active_count(), 1);
        socket2::SockRef::from(downstream.get_ref())
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(downstream);
        let mut probe = [0; 1];
        let n = timeout(Duration::from_secs(2), origin.read(&mut probe))
            .await
            .expect("upstream was retained after reset")
            .unwrap();
        assert_eq!(n, 0);
        timeout(Duration::from_secs(1), async {
            while fixture.client.registry.active_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("stale dashboard entry");
    }
    fixture.client.shutdown().await;
}

#[tokio::test]
async fn origin_404_and_local_parse_error_have_distinct_audit_outcomes() {
    let fixture = Fixture::new("3s").await;
    let (mut downstream, mut origin) = fixture.request().await;
    origin
        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    downstream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 404"));
    let mut invalid = TcpStream::connect(fixture.addr).await.unwrap();
    invalid
        .write_all(b"bad request line\r\n\r\n")
        .await
        .unwrap();
    let mut rejected = Vec::new();
    invalid.read_to_end(&mut rejected).await.unwrap();
    let audit = fixture.client.audit.clone();
    let metrics = fixture.client.metrics.clone();
    fixture.client.shutdown().await;
    let records = audit.recent_filtered(10, Some("http_request"));
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].status_code, Some(404));
    assert_eq!(
        records[0].http.as_ref().unwrap().status_source,
        Some("origin")
    );
    assert_eq!(metrics.http_parse_errors.get(), 1);
}

#[tokio::test]
async fn connect_without_an_upgrade_stream_records_the_tunnel_outcome() {
    let fixture = Fixture::new("3s").await;
    let mut downstream = TcpStream::connect(fixture.addr).await.unwrap();
    // Hyper does not supply an upgrade stream for an HTTP/1.0 Upgrade header.
    downstream
        .write_all(b"CONNECT example.test:443 HTTP/1.0\r\nUpgrade: TLS/1.0\r\n\r\n")
        .await
        .unwrap();
    let (socket, _) = fixture.upstream.accept().await.unwrap();
    let mut upstream = BufReader::new(socket);
    read_head(&mut upstream).await;
    upstream
        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
        .await
        .unwrap();
    let head = timeout(
        Duration::from_secs(3),
        read_head(&mut BufReader::new(downstream)),
    )
    .await
    .unwrap();
    assert!(head.lines().next().unwrap().contains(" 200 "));
    let mut byte = [0];
    assert_eq!(
        timeout(Duration::from_secs(3), upstream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let audit = fixture.client.audit.clone();
    fixture.client.shutdown().await;
    let requests = audit.recent_filtered(2, Some("http_request"));
    let closed = audit.recent_filtered(2, Some("connection_closed"));
    assert_eq!((requests.len(), closed.len()), (1, 1));
    assert!(requests[0].request_id.is_some());
    assert_eq!(closed[0].request_id, requests[0].request_id);
    assert_eq!(closed[0].status, "error");
    assert_eq!((closed[0].bytes_rx, closed[0].bytes_tx), (Some(0), Some(0)));
}
