mod common;

use clap::Parser;
use http_connect::client::{ClientRuntime, cli::ClientCli, config::ClientConfig};
use http_connect::server::{ServerRuntime, config::ServerConfig};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const BASE: &str = r#"
[admin]
enabled = false
[[inbounds]]
name = "local"
mode = "socks5"
listen = "127.0.0.1:0"
"#;
const AUTH: &str = r#"
[inbounds.socks5.auth]
username = "local-user"
password = "local-pass"
"#;
const DOMAIN: &[u8] = b"\x05\x01\x00\x03\x0cRemote.TEST.\x01\xbb";
const IPV4: &[u8] = &[5, 1, 0, 1, 127, 0, 0, 1, 0, 80];

fn upstream(name: &str, addr: SocketAddr) -> String {
    format!(
        r#"
[[upstreams]]
name = "{name}"
protocol = "http1"
address = "{addr}"
"#
    )
}

async fn fixture(options: &str) -> (ClientRuntime, TcpListener) {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = format!(
        "{BASE}{options}{}",
        upstream("proxy", proxy.local_addr().unwrap())
    );
    let cfg = ClientConfig::parse_and_resolve(&cfg, Path::new(".")).unwrap();
    (ClientRuntime::start(cfg).await.unwrap(), proxy)
}

async fn expect(stream: &mut TcpStream, expected: &[u8]) {
    let mut buf = vec![0; expected.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf, expected);
}

async fn reply(stream: &mut TcpStream, code: u8) {
    expect(stream, &[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await;
}

async fn connect(client: &ClientRuntime, request: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(client.bound_inbounds[0].1)
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    expect(&mut stream, &[5, 0]).await;
    stream.write_all(request).await.unwrap();
    stream
}

async fn accept(proxy: &TcpListener, target: &str, status: u16) -> TcpStream {
    timeout(Duration::from_secs(5), async {
        let (stream, _) = proxy.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert!(stream.read_line(&mut head).await.unwrap() > 0);
        }
        assert!(
            head.starts_with(&format!("CONNECT {target} HTTP/1.1\r\n")),
            "{head}"
        );
        assert!(!head.to_lowercase().contains("proxy-authorization"));
        stream
            .write_all(format!("HTTP/1.1 {status} Test\r\n\r\n").as_bytes())
            .await
            .unwrap();
        stream.into_inner()
    })
    .await
    .unwrap()
}

#[test]
fn cli_and_config_validation() {
    let parse = |listen: &str| {
        ClientCli::try_parse_from([
            "hc-client",
            "--mode",
            "socks5",
            "--listen",
            listen,
            "--upstream",
            "127.0.0.1:8080",
        ])
        .unwrap()
        .build_config()
    };
    let cfg = parse("127.0.0.1:1080").unwrap();
    assert_eq!(cfg.main.inbounds[0].mode.as_str(), "socks5");
    assert!(parse("0.0.0.0:1080").is_err());
    let check = |cfg: &str| {
        let text = format!(
            "{cfg}{}",
            upstream("test", "127.0.0.1:8080".parse().unwrap())
        );
        ClientConfig::parse_and_resolve(&text, Path::new("."))
    };
    for invalid in [
        "[inbounds.sniff]\nenabled = true",
        "[inbounds.socks5]\nhandshake_timeout = '0s'",
        "[inbounds.socks5.auth]\nusername = 'alice'",
        "[inbounds.socks5.auth]\nusername = ''\npassword = 'pw'",
        &format!(
            "[inbounds.socks5.auth]\nusername = 'alice'\npassword = '{}'",
            "é".repeat(128)
        ),
    ] {
        assert!(check(&format!("{BASE}{invalid}")).is_err());
    }
    assert!(check(&format!("{}{AUTH}", BASE.replace("socks5", "http"))).is_err());
    let cfg = check(&format!(
        "{}[inbounds.socks5]\nallow_clients = ['192.0.2.0/24']\n{AUTH}",
        BASE.replace("127.0.0.1", "0.0.0.0")
    ))
    .unwrap();
    let opts = cfg.main.inbounds[0].socks5.as_ref().unwrap();
    assert_eq!(opts.handshake_timeout, Duration::from_secs(15));
    assert!(!format!("{opts:?}").contains("local-"));
}

#[tokio::test]
async fn auth_no_downgrade_remote_dns_and_pipelined_payload() {
    let (client, proxy) = fixture(AUTH).await;
    let addr = client.bound_inbounds[0].1;
    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain.write_all(&[5, 1, 0]).await.unwrap();
    expect(&mut plain, &[5, 255]).await;
    for (password, valid) in [("wrong-pass", false), ("local-pass", true)] {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&[5, 2, 0, 2]).await.unwrap();
        expect(&mut stream, &[5, 2]).await;
        stream
            .write_all(format!("\x01\x0alocal-user\x0a{password}").as_bytes())
            .await
            .unwrap();
        if !valid {
            expect(&mut stream, &[1, 1]).await;
            continue;
        }
        expect(&mut stream, &[1, 0]).await;
        stream
            .write_all(&[DOMAIN, b"early"].concat())
            .await
            .unwrap();
        let mut remote = accept(&proxy, "remote.test.:443", 200).await;
        reply(&mut stream, 0).await;
        expect(&mut remote, b"early").await;
        let active = client.registry.list_active();
        assert_eq!(active[0].mode, "socks5");
        assert!(active[0].username.is_none());
        assert!(client.registry.terminate(active[0].id));
        assert_eq!(
            timeout(Duration::from_secs(2), stream.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
    let metrics = client.metrics.encode_openmetrics();
    assert!(metrics.contains("http_connect_socks5_handshakes_total{result=\"auth_failed\"} 1"));
    let audit = client.audit.clone();
    client.shutdown().await;
    let events = audit.recent(20);
    assert!(events.iter().any(|e| e.reason == Some("auth_failed")));
    let json = serde_json::to_string(&events).unwrap();
    for secret in ["local-user", "local-pass", "wrong-pass", "early"] {
        assert!(!json.contains(secret) && !metrics.contains(secret));
    }
}

#[tokio::test]
async fn rejects_bad_requests_before_upstream_selection() {
    let (client, proxy) = fixture("").await;
    for (request, code) in [
        (&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0][..], 7),
        (&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0], 7),
        (&[5, 1, 0, 99], 8),
        (&[5, 1, 1, 1], 1),
        (&[5, 1, 0, 1, 127, 0, 0, 1, 0, 0], 1),
        (b"\x05\x01\x00\x03\x04a\r\nb\x00\x50", 1),
        (&[5, 1, 0, 3, 0, 0, 80], 1),
    ] {
        let mut stream = connect(&client, request).await;
        reply(&mut stream, code).await;
    }
    assert!(
        timeout(Duration::from_millis(50), proxy.accept())
            .await
            .is_err()
    );
    assert_eq!(client.reloader.snapshots()[0].total_err, 0);
    client.shutdown().await;
}

#[tokio::test]
async fn upstream_rejection_never_sends_early_success() {
    let (client, proxy) = fixture("").await;
    let mut request = vec![5, 1, 0, 4];
    request.extend(
        "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    request.extend([0, 80]);
    for (status, code) in [(403, 2), (407, 1), (502, 1)] {
        let mut stream = connect(&client, &request).await;
        accept(&proxy, "[2001:db8::1]:80", status).await;
        reply(&mut stream, code).await;
    }
    client.shutdown().await;
}

#[tokio::test]
async fn allowlist_timeout_and_shutdown_cancel_pending_handshakes() {
    for (cfg, reason) in [
        ("allow_clients = ['192.0.2.0/24']", "client_denied"),
        ("handshake_timeout = '100ms'", "timeout"),
    ] {
        let (client, _proxy) = fixture(&format!("[inbounds.socks5]\n{cfg}\n")).await;
        let mut stream = TcpStream::connect(client.bound_inbounds[0].1)
            .await
            .unwrap();
        if reason == "timeout" {
            stream.write_all(&[5, 1]).await.unwrap();
        }
        assert_eq!(
            timeout(Duration::from_secs(2), stream.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(client.audit.recent(1)[0].reason, Some(reason));
        client.shutdown().await;
    }
    let (client, _proxy) = fixture("").await;
    let _pending = connect(&client, &[5]).await;
    timeout(Duration::from_secs(2), client.shutdown())
        .await
        .unwrap();
}

#[tokio::test]
async fn failover_and_reload_preserve_established_tunnels() {
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("upstreams.toml");
    let first_cfg = upstream("first", first.local_addr().unwrap());
    let second_cfg = upstream("second", second.local_addr().unwrap());
    std::fs::write(&path, format!("{first_cfg}{second_cfg}")).unwrap();
    let cfg = format!("upstreams_file = 'upstreams.toml'\n[reload]\nwatch_file = false\n{BASE}");
    let client = ClientRuntime::start(ClientConfig::parse_and_resolve(&cfg, dir.path()).unwrap())
        .await
        .unwrap();

    let mut old = connect(&client, IPV4).await;
    accept(&first, "127.0.0.1:80", 502).await;
    let mut remote = accept(&second, "127.0.0.1:80", 200).await;
    reply(&mut old, 0).await;
    assert_eq!(
        client.registry.list_active()[0].upstream.as_deref(),
        Some("second")
    );

    std::fs::write(&path, first_cfg).unwrap();
    client.reloader.reload("test").await.unwrap();
    std::fs::write(&path, "invalid").unwrap();
    assert!(client.reloader.reload("test").await.is_err());
    let mut new = connect(&client, IPV4).await;
    let _new_remote = accept(&first, "127.0.0.1:80", 200).await;
    reply(&mut new, 0).await;
    remote.write_all(b"still open").await.unwrap();
    expect(&mut old, b"still open").await;
    client.shutdown().await;
}

#[tokio::test]
async fn authenticated_echo_and_half_close_across_upstream_protocols() {
    let pki = common::TestPki::generate();
    let echo = common::spawn_echo_server().await;
    let mut request = IPV4[..8].to_vec();
    request.extend(echo.port().to_be_bytes());
    let server_cfg = r#"
[admin]
enabled = false
[auth]
required = true
[[auth.users]]
username = "proxy-user"
password = "proxy-pass"
[[listeners]]
name = "plain"
listen = "127.0.0.1:0"
protocol = "http1"
[[listeners]]
name = "tls"
listen = "127.0.0.1:0"
protocol = "https"
[listeners.tls]
cert = "server.pem"
key = "server.key"
[[listeners]]
name = "clear-h2"
listen = "127.0.0.1:0"
protocol = "h2c"
[[listeners]]
name = "quic"
listen = "127.0.0.1:0"
protocol = "http3"
[listeners.tls]
cert = "server.pem"
key = "server.key"
"#;
    let dir = pki._dir.path();
    let server = ServerRuntime::start(ServerConfig::parse_str(server_cfg, dir).unwrap())
        .await
        .unwrap();
    for (proto, index) in [
        ("http1", 0),
        ("https1", 1),
        ("http2", 1),
        ("h2c", 2),
        ("http3", 3),
        ("auto", 1),
    ] {
        let cfg = format!(
            r#"{BASE}{AUTH}
[[upstreams]]
name = "proxy"
protocol = "{proto}"
address = "{}"
[upstreams.auth]
username = "proxy-user"
password = "proxy-pass"
[upstreams.tls]
sni = "localhost"
ca_cert = "ca.pem"
"#,
            server.bound_listeners[index].2
        );
        let client = ClientRuntime::start(ClientConfig::parse_and_resolve(&cfg, dir).unwrap())
            .await
            .unwrap();
        let mut stream = TcpStream::connect(client.bound_inbounds[0].1)
            .await
            .unwrap();
        stream
            .write_all(b"\x05\x01\x02\x01\x0alocal-user\x0alocal-pass")
            .await
            .unwrap();
        expect(&mut stream, &[5, 2, 1, 0]).await;
        for byte in &request {
            stream.write_u8(*byte).await.unwrap();
        }
        reply(&mut stream, 0).await;
        let payload = vec![0xab; 131072];
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.len(), payload.len(), "{proto}");
        assert!(received == payload);
        client.shutdown().await;
    }
    server.shutdown().await;
}

#[tokio::test]
async fn socks5_and_http_share_the_same_balancer() {
    for strategy in ["round_robin", "least_conn", "weighted"] {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = format!(
            r#"{BASE}
[[inbounds]]
name = "http"
mode = "http"
listen = "127.0.0.1:0"
[routing]
strategy = "{strategy}"
{}
{}
"#,
            upstream("first", first.local_addr().unwrap()),
            upstream("second", second.local_addr().unwrap())
        );
        let client =
            ClientRuntime::start(ClientConfig::parse_and_resolve(&cfg, Path::new(".")).unwrap())
                .await
                .unwrap();
        let mut socks = connect(&client, DOMAIN).await;
        let _remote = accept(&first, "remote.test.:443", 200).await;
        reply(&mut socks, 0).await;
        let mut http = TcpStream::connect(client.bound_inbounds[1].1)
            .await
            .unwrap();
        http.write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
            .await
            .unwrap();
        let _other = accept(&second, "example.test:443", 200).await;
        expect(&mut http, b"HTTP/1.1 200").await;
        client.shutdown().await;
    }
}
