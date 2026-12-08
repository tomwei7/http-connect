mod common;

use bytes::Bytes;
use common::TestPki;
use hickory_proto::op::{Edns, Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{
    Name, RData, Record, RecordType,
    rdata::{A, AAAA, TXT},
};
use http_connect::client::{ClientRuntime, config::ClientConfig};
use http_connect::common_config::ServerTlsConfig;
use http_connect::server::{ServerRuntime, config::ServerConfig};
use http_connect::transport::tls::build_server_tls_config;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::time::timeout;

async fn proxy() -> ServerRuntime {
    let cfg = ServerConfig::parse_str(
        r#"
[admin]
enabled = false
[auth]
required = true
[[auth.users]]
username = "test"
password = "secret"
[[listeners]]
name = "proxy"
protocol = "h2c"
listen = "127.0.0.1:0"
"#,
        Path::new("."),
    )
    .unwrap();
    ServerRuntime::start(cfg).await.unwrap()
}

fn upstream(proxy: &ServerRuntime) -> String {
    format!(
        r#"
[[upstreams]]
name = "test"
address = "{}"
protocol = "h2c"
[upstreams.auth]
username = "test"
password = "secret"
"#,
        proxy.bound_listeners[0].2
    )
}

async fn client(upstreams: &str, resolver: &str, options: &str, base: &Path) -> ClientRuntime {
    let cfg = ClientConfig::parse_and_resolve(
        &format!(
            r#"{upstreams}
[admin]
enabled = false
[reload]
watch_file = false
[dns]
listen = "127.0.0.1:0"
resolver = "{resolver}"
{options}
"#
        ),
        base,
    )
    .unwrap();
    ClientRuntime::start(cfg).await.unwrap()
}

fn ask(name: &str, kind: RecordType) -> Message {
    let mut query = Message::query();
    query.metadata.id = 0x1234;
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    query
}

async fn udp(addr: SocketAddr, msg: Message) -> Message {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(addr).await.unwrap();
    socket.send(&msg.to_vec().unwrap()).await.unwrap();
    let mut buf = vec![0; 65535];
    let len = timeout(Duration::from_secs(5), socket.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let reply = Message::from_vec(&buf[..len]).unwrap();
    assert_eq!(reply.metadata.id, msg.metadata.id);
    assert_eq!(reply.queries.first(), msg.queries.first());
    reply
}

async fn tcp(addr: SocketAddr, msg: &Message) -> Message {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let bytes = msg.to_vec().unwrap();
    stream.write_u16(bytes.len() as u16).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    let size = stream.read_u16().await.unwrap();
    let mut buf = vec![0; size.into()];
    stream.read_exact(&mut buf).await.unwrap();
    let reply = Message::from_vec(&buf).unwrap();
    assert_eq!(reply.metadata.id, msg.metadata.id);
    reply
}

#[derive(Default)]
struct Observed {
    connections: AtomicUsize,
    sni: std::sync::Mutex<Option<String>>,
    queries: AtomicUsize,
    entered: Notify,
    resume: Notify,
}

impl Observed {
    async fn reply(&self, mut msg: Message) -> Message {
        self.queries.fetch_add(1, Ordering::SeqCst);
        let question = msg.queries.first().unwrap().clone();
        let name = question.name.to_ascii();
        if name == "wait.test." {
            self.entered.notify_one();
            self.resume.notified().await;
        }
        msg.metadata.message_type = MessageType::Response;
        msg.metadata.recursion_available = true;
        if name == "servfail.test." {
            msg.metadata.response_code = ResponseCode::ServFail;
        } else if name == "many.test." {
            for i in 1..=9 {
                msg.add_answer(Record::from_rdata(
                    question.name.clone(),
                    60,
                    RData::A(A::new(192, 0, 2, i)),
                ));
            }
        } else if name == "missing.test." {
            msg.metadata.response_code = ResponseCode::NXDomain;
        } else {
            let data = match question.query_type {
                RecordType::TXT => {
                    RData::TXT(TXT::try_new(std::iter::repeat_n(vec![b'z'; 220], 8)).unwrap())
                }
                RecordType::AAAA => RData::AAAA(AAAA("2001:db8::1".parse().unwrap())),
                _ => RData::A(A::new(192, 0, 2, 1)),
            };
            msg.add_answer(Record::from_rdata(question.name.clone(), 60, data));
        }
        if name == "mismatch.test." {
            msg.metadata.id ^= 1;
        }
        msg
    }
}

async fn tcp_resolver() -> (String, Arc<Observed>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Observed::default());
    let state = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            state.connections.fetch_add(1, Ordering::SeqCst);
            let state = state.clone();
            tokio::spawn(async move {
                while let Ok(size) = stream.read_u16().await {
                    let mut buf = vec![0; size.into()];
                    if stream.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    let msg = Message::from_vec(&buf).unwrap();
                    let early_eof = msg.queries.first().unwrap().name.to_ascii() == "eof.test.";
                    let data = state.reply(msg).await.to_vec().unwrap();
                    let len = (data.len() as u16).to_be_bytes();
                    if stream.write_all(&len[..1]).await.is_err() {
                        return;
                    }
                    if early_eof {
                        return;
                    }
                    tokio::task::yield_now().await;
                    if stream.write_all(&len[1..]).await.is_err()
                        || stream.write_all(&data).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (endpoint, seen)
}

async fn doh_resolver(pki: &TestPki, bind: &str) -> (String, Arc<Observed>) {
    doh_fixture(pki, bind, false).await
}

async fn doh_fixture(pki: &TestPki, bind: &str, stall_first: bool) -> (String, Arc<Observed>) {
    let tls = build_server_tls_config(
        &ServerTlsConfig {
            cert: pki.server_cert_path.clone(),
            key: pki.server_key_path.clone(),
            client_ca_cert: None,
        },
        &[b"h2"],
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let listener = TcpListener::bind(bind).await.unwrap();
    let endpoint = format!(
        "https://{}/dns-query?view=test",
        listener.local_addr().unwrap()
    );
    let seen = Arc::new(Observed::default());
    let state = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let first = state.connections.fetch_add(1, Ordering::SeqCst) == 0;
            let stall = stall_first && first;
            let acceptor = acceptor.clone();
            let state = state.clone();
            tokio::spawn(async move {
                let Ok(io) = acceptor.accept(stream).await else {
                    return;
                };
                *state.sni.lock().unwrap() = io.get_ref().1.server_name().map(str::to_owned);
                if stall {
                    state.entered.notify_one();
                    state.resume.notified().await;
                    return;
                }
                let Ok(mut conn) = h2::server::handshake(io).await else {
                    return;
                };
                while let Some(Ok((req, mut tx))) = conn.accept().await {
                    let state = state.clone();
                    tokio::spawn(async move {
                        assert_eq!(req.method(), http::Method::POST);
                        assert_eq!(
                            req.uri().path_and_query().unwrap().as_str(),
                            "/dns-query?view=test"
                        );
                        assert_eq!(req.headers()["content-type"], "application/dns-message");
                        assert!(!req.headers().contains_key("proxy-authorization"));
                        let mut body = req.into_body();
                        let mut buf = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            body.flow_control().release_capacity(chunk.len()).unwrap();
                            buf.extend_from_slice(&chunk);
                        }
                        let query = Message::from_vec(&buf).unwrap();
                        assert_eq!(query.metadata.id, 0);
                        let name = query.queries.first().unwrap().name.to_ascii();
                        let reply = state.reply(query).await;
                        let media = if name == "media.test." {
                            "text/html"
                        } else {
                            "application/dns-message"
                        };
                        let status = if name == "status.test." { 403 } else { 200 };
                        let headers = http::Response::builder()
                            .status(status)
                            .header("content-type", media)
                            .header("age", "12")
                            .body(())
                            .unwrap();
                        if let Ok(mut stream) = tx.send_response(headers, false) {
                            let bytes = if name == "oversize.test." {
                                vec![0; 65536]
                            } else {
                                reply.to_vec().unwrap()
                            };
                            let _ = stream.send_data(Bytes::from(bytes), true);
                        }
                    });
                }
            });
        }
    });
    (endpoint, seen)
}

#[tokio::test]
async fn tcp_resolver_truncation_reuse_and_failures() {
    let proxy = proxy().await;
    let (resolver, seen) = tcp_resolver().await;
    let cfg = upstream(&proxy);
    let client = client(
        &cfg,
        &resolver,
        "[audit.dns]\nenabled=true\ninclude_answer_ips=true",
        Path::new("."),
    )
    .await;
    let addr = client.dns_addr.unwrap();
    let a = udp(addr, ask("a.test.", RecordType::A)).await;
    assert_eq!(a.answers[0].ttl, 60);
    assert_eq!(
        proxy.registry.list_active()[0].target,
        resolver.strip_prefix("tcp://").unwrap()
    );
    assert_eq!(
        udp(addr, ask("missing.test.", RecordType::AAAA))
            .await
            .metadata
            .response_code,
        ResponseCode::NXDomain
    );
    let large = ask("large.test.", RecordType::TXT);
    let short = udp(addr, large.clone()).await;
    assert!(short.metadata.truncation);
    assert!(short.to_vec().unwrap().len() <= 512);
    let mut large_edns = large.clone();
    large_edns.set_edns(Edns::new().set_max_payload(4096).clone());
    let short = udp(addr, large_edns).await;
    assert!(short.metadata.truncation && short.to_vec().unwrap().len() <= 1232);
    let full = tcp(addr, &large).await;
    assert!(!full.metadata.truncation && full.to_vec().unwrap().len() > 1232);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    let events = client.audit.recent_filtered(10, Some("dns_query"));
    assert_eq!(events.len(), 5);
    let recent = events
        .iter()
        .map(|e| serde_json::to_value(e).unwrap())
        .collect::<Vec<_>>();
    assert!(
        recent
            .iter()
            .all(|e| e["upstream"] == "test" && e["delivery"] == "sent")
    );
    assert_eq!(recent[4]["answer_ips"], serde_json::json!(["192.0.2.1"]));
    assert_eq!(recent[3]["rcode"], "NXDOMAIN");
    assert_eq!(recent[4]["qname"], "a.test.");
    assert_eq!(recent[4]["qtype"], "A");
    assert_eq!(recent[1]["transport"], "udp");
    assert_eq!(recent[1]["truncated"], true);
    assert_eq!(recent[1]["answer_count"], 0);
    assert_eq!(recent[0]["transport"], "tcp");
    assert_eq!(recent[0]["truncated"], false);
    assert_eq!(recent[0]["answer_count"], 1);
    let many = tcp(addr, &ask("many.test.", RecordType::A)).await;
    assert_eq!(many.answers.len(), 9);
    let e = client
        .audit
        .recent_filtered(1, Some("dns_query"))
        .pop()
        .unwrap();
    let fields = e.dns.unwrap();
    assert_eq!(fields.answer_ips.unwrap().len(), 8);
    assert_eq!(fields.answer_ips_omitted, Some(true));
    assert_eq!(fields.answer_count, Some(9));
    let bad = udp(addr, ask("servfail.test.", RecordType::A)).await;
    assert_eq!(bad.metadata.response_code, ResponseCode::ServFail);
    let e = client
        .audit
        .recent_filtered(1, Some("dns_query"))
        .pop()
        .unwrap();
    assert_eq!(e.reason, Some("resolver_servfail"));
    assert_eq!(e.dns.unwrap().rcode.as_deref(), Some("SERVFAIL"));
    for name in ["mismatch.test.", "eof.test."] {
        assert_eq!(
            udp(addr, ask(name, RecordType::A))
                .await
                .metadata
                .response_code,
            ResponseCode::ServFail
        );
    }
    assert_eq!(
        udp(addr, ask("again.test.", RecordType::AAAA))
            .await
            .answers[0]
            .record_type(),
        RecordType::AAAA
    );
    assert_eq!(client.metrics.dns_truncated.get(), 2);
    client.shutdown().await;
    let _tcp = TcpListener::bind(addr).await.unwrap();
    let _udp = UdpSocket::bind(addr).await.unwrap();

    for endpoint in [resolver.as_str(), "https://127.0.0.1/dns-query"] {
        let denied = self::client(
            &cfg.replace("secret", "wrong"),
            endpoint,
            "[audit.dns]\nenabled=true",
            Path::new("."),
        )
        .await;
        let before = seen.queries.load(Ordering::SeqCst);
        assert_eq!(
            udp(denied.dns_addr.unwrap(), ask("a.test.", RecordType::A))
                .await
                .metadata
                .response_code,
            ResponseCode::ServFail
        );
        assert_eq!(seen.queries.load(Ordering::SeqCst), before);
        let event = denied
            .audit
            .recent_filtered(1, Some("dns_query"))
            .pop()
            .unwrap();
        assert_eq!(event.upstream.as_deref(), Some("test"));
        assert_eq!(event.reason, Some("connect"));
        denied.shutdown().await;
    }
    proxy.shutdown().await;
}

#[tokio::test]
async fn doh_multiplexing_age_and_protocol_errors() {
    let proxy = proxy().await;
    let pki = TestPki::generate();
    let (endpoint, seen) = doh_resolver(&pki, "127.0.0.1:0").await;
    let cfg = upstream(&proxy);
    let client = client(
        &cfg,
        &endpoint,
        "ca_cert = 'ca.pem'\n[audit.dns]\nenabled=true",
        pki._dir.path(),
    )
    .await;
    let addr = client.dns_addr.unwrap();
    let wait = tokio::spawn(udp(addr, ask("wait.test.", RecordType::A)));
    timeout(Duration::from_secs(4), seen.entered.notified())
        .await
        .unwrap();
    let authority = endpoint
        .parse::<http::Uri>()
        .unwrap()
        .authority()
        .unwrap()
        .to_string();
    assert_eq!(proxy.registry.list_active()[0].target, authority);
    let quick = udp(addr, ask("fast.test.", RecordType::AAAA)).await;
    assert_eq!(quick.answers[0].ttl, 48);
    assert_eq!(quick.answers[0].record_type(), RecordType::AAAA);
    seen.resume.notify_one();
    assert_eq!(wait.await.unwrap().answers[0].record_type(), RecordType::A);
    for name in [
        "media.test.",
        "status.test.",
        "mismatch.test.",
        "oversize.test.",
    ] {
        assert_eq!(
            udp(addr, ask(name, RecordType::A))
                .await
                .metadata
                .response_code,
            ResponseCode::ServFail
        );
    }
    assert_eq!(
        udp(addr, ask("missing.test.", RecordType::A))
            .await
            .metadata
            .response_code,
        ResponseCode::NXDomain
    );
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    let events = client.audit.recent_filtered(100, Some("dns_query"));
    assert_eq!(events.len(), 7);
    assert!(events.iter().all(|e| e.upstream.as_deref() == Some("test")));
    let records = serde_json::to_value(events).unwrap();
    assert!(
        records
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["resolver_transport"] == "doh" && e.get("answer_ips").is_none())
    );
    client.shutdown().await;
    let untrusted = self::client(&cfg, &endpoint, "", Path::new(".")).await;
    assert_eq!(
        udp(untrusted.dns_addr.unwrap(), ask("tls.test.", RecordType::A))
            .await
            .metadata
            .response_code,
        ResponseCode::ServFail
    );
    assert!(
        untrusted
            .metrics
            .encode_openmetrics()
            .contains("result=\"tls\"")
    );
    assert!(
        untrusted
            .audit
            .recent_filtered(1, Some("dns_query"))
            .is_empty()
    );
    untrusted.shutdown().await;

    let (wrong_name, _) = doh_resolver(&pki, "127.0.0.2:0").await;
    let mismatch = self::client(&cfg, &wrong_name, "ca_cert = 'ca.pem'", pki._dir.path()).await;
    assert_eq!(
        udp(mismatch.dns_addr.unwrap(), ask("tls.test.", RecordType::A))
            .await
            .metadata
            .response_code,
        ResponseCode::ServFail
    );
    assert!(
        mismatch
            .metrics
            .encode_openmetrics()
            .contains("result=\"tls\"")
    );
    mismatch.shutdown().await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn reload_drains_inflight_and_keeps_last_good_pool() {
    let old = proxy().await;
    let new = proxy().await;
    let (endpoint, seen) = tcp_resolver().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("upstreams.toml");
    std::fs::write(&path, upstream(&old)).unwrap();
    let client = client(
        "upstreams_file = 'upstreams.toml'",
        &endpoint,
        "",
        dir.path(),
    )
    .await;
    let addr = client.dns_addr.unwrap();
    let wait = tokio::spawn(udp(addr, ask("wait.test.", RecordType::A)));
    timeout(Duration::from_secs(4), seen.entered.notified())
        .await
        .unwrap();
    let old_manager = client.reloader.current();
    assert_eq!(old_manager.snapshots()[0].active_connections, 1);
    std::fs::write(&path, upstream(&new)).unwrap();
    client.reloader.reload("test").await.unwrap();
    assert_eq!(
        udp(addr, ask("new.test.", RecordType::A))
            .await
            .metadata
            .response_code,
        ResponseCode::NoError
    );
    assert_eq!(
        client.reloader.current().snapshots()[0].active_connections,
        1
    );
    seen.resume.notify_one();
    assert_eq!(
        wait.await.unwrap().metadata.response_code,
        ResponseCode::NoError
    );
    std::fs::write(&path, "broken toml").unwrap();
    assert!(client.reloader.reload("test").await.is_err());
    assert_eq!(
        udp(addr, ask("again.test.", RecordType::A))
            .await
            .metadata
            .response_code,
        ResponseCode::NoError
    );
    assert_eq!(seen.connections.load(Ordering::SeqCst), 2);
    assert_eq!(old_manager.snapshots()[0].active_connections, 0);
    client.shutdown().await;
    old.shutdown().await;
    new.shutdown().await;
}

#[tokio::test]
async fn overload_timeout_and_late_answer() {
    let proxy = proxy().await;
    let (endpoint, seen) = tcp_resolver().await;
    let client = client(
        &upstream(&proxy),
        &endpoint,
        "timeout = '700ms'\nmax_inflight = 1\n[audit.dns]\nenabled = true",
        Path::new("."),
    )
    .await;
    let addr = client.dns_addr.unwrap();
    let wait = tokio::spawn(udp(addr, ask("wait.test.", RecordType::A)));
    timeout(Duration::from_secs(4), seen.entered.notified())
        .await
        .unwrap();
    assert_eq!(
        udp(addr, ask("busy.test.", RecordType::A))
            .await
            .metadata
            .response_code,
        ResponseCode::ServFail
    );
    assert_eq!(
        wait.await.unwrap().metadata.response_code,
        ResponseCode::ServFail
    );
    seen.resume.notify_one();
    assert_eq!(
        udp(addr, ask("next.test.", RecordType::A))
            .await
            .answers
            .len(),
        1
    );
    let metrics = client.metrics.encode_openmetrics();
    assert!(metrics.contains("result=\"overload\"") && metrics.contains("result=\"timeout\""));
    assert_eq!(client.metrics.dns_inflight.get(), 0);
    let events = client.audit.recent_filtered(10, Some("dns_query"));
    for reason in ["timeout", "overload"] {
        let e = events.iter().find(|e| e.reason == Some(reason)).unwrap();
        let details = e.dns.as_ref().unwrap();
        assert_eq!(details.rcode.as_deref(), Some("SERVFAIL"));
        assert_eq!(details.delivery, "sent");
    }
    client.shutdown().await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn wildcard_source_acl_slow_tcp_and_coexistence() {
    let proxy = proxy().await;
    let (endpoint, _) = tcp_resolver().await;
    let config = format!(
        r#"
{}
[admin]
enabled = false
[[inbounds]]
name = "redirect"
mode = "redirect"
listen = "127.0.0.1:0"
[dns]
listen = "0.0.0.0:0"
resolver = "{endpoint}"
allow_clients = ["127.0.0.1/32"]
timeout = "500ms"
"#,
        upstream(&proxy)
    );
    let client =
        ClientRuntime::start(ClientConfig::parse_and_resolve(&config, Path::new(".")).unwrap())
            .await
            .unwrap();
    assert_eq!(client.bound_inbounds.len(), 1);
    let addr = SocketAddr::new(
        "127.0.0.2".parse().unwrap(),
        client.dns_addr.unwrap().port(),
    );
    let query = ask("address.test.", RecordType::A);
    assert_eq!(udp(addr, query.clone()).await.answers.len(), 1);
    let denied = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    denied
        .send_to(&query.to_vec().unwrap(), addr)
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(100), denied.recv(&mut [0; 512]))
            .await
            .is_err()
    );
    let denied = tokio::net::TcpSocket::new_v4().unwrap();
    denied.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut denied = denied.connect(addr).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), denied.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let mut partial = TcpStream::connect(addr).await.unwrap();
    partial.write_all(&[0]).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), partial.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(tcp(addr, &query).await.answers.len(), 1);
    client.shutdown().await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn config_validation_and_atomic_bind() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let raw = format!(
        r#"
[admin]
enabled = false
[[upstreams]]
name = "test"
address = "127.0.0.1:1"
protocol = "http1"
[dns]
listen = "{addr}"
resolver = "tcp://[::1]"
"#
    );
    let parse = |s: &str| ClientConfig::parse_and_resolve(s, Path::new("."));
    for url in [
        "http://resolver.test",
        "tcp://resolver.test/path",
        "tcp://resolver.test?x",
        "https://x:y@resolver.test/query",
        "https://resolver.test:99999/query",
        "https://resolver.test/query#frag",
    ] {
        assert!(parse(&raw.replace("tcp://[::1]", url)).is_err());
    }
    for extra in [
        "timeout = '0s'",
        "max_inflight = 0",
        "ca_cert = 'bad.pem'",
        "[iptables]\nenabled = true",
    ] {
        assert!(parse(&format!("{raw}\n{extra}")).is_err());
    }
    assert!(parse(&raw.replace(&addr.to_string(), "0.0.0.0:53")).is_err());
    assert!(ClientRuntime::start(parse(&raw).unwrap()).await.is_err());
    let occupied = TcpListener::bind(addr).await.unwrap();
    drop(udp);
    assert!(ClientRuntime::start(parse(&raw).unwrap()).await.is_err());
    let _udp = UdpSocket::bind(addr).await.unwrap();
    drop(occupied);
}

#[tokio::test]
async fn cancelled_doh_stream_preserves_session() {
    let proxy = proxy().await;
    let pki = TestPki::generate();
    let (endpoint, seen) = doh_resolver(&pki, "127.0.0.1:0").await;
    let client = client(
        &upstream(&proxy),
        &endpoint,
        "timeout = '900ms'\nca_cert = 'ca.pem'",
        pki._dir.path(),
    )
    .await;
    let addr = client.dns_addr.unwrap();
    let slow = tokio::spawn(udp(addr, ask("wait.test.", RecordType::A)));
    timeout(Duration::from_secs(3), seen.entered.notified())
        .await
        .unwrap();
    assert_eq!(
        udp(addr, ask("live.test.", RecordType::A))
            .await
            .answers
            .len(),
        1
    );
    assert_eq!(
        slow.await.unwrap().metadata.response_code,
        ResponseCode::ServFail
    );
    seen.resume.notify_one();
    assert_eq!(
        udp(addr, ask("next.test.", RecordType::AAAA))
            .await
            .answers
            .len(),
        1
    );
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    client.shutdown().await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn slow_primary_leaves_query_time_for_backup_proxy() {
    let backup = proxy().await;
    let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxies = format!(
        r#"
[[upstreams]]
name = "slow-primary"
address = "{}"
protocol = "http1"
{}"#,
        primary.local_addr().unwrap(),
        upstream(&backup)
    );
    let (endpoint, seen) = tcp_resolver().await;
    let client = client(&proxies, &endpoint, "timeout = '1200ms'", Path::new(".")).await;
    let response = udp(
        client.dns_addr.unwrap(),
        ask("failover.test.", RecordType::A),
    )
    .await;
    assert_eq!(response.answers.len(), 1);
    let proxies = client.reloader.current().snapshots();
    assert_eq!(proxies[0].total_err, 1);
    assert_eq!(proxies[1].total_ok, 1);
    assert_eq!(seen.queries.load(Ordering::SeqCst), 1);
    client.shutdown().await;
    backup.shutdown().await;
}

#[tokio::test]
async fn sole_proxy_timeout_counts_as_a_failed_connection() {
    let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!(
        r#"
[[upstreams]]
name = "slow"
address = "{}"
protocol = "http1"
"#,
        primary.local_addr().unwrap()
    );
    let client = client(
        &upstream,
        "tcp://192.0.2.53",
        "timeout = '200ms'",
        Path::new("."),
    )
    .await;
    let reply = udp(
        client.dns_addr.unwrap(),
        ask("timeout.test.", RecordType::A),
    )
    .await;
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(client.reloader.current().snapshots()[0].total_err, 1);
    client.shutdown().await;
}

#[tokio::test]
async fn doh_recovers_after_stalled_preface_and_preserves_absolute_name() {
    use tokio::io::{AsyncBufReadExt, BufReader, copy_bidirectional};

    let pki = TestPki::generate();
    let (endpoint, seen) = doh_fixture(&pki, "127.0.0.1:0", true).await;
    let resolver = endpoint
        .parse::<http::Uri>()
        .unwrap()
        .authority()
        .unwrap()
        .as_str()
        .parse::<SocketAddr>()
        .unwrap();
    let endpoint = endpoint.replace("127.0.0.1", "localhost.");
    // The test proxy maps the absolute name to the fixture without using the host's DNS.
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!(
        r#"
[[upstreams]]
name = "test"
address = "{}"
protocol = "http1"
"#,
        proxy.local_addr().unwrap()
    );
    let connections = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = proxy.accept().await.unwrap();
            let mut lines = BufReader::new(stream).lines();
            let first_line = lines.next_line().await.unwrap().unwrap();
            assert_eq!(
                first_line,
                format!("CONNECT localhost.:{} HTTP/1.1", resolver.port())
            );
            while !lines.next_line().await.unwrap().unwrap().is_empty() {}
            let mut stream = lines.into_inner().into_inner();
            let mut target = TcpStream::connect(resolver).await.unwrap();
            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            tokio::spawn(async move {
                let _ = copy_bidirectional(&mut stream, &mut target).await;
            });
        }
    });
    let client = client(
        &upstream,
        &endpoint,
        "timeout = '900ms'\nca_cert = 'ca.pem'",
        pki._dir.path(),
    )
    .await;
    let addr = client.dns_addr.unwrap();
    let first = tokio::spawn(udp(addr, ask("first.test.", RecordType::A)));
    timeout(Duration::from_secs(3), seen.entered.notified())
        .await
        .unwrap();
    assert_eq!(
        first.await.unwrap().metadata.response_code,
        ResponseCode::ServFail
    );
    let next = udp(addr, ask("second.test.", RecordType::AAAA)).await;
    assert_eq!(next.answers[0].record_type(), RecordType::AAAA);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 2);
    assert_eq!(seen.queries.load(Ordering::SeqCst), 1);
    assert_eq!(seen.sni.lock().unwrap().as_deref(), Some("localhost"));
    connections.await.unwrap();
    seen.resume.notify_one();
    client.shutdown().await;
}

#[tokio::test]
async fn dns_audit_tracks_failed_client_write() {
    let proxy = proxy().await;
    let (resolver, seen) = tcp_resolver().await;
    let client = client(
        &upstream(&proxy),
        &resolver,
        "[audit.dns]\nenabled=true",
        Path::new("."),
    )
    .await;
    let mut stream = TcpStream::connect(client.dns_addr.unwrap()).await.unwrap();
    let bytes = ask("wait.test.", RecordType::A).to_vec().unwrap();
    stream.write_u16(bytes.len() as u16).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    timeout(Duration::from_secs(3), seen.entered.notified())
        .await
        .unwrap();
    socket2::SockRef::from(&stream)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(stream);
    seen.resume.notify_one();
    let event = timeout(Duration::from_secs(3), async {
        loop {
            if let Some(event) = client.audit.recent_filtered(1, Some("dns_query")).pop() {
                break event;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let fields = event.dns.unwrap();
    assert_eq!(fields.delivery, "write_failed");
    assert_eq!(fields.rcode.as_deref(), Some("NOERROR"));
    client.shutdown().await;
    proxy.shutdown().await;
}
