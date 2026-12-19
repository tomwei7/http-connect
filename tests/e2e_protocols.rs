mod common;

use common::{TestPki, spawn_echo_server};
use http_connect::audit::AuditLogger;
use http_connect::client::config::{
    BalanceStrategy, InboundConfig, InboundMode, PoolConfig, RoutingConfig, SniffConfig,
    SniffProtocol, UpstreamConfig, UpstreamProtocol, UpstreamsConfig, UpstreamsSource,
};
use http_connect::client::handle_client_stream;
use http_connect::client::reload::UpstreamsReloader;
use http_connect::client::upstream::UpstreamManager;
use http_connect::common_config::{
    AdminConfig, AuditConfig, BasicAuthConfig, ClientTlsConfig, ServerTlsConfig,
};
use http_connect::error::Error;
use http_connect::metrics::Metrics;
use http_connect::relay::RelayOptions;
use http_connect::server::ServerRuntime;
use http_connect::server::config::{
    ServerAclConfig, ServerAuthConfig, ServerConfig, ServerListenerConfig, ServerProtocol,
};
use http_connect::state::ConnRegistry;
use http_connect::target::TargetAddr;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

fn make_server_cfg(
    listeners: Vec<ServerListenerConfig>,
    auth: ServerAuthConfig,
    acl: ServerAclConfig,
) -> ServerConfig {
    ServerConfig {
        admin: AdminConfig {
            enabled: false,
            ..AdminConfig::default()
        },
        auth,
        acl,
        listeners,
        ..ServerConfig::default()
    }
}

fn make_upstream(
    name: &str,
    addr: SocketAddr,
    protocol: UpstreamProtocol,
    auth: Option<BasicAuthConfig>,
    tls: ClientTlsConfig,
) -> UpstreamConfig {
    UpstreamConfig {
        name: name.into(),
        address: addr.to_string(),
        protocol,
        weight: 1,
        connect_timeout: Duration::from_secs(5),
        fwmark: None,
        interface: None,
        auth,
        headers: BTreeMap::from([("X-Client-Test".into(), "http-connect".into())]),
        tls,
        pool: PoolConfig {
            min_connections: 1,
            max_connections: 2,
            max_streams_per_conn: 64,
            keepalive_interval: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
        },
        health_check: None,
    }
}

async fn roundtrip_echo(
    mgr: &UpstreamManager,
    target: &TargetAddr,
    payload: &[u8],
) -> (String, &'static str) {
    let mut connected = mgr.connect(target).await.expect("connect tunnel");
    connected.stream.write_all(payload).await.unwrap();
    connected.stream.shutdown().await.unwrap();

    let mut received = Vec::new();
    connected.stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, payload);
    (connected.upstream_name, connected.protocol)
}

#[tokio::test]
async fn e2e_http1_and_https1_with_auth_and_acl() {
    let pki = TestPki::generate();
    let echo_addr = spawn_echo_server().await;

    let auth_user = BasicAuthConfig {
        username: "alice".into(),
        password: "secret".into(),
    };
    let srv_cfg = make_server_cfg(
        vec![
            ServerListenerConfig {
                name: "h1".into(),
                protocol: ServerProtocol::Http1,
                listen: "127.0.0.1:0".parse().unwrap(),
                tls: None,
            },
            ServerListenerConfig {
                name: "https".into(),
                protocol: ServerProtocol::Https,
                listen: "127.0.0.1:0".parse().unwrap(),
                tls: Some(ServerTlsConfig {
                    cert: pki.server_cert_path.clone(),
                    key: pki.server_key_path.clone(),
                    client_ca_cert: None,
                }),
            },
        ],
        ServerAuthConfig {
            required: true,
            realm: "test-realm".into(),
            users: vec![auth_user.clone()],
        },
        ServerAclConfig {
            deny_ports: vec![9999],
            ..ServerAclConfig::default()
        },
    );

    let srv = ServerRuntime::start(srv_cfg).await.unwrap();
    let h1_addr = srv.bound_listeners[0].2;
    let https_addr = srv.bound_listeners[1].2;

    // 1. Plain HTTP/1.1 with valid auth
    let h1_mgr = UpstreamManager::from_config(&UpstreamsConfig {
        routing: RoutingConfig::default(),
        upstreams: vec![make_upstream(
            "h1",
            h1_addr,
            UpstreamProtocol::Http1,
            Some(auth_user.clone()),
            ClientTlsConfig::default(),
        )],
    })
    .unwrap();
    let (_, proto) = roundtrip_echo(&h1_mgr, &TargetAddr::Ip(echo_addr), b"hello http1!").await;
    assert_eq!(proto, "http1");

    // 2. HTTPS/1.1 with custom CA + SNI
    let https1_mgr = UpstreamManager::from_config(&UpstreamsConfig {
        routing: RoutingConfig::default(),
        upstreams: vec![make_upstream(
            "https1",
            https_addr,
            UpstreamProtocol::Https1,
            Some(auth_user.clone()),
            ClientTlsConfig {
                sni: Some("localhost".into()),
                ca_cert: Some(pki.ca_cert_path.clone()),
                ..ClientTlsConfig::default()
            },
        )],
    })
    .unwrap();
    let (_, proto) =
        roundtrip_echo(&https1_mgr, &TargetAddr::Ip(echo_addr), b"hello https1!").await;
    assert_eq!(proto, "https1");

    // 3. Wrong password -> 407 AuthFailed
    let bad_auth_mgr = UpstreamManager::from_config(&UpstreamsConfig {
        routing: RoutingConfig {
            max_retries: 0,
            ..RoutingConfig::default()
        },
        upstreams: vec![make_upstream(
            "bad-auth",
            h1_addr,
            UpstreamProtocol::Http1,
            Some(BasicAuthConfig {
                username: "alice".into(),
                password: "wrong".into(),
            }),
            ClientTlsConfig::default(),
        )],
    })
    .unwrap();
    let err = bad_auth_mgr
        .connect(&TargetAddr::Ip(echo_addr))
        .await
        .err()
        .expect("should reject bad auth");
    assert!(matches!(err, Error::AuthFailed));

    // 4. Denied port -> 403 Forbidden
    let err = h1_mgr
        .connect(&TargetAddr::Ip("127.0.0.1:9999".parse().unwrap()))
        .await
        .err()
        .expect("should deny port 9999");
    assert!(matches!(err, Error::ConnectRejected { status: 403, .. }));

    srv.shutdown().await;
}

#[tokio::test]
async fn e2e_http2_tls_h2c_auto_multiplexing_and_reconnect() {
    let pki = TestPki::generate();
    let echo_addr = spawn_echo_server().await;

    let srv_cfg = make_server_cfg(
        vec![
            ServerListenerConfig {
                name: "https-h2".into(),
                protocol: ServerProtocol::Https,
                listen: "127.0.0.1:0".parse().unwrap(),
                tls: Some(ServerTlsConfig {
                    cert: pki.server_cert_path.clone(),
                    key: pki.server_key_path.clone(),
                    client_ca_cert: None,
                }),
            },
            ServerListenerConfig {
                name: "h2c".into(),
                protocol: ServerProtocol::H2c,
                listen: "127.0.0.1:0".parse().unwrap(),
                tls: None,
            },
        ],
        ServerAuthConfig::default(),
        ServerAclConfig::default(),
    );
    let srv = ServerRuntime::start(srv_cfg).await.unwrap();
    let https_addr = srv.bound_listeners[0].2;
    let h2c_addr = srv.bound_listeners[1].2;

    // 1. HTTP/2 over TLS: 12 concurrent tunnels multiplexed over 1 underlying H2 connection!
    let h2_mgr = Arc::new(
        UpstreamManager::from_config(&UpstreamsConfig {
            routing: RoutingConfig::default(),
            upstreams: vec![make_upstream(
                "h2-tls",
                https_addr,
                UpstreamProtocol::Http2,
                None,
                ClientTlsConfig {
                    sni: Some("localhost".into()),
                    ca_cert: Some(pki.ca_cert_path.clone()),
                    ..ClientTlsConfig::default()
                },
            )],
        })
        .unwrap(),
    );

    // Open one tunnel first to warm the single pooled H2 connection, then run 12 concurrent tunnels.
    let (_, proto) = roundtrip_echo(&h2_mgr, &TargetAddr::Ip(echo_addr), b"warmup").await;
    assert_eq!(proto, "http2");

    let mut handles = Vec::new();
    for i in 0..12u32 {
        let mgr = h2_mgr.clone();
        handles.push(tokio::spawn(async move {
            let payload = format!("h2-stream-{i}-{}", "X".repeat(8192));
            roundtrip_echo(&mgr, &TargetAddr::Ip(echo_addr), payload.as_bytes()).await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let snaps = h2_mgr.snapshots();
    assert_eq!(snaps[0].pool.active_connections, 1);
    assert_eq!(snaps[0].total_ok, 13);

    // 2. Cleartext H2C
    let h2c_mgr = UpstreamManager::from_config(&UpstreamsConfig {
        routing: RoutingConfig::default(),
        upstreams: vec![make_upstream(
            "h2c",
            h2c_addr,
            UpstreamProtocol::H2c,
            None,
            ClientTlsConfig::default(),
        )],
    })
    .unwrap();
    let (_, proto) = roundtrip_echo(&h2c_mgr, &TargetAddr::Ip(echo_addr), b"hello h2c").await;
    assert_eq!(proto, "h2c");

    // 3. Auto ALPN negotiates HTTP/2 against `https` listener
    let auto_mgr = UpstreamManager::from_config(&UpstreamsConfig {
        routing: RoutingConfig::default(),
        upstreams: vec![make_upstream(
            "auto",
            https_addr,
            UpstreamProtocol::Auto,
            None,
            ClientTlsConfig {
                sni: Some("localhost".into()),
                ca_cert: Some(pki.ca_cert_path.clone()),
                ..ClientTlsConfig::default()
            },
        )],
    })
    .unwrap();
    let (_, proto) = roundtrip_echo(&auto_mgr, &TargetAddr::Ip(echo_addr), b"auto alpn").await;
    assert_eq!(proto, "http2");

    // 4. Restart server on the same port and verify H2Pool transparently reconnects!
    srv.shutdown().await;
    let srv2_cfg = make_server_cfg(
        vec![ServerListenerConfig {
            name: "https-h2-restarted".into(),
            protocol: ServerProtocol::Https,
            listen: https_addr,
            tls: Some(ServerTlsConfig {
                cert: pki.server_cert_path.clone(),
                key: pki.server_key_path.clone(),
                client_ca_cert: None,
            }),
        }],
        ServerAuthConfig::default(),
        ServerAclConfig::default(),
    );
    let srv2 = ServerRuntime::start(srv2_cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (_, proto) = roundtrip_echo(&h2_mgr, &TargetAddr::Ip(echo_addr), b"after restart").await;
    assert_eq!(proto, "http2");

    srv2.shutdown().await;
}

#[tokio::test]
async fn e2e_http3_quic_multiplexing_mtls_and_reconnect() {
    let pki = TestPki::generate();
    let echo_addr = spawn_echo_server().await;
    let auth = BasicAuthConfig {
        username: "quic-user".into(),
        password: "quic-password".into(),
    };

    let srv_cfg = make_server_cfg(
        vec![ServerListenerConfig {
            name: "h3-mtls".into(),
            protocol: ServerProtocol::Http3,
            listen: "127.0.0.1:0".parse().unwrap(),
            tls: Some(ServerTlsConfig {
                cert: pki.server_cert_path.clone(),
                key: pki.server_key_path.clone(),
                client_ca_cert: Some(pki.ca_cert_path.clone()), // enforce mTLS!
            }),
        }],
        ServerAuthConfig {
            required: true,
            realm: "h3-realm".into(),
            users: vec![auth.clone()],
        },
        ServerAclConfig::default(),
    );
    let srv = ServerRuntime::start(srv_cfg).await.unwrap();
    let h3_addr = srv.bound_listeners[0].2;

    // 1. Without mTLS client cert -> handshake must fail!
    let no_mtls_mgr = UpstreamManager::from_config(&UpstreamsConfig {
        routing: RoutingConfig {
            max_retries: 0,
            ..RoutingConfig::default()
        },
        upstreams: vec![make_upstream(
            "h3-no-mtls",
            h3_addr,
            UpstreamProtocol::Http3,
            Some(auth.clone()),
            ClientTlsConfig {
                sni: Some("localhost".into()),
                ca_cert: Some(pki.ca_cert_path.clone()),
                ..ClientTlsConfig::default()
            },
        )],
    })
    .unwrap();
    assert!(
        no_mtls_mgr
            .connect(&TargetAddr::Ip(echo_addr))
            .await
            .is_err()
    );

    // 2. With valid mTLS client cert + custom CA + Basic Auth -> 10 concurrent multiplexed streams!
    let h3_mgr = Arc::new(
        UpstreamManager::from_config(&UpstreamsConfig {
            routing: RoutingConfig::default(),
            upstreams: vec![make_upstream(
                "h3-mtls",
                h3_addr,
                UpstreamProtocol::Http3,
                Some(auth.clone()),
                ClientTlsConfig {
                    sni: Some("localhost".into()),
                    ca_cert: Some(pki.ca_cert_path.clone()),
                    client_cert: Some(pki.client_cert_path.clone()),
                    client_key: Some(pki.client_key_path.clone()),
                    insecure_skip_verify: false,
                },
            )],
        })
        .unwrap(),
    );

    let (_, proto) = roundtrip_echo(&h3_mgr, &TargetAddr::Ip(echo_addr), b"h3-warmup").await;
    assert_eq!(proto, "http3");

    let mut handles = Vec::new();
    for i in 0..10u32 {
        let mgr = h3_mgr.clone();
        handles.push(tokio::spawn(async move {
            let payload = vec![(i as u8).wrapping_add(0x41); 32 * 1024];
            roundtrip_echo(&mgr, &TargetAddr::Ip(echo_addr), &payload).await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let snaps = h3_mgr.snapshots();
    assert_eq!(snaps[0].pool.active_connections, 1);
    assert_eq!(snaps[0].total_ok, 11);

    // 3. Restart H3 server on same UDP port and verify H3Pool auto-reconnects!
    srv.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let srv2_cfg = make_server_cfg(
        vec![ServerListenerConfig {
            name: "h3-mtls-restarted".into(),
            protocol: ServerProtocol::Http3,
            listen: h3_addr,
            tls: Some(ServerTlsConfig {
                cert: pki.server_cert_path.clone(),
                key: pki.server_key_path.clone(),
                client_ca_cert: Some(pki.ca_cert_path.clone()),
            }),
        }],
        ServerAuthConfig {
            required: true,
            realm: "h3-realm".into(),
            users: vec![auth],
        },
        ServerAclConfig::default(),
    );
    let srv2 = ServerRuntime::start(srv2_cfg).await.unwrap();

    let (_, proto) = roundtrip_echo(&h3_mgr, &TargetAddr::Ip(echo_addr), b"h3-reconnected").await;
    assert_eq!(proto, "http3");

    srv2.shutdown().await;
}

#[tokio::test]
async fn e2e_multi_upstream_failover_and_sni_sniffing_pipeline() {
    let echo_addr = spawn_echo_server().await;

    let backup_srv = ServerRuntime::start(make_server_cfg(
        vec![ServerListenerConfig {
            name: "backup".into(),
            protocol: ServerProtocol::Http1,
            listen: "127.0.0.1:0".parse().unwrap(),
            tls: None,
        }],
        ServerAuthConfig::default(),
        ServerAclConfig::default(),
    ))
    .await
    .unwrap();
    let backup_addr = backup_srv.bound_listeners[0].2;

    // Pick a closed port for primary so connection fails immediately.
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_primary_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let ups_cfg = UpstreamsConfig {
        routing: RoutingConfig {
            strategy: BalanceStrategy::Failover,
            max_retries: 2,
            failure_threshold: 1,
            cooldown: Duration::from_secs(30),
            ..RoutingConfig::default()
        },
        upstreams: vec![
            make_upstream(
                "dead-primary",
                dead_primary_addr,
                UpstreamProtocol::Http1,
                None,
                ClientTlsConfig::default(),
            ),
            make_upstream(
                "live-backup",
                backup_addr,
                UpstreamProtocol::Http1,
                None,
                ClientTlsConfig::default(),
            ),
        ],
    };

    let mgr = UpstreamManager::from_config(&ups_cfg).unwrap();
    let metrics = Metrics::new();
    let audit = AuditLogger::new(&AuditConfig::default(), None, None).unwrap();
    let registry = Arc::new(ConnRegistry::new());
    let reloader =
        UpstreamsReloader::new(UpstreamsSource::Inline, mgr, metrics.clone(), audit.clone());

    // Feed an HTTP request carrying `Host: localhost` through the full client sniffing pipeline!
    let (mut client_end, inbound_stream) = tokio::io::duplex(4096);
    let inbound_cfg = InboundConfig {
        name: "test-in".into(),
        mode: InboundMode::Redirect,
        listen: "127.0.0.1:12345".parse().unwrap(),
        reuse_port: false,
        ipv6_only: false,
        socks5: None,
        sniff: SniffConfig {
            enabled: true,
            timeout: Duration::from_millis(200),
            max_bytes: 2048,
            protocols: vec![SniffProtocol::Tls, SniffProtocol::Http],
        },
    };

    let task = tokio::spawn(handle_client_stream(
        inbound_stream,
        "10.0.0.5:50000".parse().unwrap(),
        echo_addr,
        inbound_cfg,
        RelayOptions::default(),
        reloader.clone(),
        registry.clone(),
        audit.clone(),
        metrics.clone(),
        CancellationToken::new(),
    ));

    let http_payload = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    client_end.write_all(http_payload).await.unwrap();
    client_end.shutdown().await.unwrap();

    let mut echoed = Vec::new();
    client_end.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, http_payload);

    task.await.unwrap();

    // Verify failover happened and primary circuit breaker opened.
    let snaps = reloader.snapshots();
    assert!(!snaps[0].healthy, "dead primary should be marked unhealthy");
    assert!(snaps[1].healthy);
    assert_eq!(snaps[1].total_ok, 1);

    // Verify audit recorded sniffed domain `localhost:<port>` and backup upstream.
    let recent = audit.recent(10);
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].sniff_protocol.as_deref(), Some("http"));
    assert_eq!(recent[0].sniffed_host.as_deref(), Some("localhost"));
    assert_eq!(
        recent[0].target.as_deref(),
        Some(format!("localhost:{}", echo_addr.port()).as_str())
    );
    assert_eq!(recent[0].upstream.as_deref(), Some("live-backup"));

    backup_srv.shutdown().await;
}

#[tokio::test]
async fn regression_cold_start_h2_pool_acl_403_no_trip_and_terminated_byte_audit() {
    let echo_addr = spawn_echo_server().await;

    let srv_cfg = make_server_cfg(
        vec![ServerListenerConfig {
            name: "h2c-reg".into(),
            protocol: ServerProtocol::H2c,
            listen: "127.0.0.1:0".parse().unwrap(),
            tls: None,
        }],
        ServerAuthConfig::default(),
        ServerAclConfig {
            deny_ports: vec![9999],
            ..ServerAclConfig::default()
        },
    );
    let srv = ServerRuntime::start(srv_cfg).await.unwrap();
    let h2c_addr = srv.bound_listeners[0].2;

    let mgr = Arc::new(
        UpstreamManager::from_config(&UpstreamsConfig {
            routing: RoutingConfig {
                strategy: BalanceStrategy::Failover,
                max_retries: 2,
                failure_threshold: 2,
                cooldown: Duration::from_secs(30),
                ..RoutingConfig::default()
            },
            upstreams: vec![make_upstream(
                "h2c-cold",
                h2c_addr,
                UpstreamProtocol::H2c,
                None,
                ClientTlsConfig::default(),
            )],
        })
        .unwrap(),
    );

    // 1. Cold-start 10 concurrent tunnels with NO warmup -> dial_lock must coalesce into 1 H2 connection!
    let mut handles = Vec::new();
    for i in 0..10u32 {
        let mgr = mgr.clone();
        handles.push(tokio::spawn(async move {
            roundtrip_echo(
                &mgr,
                &TargetAddr::Ip(echo_addr),
                format!("cold-{i}").as_bytes(),
            )
            .await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let snaps = mgr.snapshots();
    assert_eq!(
        snaps[0].pool.active_connections, 1,
        "cold-start concurrent requests must share a single H2 connection"
    );

    // 2. Hit ACL-denied port 9999 three times (>= failure_threshold=2) -> upstream must stay healthy!
    for _ in 0..3 {
        let err = mgr
            .connect(&TargetAddr::Ip("127.0.0.1:9999".parse().unwrap()))
            .await
            .err()
            .expect("port 9999 denied");
        assert!(matches!(err, Error::ConnectRejected { status: 403, .. }));
    }
    let snaps = mgr.snapshots();
    assert!(
        snaps[0].healthy,
        "target-level 403 ACL rejection must not trip upstream circuit breaker"
    );

    // 3. Transfer bytes over a live tunnel, then terminate it from server registry ->
    //    server audit event must record non-zero bytes_tx/bytes_rx and status='terminated'!
    let mut connected = mgr.connect(&TargetAddr::Ip(echo_addr)).await.unwrap();
    let payload = b"bytes-before-admin-disconnect";
    connected.stream.write_all(payload).await.unwrap();
    let mut back = vec![0u8; payload.len()];
    connected.stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, payload);

    let active = srv.registry.list_active();
    assert_eq!(active.len(), 1);
    assert!(srv.registry.terminate(active[0].id));
    drop(connected);

    tokio::time::sleep(Duration::from_millis(80)).await;
    let srv_audit = srv.audit.recent(20);
    let term_ev = srv_audit
        .iter()
        .find(|e| e.event == "connection_terminated")
        .expect("server must record connection_terminated event");
    assert_eq!(term_ev.status, "terminated");
    assert_eq!(term_ev.bytes_tx, Some(payload.len() as u64));
    assert_eq!(term_ev.bytes_rx, Some(payload.len() as u64));

    srv.shutdown().await;
}

#[tokio::test]
async fn explicit_http_proxy_auth_reload_connect_and_forward() {
    use axum::body::{Body, to_bytes};
    use http::{Request, StatusCode, header};
    use http_connect::client::{ClientRuntime, config::ClientConfig};
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    let server = ServerRuntime::start(make_server_cfg(
        vec![ServerListenerConfig {
            name: "upstream".into(),
            protocol: ServerProtocol::H2c,
            listen: "127.0.0.1:0".parse().unwrap(),
            tls: None,
        }],
        ServerAuthConfig {
            required: true,
            realm: "upstream".into(),
            users: vec![BasicAuthConfig {
                username: "proxy".into(),
                password: "valid".into(),
            }],
        },
        ServerAclConfig::default(),
    ))
    .await
    .unwrap();
    let upstream = server.bound_listeners[0].2;
    let dir = tempfile::tempdir().unwrap();
    let upstreams_file = dir.path().join("upstreams.toml");
    let configure = |password: &str| {
        std::fs::write(
            &upstreams_file,
            format!(
                r#"
[[upstreams]]
name = "h2c"
protocol = "h2c"
address = "{upstream}"
[upstreams.auth]
username = "proxy"
password = "{password}"
"#
            ),
        )
        .unwrap()
    };
    configure("invalid");
    let cfg = r#"
upstreams_file = "upstreams.toml"
[audit.http]
enabled = true
include_path = true
[reload]
watch_file = false
[admin]
enabled = false
[[inbounds]]
name = "proxy"
mode = "http"
listen = "0.0.0.0:0"
"#;
    let client = ClientRuntime::start(ClientConfig::parse_and_resolve(cfg, dir.path()).unwrap())
        .await
        .unwrap();
    let listen = client.bound_inbounds[0].1;
    assert_eq!(listen.ip(), std::net::Ipv4Addr::UNSPECIFIED);
    let proxy = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, listen.port()));
    let echo = spawn_echo_server().await;

    tokio::time::timeout(Duration::from_secs(10), async {
        let mut failed = BufReader::new(TcpStream::connect(proxy).await.unwrap());
        let connect = format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n");
        failed.write_all(connect.as_bytes()).await.unwrap();
        let mut line = String::new();
        failed.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 502 "), "{line}");
        loop {
            line.clear();
            assert!(failed.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" { break }
            assert!(!line.to_ascii_lowercase().starts_with("proxy-authenticate:"));
        }

        configure("valid");
        client.reloader.reload("test").await.unwrap();
        let mut tunnel = BufReader::new(TcpStream::connect(proxy).await.unwrap());
        tunnel.write_all(format!("{connect}early").as_bytes()).await.unwrap();
        line.clear();
        tunnel.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 200 "), "{line}");
        loop {
            line.clear();
            assert!(tunnel.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" { break }
        }
        let mut payload = [0; 5];
        tunnel.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"early");

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(TcpStream::connect(proxy).await.unwrap())).await.unwrap();
        tokio::spawn(conn);
        for n in 0..2 {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = origin.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (sock, _) = origin.accept().await.unwrap();
                let mut stream = BufReader::new(sock);
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    assert!(stream.read_line(&mut line).await.unwrap() > 0);
                    if line == "\r\n" { break }
                    head.push_str(&line);
                }
                assert!(head.starts_with("POST /path?q=1 HTTP/1.1\r\n"));
                let head = head.to_ascii_lowercase();
                assert!(head.contains(&format!("host: {addr}\r\n")));
                assert!(head.contains("authorization: bearer origin\r\n"));
                assert!(!head.contains("proxy-authorization") && !head.contains("x-remove"));
                let mut body = [0; 4];
                stream.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"body");
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: X-Remove\r\nX-Remove: private\r\n\r\n{n}").as_bytes()).await.unwrap();
            });
            let req = Request::post(format!("http://{addr}/path?q=1"))
                .header(header::HOST,"ignored.example")
                .header(header::AUTHORIZATION, "Bearer origin")
                .header(header::PROXY_AUTHORIZATION,"Basic unused")
                .header(header::CONNECTION,"X-Remove")
                .header("X-Remove","local")
                .body(Body::from("body")).unwrap();
            sender.ready().await.unwrap();
            let response = sender.send_request(req).await.unwrap();
            task.await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(!response.headers().contains_key("x-remove"));
            assert_eq!(to_bytes(Body::new(response.into_body()), 8).await.unwrap(), n.to_string());
        }
    }).await.expect("HTTP proxy requests timed out");
    let audit = client.audit.clone();
    client.shutdown().await;
    let requests = audit.recent_filtered(10, Some("http_request"));
    assert_eq!(requests.len(), 4);
    for request in &requests {
        assert!(request.request_id.is_some());
        assert!(
            audit
                .recent(30)
                .iter()
                .any(|e| e.event != "http_request" && e.request_id == request.request_id)
        );
        let fields = request.http.as_ref().unwrap();
        match fields.method.as_str() {
            "POST" => {
                assert_eq!(request.status_code, Some(200));
                assert_eq!(fields.status_source, Some("origin"));
                assert_eq!(fields.path.as_deref(), Some("/path"));
            }
            "CONNECT" => {
                assert!(matches!(request.status_code, Some(502 | 200)));
                assert_eq!(fields.status_source, Some("proxy"));
                assert!(fields.path.is_none());
            }
            _ => panic!("unexpected audited method"),
        }
    }
    let logged = serde_json::to_string(&requests).unwrap();
    for secret in ["q=1", "Bearer origin", "Basic unused"] {
        assert!(!logged.contains(secret));
    }
    server.shutdown().await;
}
