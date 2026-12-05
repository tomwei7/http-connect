//! Self-contained local demo that starts `hc-server` (Dashboard :9091), `hc-client` (Dashboard :9090),
//! a local TCP echo server, and continuous light synthetic traffic (both long-lived and short-lived
//! tunnels with HTTP Host sniffing and H2C/HTTP1 round-robin) so you can inspect live charts,
//! active connections, H2C multiplexing pools, Prometheus `/metrics`, and audit logs without root.

use http_connect::client::config::ClientConfig;
use http_connect::client::{ClientRuntime, handle_client_stream};
use http_connect::common_config::{
    AdminConfig, AuditConfig, BasicAuthConfig, init_crypto_provider, init_tracing,
};
use http_connect::server::ServerRuntime;
use http_connect::server::config::{
    ServerAclConfig, ServerAuthConfig, ServerConfig, ServerListenerConfig, ServerProtocol,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => {
                            let _ = sock.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    addr
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_crypto_provider();

    let demo_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("http-connect-demo"));
    std::fs::create_dir_all(&demo_dir)?;

    let echo_addr = spawn_echo_server().await;

    // 1. Start hc-server (HTTP/1.1 + H2C + Dashboard :9091)
    let server_cfg = ServerConfig {
        admin: AdminConfig {
            enabled: true,
            listen: "127.0.0.1:9091".parse()?,
            dashboard: true,
            metrics: true,
            auth_token: None,
        },
        audit: AuditConfig {
            enabled: true,
            path: Some(demo_dir.join("server-audit.jsonl")),
            ..AuditConfig::default()
        },
        auth: ServerAuthConfig {
            required: true,
            realm: "hc-server-demo".into(),
            users: vec![BasicAuthConfig {
                username: "demo".into(),
                password: "demo-password".into(),
            }],
        },
        acl: ServerAclConfig::default(),
        listeners: vec![
            ServerListenerConfig {
                name: "h1-demo".into(),
                protocol: ServerProtocol::Http1,
                listen: "127.0.0.1:18080".parse()?,
                tls: None,
            },
            ServerListenerConfig {
                name: "h2c-demo".into(),
                protocol: ServerProtocol::H2c,
                listen: "127.0.0.1:18081".parse()?,
                tls: None,
            },
        ],
        ..ServerConfig::default()
    };
    init_tracing(&server_cfg.log);
    let server_rt = ServerRuntime::start(server_cfg).await?;

    // 2. Write external hot-reloadable upstreams.toml + start hc-client (Dashboard :9090)
    let upstreams_path = demo_dir.join("upstreams.toml");
    std::fs::write(
        &upstreams_path,
        r#"
[routing]
strategy = "round_robin"
max_retries = 2
failure_threshold = 3
cooldown = "30s"

[[upstreams]]
name = "local-h2c"
address = "127.0.0.1:18081"
protocol = "h2c"
weight = 10
connect_timeout = "5s"
  [upstreams.auth]
  username = "demo"
  password = "demo-password"

[[upstreams]]
name = "local-h1"
address = "127.0.0.1:18080"
protocol = "http1"
weight = 5
connect_timeout = "5s"
  [upstreams.auth]
  username = "demo"
  password = "demo-password"
"#,
    )?;

    let client_toml = format!(
        r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = true
debounce = "300ms"

[admin]
enabled = true
listen = "127.0.0.1:9090"
dashboard = true
metrics = true

[audit]
enabled = true
path = "{}"

[iptables]
enabled = false

[[inbounds]]
name = "redirect-demo"
mode = "redirect"
listen = "127.0.0.1:12345"
  [inbounds.sniff]
  enabled = true
  timeout = "150ms"
  protocols = ["tls", "http"]
"#,
        demo_dir.join("client-audit.jsonl").display()
    );

    let resolved = ClientConfig::parse_and_resolve(&client_toml, &demo_dir)?;
    let client_rt = ClientRuntime::start(resolved).await?;

    tracing::info!(
        echo = %echo_addr,
        client_dashboard = ?client_rt.admin_addr,
        server_dashboard = ?server_rt.admin_addr,
        "demo_traffic started; generating continuous light traffic"
    );

    // 3. Spawn 3 long-lived streaming tunnels (auto-restarted if disconnected via Dashboard!)
    for idx in 0..3u16 {
        let inbound = client_rt.cfg.main.inbounds[0].clone();
        let relay_opts = client_rt.cfg.main.relay.to_relay_options();
        let reloader = client_rt.reloader.clone();
        let registry = client_rt.registry.clone();
        let audit = client_rt.audit.clone();
        let metrics = client_rt.metrics.clone();
        let cancel = client_rt.cancel.clone();

        tokio::spawn(async move {
            let mut round = 0u32;
            while !cancel.is_cancelled() {
                round += 1;
                let (mut app_side, proxy_side) = tokio::io::duplex(32 * 1024);
                let peer: SocketAddr = format!("10.0.1.{}:{}", 10 + idx, 40000 + (round % 1000))
                    .parse()
                    .unwrap();

                let proxy_task = tokio::spawn(handle_client_stream(
                    proxy_side,
                    peer,
                    echo_addr,
                    inbound.clone(),
                    relay_opts,
                    reloader.clone(),
                    registry.clone(),
                    audit.clone(),
                    metrics.clone(),
                    cancel.clone(),
                ));

                // First packet triggers HTTP Host sniffing on streams 0 & 1 (`localhost` resolves locally).
                let init_payload = if idx < 2 {
                    format!("GET /stream-{idx} HTTP/1.1\r\nHost: localhost\r\n\r\n").into_bytes()
                } else {
                    vec![b'A' + (idx as u8); 512]
                };

                if app_side.write_all(&init_payload).await.is_ok() {
                    let mut sink = vec![0u8; init_payload.len()];
                    let _ = app_side.read_exact(&mut sink).await;

                    let chunk = vec![b'0' + (idx as u8); 4096 * (idx as usize + 1)];
                    let mut rx_buf = vec![0u8; chunk.len()];
                    for _ in 0..30 {
                        if cancel.is_cancelled() {
                            break;
                        }
                        if app_side.write_all(&chunk).await.is_err() {
                            break;
                        }
                        if app_side.read_exact(&mut rx_buf).await.is_err() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(700 + (idx as u64) * 200)).await;
                    }
                }
                let _ = app_side.shutdown().await;
                let _ = proxy_task.await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }

    // 4. Spawn periodic short-lived bursts so Recent Audit Events fills up live.
    {
        let inbound = client_rt.cfg.main.inbounds[0].clone();
        let relay_opts = client_rt.cfg.main.relay.to_relay_options();
        let reloader = client_rt.reloader.clone();
        let registry = client_rt.registry.clone();
        let audit = client_rt.audit.clone();
        let metrics = client_rt.metrics.clone();
        let cancel = client_rt.cancel.clone();

        tokio::spawn(async move {
            let mut seq = 0u32;
            while !cancel.is_cancelled() {
                seq += 1;
                let (mut app_side, proxy_side) = tokio::io::duplex(32 * 1024);
                let peer: SocketAddr =
                    format!("10.0.2.{}:{}", (seq % 200) + 1, 50000 + (seq % 1000))
                        .parse()
                        .unwrap();

                let proxy_task = tokio::spawn(handle_client_stream(
                    proxy_side,
                    peer,
                    echo_addr,
                    inbound.clone(),
                    relay_opts,
                    reloader.clone(),
                    registry.clone(),
                    audit.clone(),
                    metrics.clone(),
                    cancel.clone(),
                ));

                let body = "X".repeat(2048 + ((seq as usize % 8) * 2048));
                let req = format!(
                    "POST /burst/{seq} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                if app_side.write_all(req.as_bytes()).await.is_ok() {
                    let _ = app_side.shutdown().await;
                    let mut echoed = Vec::new();
                    let _ = app_side.read_to_end(&mut echoed).await;
                }
                let _ = proxy_task.await;
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
        });
    }

    tokio::signal::ctrl_c().await?;
    client_rt.shutdown().await;
    server_rt.shutdown().await;
    Ok(())
}
