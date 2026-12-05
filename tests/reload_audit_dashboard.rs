mod common;

use common::{http_request, spawn_echo_server};
use http_connect::client::ClientRuntime;
use http_connect::client::config::ClientConfig;
use http_connect::client::handle_client_stream;
use http_connect::common_config::AdminConfig;
use http_connect::server::ServerRuntime;
use http_connect::server::config::{
    ServerAclConfig, ServerAuthConfig, ServerConfig, ServerListenerConfig, ServerProtocol,
};
use std::net::SocketAddr;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn start_h1_server() -> (ServerRuntime, SocketAddr) {
    let cfg = ServerConfig {
        admin: AdminConfig {
            enabled: false,
            ..AdminConfig::default()
        },
        auth: ServerAuthConfig::default(),
        acl: ServerAclConfig::default(),
        listeners: vec![ServerListenerConfig {
            name: "h1".into(),
            protocol: ServerProtocol::Http1,
            listen: "127.0.0.1:0".parse().unwrap(),
            tls: None,
        }],
        ..ServerConfig::default()
    };
    let rt = ServerRuntime::start(cfg).await.unwrap();
    let addr = rt.bound_listeners[0].2;
    (rt, addr)
}

#[tokio::test]
async fn external_upstreams_hot_reload_audit_jsonl_prometheus_and_dashboard() {
    let dir = TempDir::new().unwrap();
    let echo_addr = spawn_echo_server().await;
    let (srv1, srv1_addr) = start_h1_server().await;
    let (srv2, srv2_addr) = start_h1_server().await;

    let upstreams_path = dir.path().join("upstreams.toml");
    let audit_path = dir.path().join("audit.jsonl");

    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[routing]
strategy = "failover"

[[upstreams]]
name = "upstream-v1"
address = "{srv1_addr}"
protocol = "http1"
  [upstreams.auth]
  username = "secret-user"
  password = "super-secret-password-do-not-log"
"#
        ),
    )
    .unwrap();

    let main_toml = format!(
        r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = true
debounce = "80ms"

[admin]
enabled = true
listen = "127.0.0.1:0"
dashboard = true
metrics = true
auth_token = "admin-tok-123"

[audit]
enabled = true
path = "{}"

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"
"#,
        audit_path.display()
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, dir.path()).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();
    let admin_addr = runtime.admin_addr.expect("admin addr");

    // 1. Dashboard HTML is served at `/`
    let (code, html) = http_request(admin_addr, "GET", "/", None).await;
    assert_eq!(code, 200);
    assert!(html.contains("http-connect Dashboard"));

    // 2. Protected `/api/overview` rejects missing token and accepts valid Bearer token
    let (code, _) = http_request(admin_addr, "GET", "/api/overview", None).await;
    assert_eq!(code, 401);

    let (code, ov_body) =
        http_request(admin_addr, "GET", "/api/overview", Some("admin-tok-123")).await;
    assert_eq!(code, 200);
    let ov: serde_json::Value = serde_json::from_str(&ov_body).unwrap();
    assert_eq!(ov["role"], "hc-client");
    assert_eq!(ov["reload"]["reloadable"], true);
    assert_eq!(ov["reload"]["version"], 1);

    // 3. Send traffic through v1 upstream (`upstream-v1`)
    {
        let (mut c_end, in_stream) = tokio::io::duplex(2048);
        let t = tokio::spawn(handle_client_stream(
            in_stream,
            "10.0.0.1:11111".parse().unwrap(),
            echo_addr,
            runtime.cfg.main.inbounds[0].clone(),
            runtime.cfg.main.relay.to_relay_options(),
            runtime.reloader.clone(),
            runtime.registry.clone(),
            runtime.audit.clone(),
            runtime.metrics.clone(),
            runtime.cancel.clone(),
        ));
        c_end.write_all(b"ping-v1").await.unwrap();
        c_end.shutdown().await.unwrap();
        let mut resp = Vec::new();
        c_end.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"ping-v1");
        t.await.unwrap();
    }

    // 4. Write invalid TOML -> reload via API must fail gracefully and keep v1 active
    std::fs::write(&upstreams_path, "this is not valid = [ toml").unwrap();
    let (code, _) = http_request(admin_addr, "POST", "/api/reload", Some("admin-tok-123")).await;
    assert_eq!(code, 500);
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-v1");

    // 5. Write valid v2 upstreams pointing to srv2 -> trigger reload via API
    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[routing]
strategy = "round_robin"

[[upstreams]]
name = "upstream-v2"
address = "{srv2_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();
    let (code, reload_body) =
        http_request(admin_addr, "POST", "/api/reload", Some("admin-tok-123")).await;
    assert_eq!(code, 200);
    let reload_json: serde_json::Value = serde_json::from_str(&reload_body).unwrap();
    assert!(reload_json["version"].as_u64().unwrap() >= 2);
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-v2");

    // 6. Verify traffic now flows through `upstream-v2`
    {
        let (mut c_end, in_stream) = tokio::io::duplex(2048);
        let t = tokio::spawn(handle_client_stream(
            in_stream,
            "10.0.0.2:22222".parse().unwrap(),
            echo_addr,
            runtime.cfg.main.inbounds[0].clone(),
            runtime.cfg.main.relay.to_relay_options(),
            runtime.reloader.clone(),
            runtime.registry.clone(),
            runtime.audit.clone(),
            runtime.metrics.clone(),
            runtime.cancel.clone(),
        ));
        c_end.write_all(b"ping-v2").await.unwrap();
        c_end.shutdown().await.unwrap();
        let mut resp = Vec::new();
        c_end.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"ping-v2");
        t.await.unwrap();
    }

    // 7. Verify Prometheus `/metrics` output
    let (code, prom) = http_request(admin_addr, "GET", "/metrics", None).await;
    assert_eq!(code, 200);
    assert!(prom.contains("http_connect_connections_total"));
    assert!(prom.contains("http_connect_bytes_total"));
    assert!(prom.contains("http_connect_upstreams_reload_total"));
    assert!(prom.contains("upstream-v2"));

    // 8. Verify JSONL audit file flushed and contains NO credential leakage!
    tokio::time::sleep(Duration::from_millis(120)).await;
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!audit_text.contains("super-secret-password-do-not-log"));
    let lines: Vec<serde_json::Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSONL line"))
        .collect();
    assert!(lines.iter().any(|v| v["upstream"] == "upstream-v1"));
    assert!(lines.iter().any(|v| v["upstream"] == "upstream-v2"));
    assert!(lines.iter().any(|v| v["event"] == "upstreams_reloaded"));

    runtime.shutdown().await;
    srv1.shutdown().await;
    srv2.shutdown().await;
}

#[tokio::test]
async fn inline_upstreams_cannot_be_reloaded() {
    let (srv1, srv1_addr) = start_h1_server().await;

    let main_toml = format!(
        r#"
[admin]
enabled = true
listen = "127.0.0.1:0"

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"

[[upstreams]]
name = "inline-only"
address = "{srv1_addr}"
protocol = "http1"
"#
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, std::path::Path::new(".")).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();
    let admin_addr = runtime.admin_addr.expect("admin addr");

    let (code, ov_body) = http_request(admin_addr, "GET", "/api/overview", None).await;
    assert_eq!(code, 200);
    let ov: serde_json::Value = serde_json::from_str(&ov_body).unwrap();
    assert_eq!(ov["reload"]["reloadable"], false);

    // Reload API must reject inline upstreams with 400 Bad Request!
    let (code, err_body) = http_request(admin_addr, "POST", "/api/reload", None).await;
    assert_eq!(code, 400);
    assert!(err_body.contains("inline"));

    // Direct call to reloader must also return ReloadDisabled.
    assert!(runtime.reloader.reload("sighup").is_err());

    runtime.shutdown().await;
    srv1.shutdown().await;
}
