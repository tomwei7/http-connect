mod common;

use common::{TestPki, http_request, spawn_echo_server};
use http_connect::client::ClientRuntime;
use http_connect::client::config::ClientConfig;
use http_connect::common_config::{AdminConfig, ServerTlsConfig};
use http_connect::server::ServerRuntime;
use http_connect::server::config::{
    ServerAclConfig, ServerAuthConfig, ServerConfig, ServerListenerConfig, ServerProtocol,
};
use http_connect::target::TargetAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

async fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {desc}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn start_proxy_server(
    protocol: ServerProtocol,
    tls: Option<ServerTlsConfig>,
) -> (ServerRuntime, SocketAddr) {
    let cfg = ServerConfig {
        admin: AdminConfig {
            enabled: false,
            ..AdminConfig::default()
        },
        auth: ServerAuthConfig::default(),
        acl: ServerAclConfig::default(),
        listeners: vec![ServerListenerConfig {
            name: "proxy".into(),
            protocol,
            listen: "127.0.0.1:0".parse().unwrap(),
            tls,
        }],
        ..ServerConfig::default()
    };
    let rt = ServerRuntime::start(cfg).await.unwrap();
    let addr = rt.bound_listeners[0].2;
    (rt, addr)
}

/// Spawns a lightweight local HTTP server returning 204 when `ok` is true and 503 when false.
async fn spawn_http_probe_target(
    ok: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    cancel: CancellationToken,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut sock, _)) = accepted else {
                break;
            };
            let ok = ok.clone();
            let hits = hits.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                hits.fetch_add(1, Ordering::Relaxed);
                let resp = if ok.load(Ordering::Relaxed) {
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .as_slice()
                } else {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .as_slice()
                };
                let _ = sock.write_all(resp).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

/// Spawns a local HTTPS server returning 204 No Content on `/generate_204`.
async fn spawn_https_probe_target(
    pki: &TestPki,
    hits: Arc<AtomicUsize>,
    cancel: CancellationToken,
) -> SocketAddr {
    let server_tls = http_connect::transport::tls::build_server_tls_config(
        &ServerTlsConfig {
            cert: pki.server_cert_path.clone(),
            key: pki.server_key_path.clone(),
            client_ca_cert: None,
        },
        &[b"http/1.1"],
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(server_tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((sock, _)) = accepted else {
                break;
            };
            let acceptor = acceptor.clone();
            let hits = hits.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(sock).await {
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                    hits.fetch_add(1, Ordering::Relaxed);
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn active_health_check_http_get_detects_failure_routes_around_and_recovers() {
    let dir = TempDir::new().unwrap();
    let probe_cancel = CancellationToken::new();
    let probe_ok = Arc::new(AtomicBool::new(true));
    let probe_hits = Arc::new(AtomicUsize::new(0));
    let probe_addr =
        spawn_http_probe_target(probe_ok.clone(), probe_hits.clone(), probe_cancel.clone()).await;

    let echo_addr = spawn_echo_server().await;
    let (srv_primary, primary_addr) = start_proxy_server(ServerProtocol::Http1, None).await;
    let (srv_backup, backup_addr) = start_proxy_server(ServerProtocol::Http1, None).await;
    let audit_path = dir.path().join("audit.jsonl");

    let main_toml = format!(
        r#"
[admin]
enabled = true
listen = "127.0.0.1:0"
metrics = true

[audit]
enabled = true
path = "{audit}"

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"

[routing]
strategy = "failover"
max_retries = 1
failure_threshold = 5
cooldown = "30s"

[routing.health_check]
enabled = true
mode = "http_get"
url = "http://{probe_addr}/generate_204"
expected_status = [204]
interval = "60ms"
unhealthy_interval = "40ms"
timeout = "1s"
healthy_threshold = 2
unhealthy_threshold = 2
check_on_startup = true

[[upstreams]]
name = "primary"
address = "{primary_addr}"
protocol = "http1"

[[upstreams]]
name = "backup"
address = "{backup_addr}"
protocol = "http1"
"#,
        audit = audit_path.display()
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, dir.path()).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();
    let admin_addr = runtime.admin_addr.expect("admin addr");

    // 1. Both upstreams are actively probed and healthy.
    wait_until(
        Duration::from_secs(3),
        "initial http_get health checks to succeed on both upstreams",
        || {
            let snaps = runtime.reloader.snapshots();
            snaps.iter().all(|s| {
                s.healthy
                    && s.health_status == "healthy"
                    && s.health_check
                        .as_ref()
                        .is_some_and(|hc| hc.healthy && hc.consecutive_successes >= 1)
            })
        },
    )
    .await;

    // 2. Shut down primary proxy -> active health check marks primary unhealthy without business traffic!
    srv_primary.shutdown().await;
    wait_until(
        Duration::from_secs(3),
        "primary upstream to be marked unhealthy by active health check",
        || {
            let snaps = runtime.reloader.snapshots();
            let p = snaps.iter().find(|s| s.name == "primary").unwrap();
            let b = snaps.iter().find(|s| s.name == "backup").unwrap();
            !p.healthy && p.health_status == "unhealthy" && b.healthy
        },
    )
    .await;

    // 3. Business traffic now routes directly to backup with zero retries!
    let target = TargetAddr::parse_authority(&echo_addr.to_string()).unwrap();
    let connected = runtime.reloader.current().connect(&target).await.unwrap();
    assert_eq!(connected.upstream_name, "backup");
    assert_eq!(connected.retries, 0);
    drop(connected);

    // 4. Flip probe target to 503 -> backup also becomes unhealthy; flip back to 204 -> backup recovers!
    probe_ok.store(false, Ordering::Relaxed);
    wait_until(
        Duration::from_secs(3),
        "backup upstream to become unhealthy when probe target returns 503",
        || {
            let snaps = runtime.reloader.snapshots();
            let b = snaps.iter().find(|s| s.name == "backup").unwrap();
            !b.healthy
                && b.health_status == "unhealthy"
                && b.health_check
                    .as_ref()
                    .and_then(|hc| hc.last_error.as_deref())
                    .is_some_and(|e| e.contains("503"))
        },
    )
    .await;

    probe_ok.store(true, Ordering::Relaxed);
    wait_until(
        Duration::from_secs(3),
        "backup upstream to recover to healthy when probe target returns 204",
        || {
            let snaps = runtime.reloader.snapshots();
            let b = snaps.iter().find(|s| s.name == "backup").unwrap();
            b.healthy && b.health_status == "healthy"
        },
    )
    .await;

    // 5. Verify Prometheus metrics & /api/upstreams & audit transition events.
    let (code, prom) = http_request(admin_addr, "GET", "/metrics", None).await;
    assert_eq!(code, 200);
    assert!(prom.contains("http_connect_upstream_health_check_total"));
    assert!(prom.contains("http_connect_upstream_health_check_duration_seconds"));

    let (code, up_json) = http_request(admin_addr, "GET", "/api/upstreams", None).await;
    assert_eq!(code, 200);
    assert!(up_json.contains("\"health_status\""));
    assert!(up_json.contains("\"health_check\""));

    wait_until(
        Duration::from_secs(2),
        "audit log to record upstream_unhealthy and upstream_healthy transitions",
        || {
            std::fs::read_to_string(&audit_path)
                .map(|t| t.contains("upstream_unhealthy") && t.contains("upstream_healthy"))
                .unwrap_or(false)
        },
    )
    .await;

    probe_cancel.cancel();
    runtime.shutdown().await;
    srv_backup.shutdown().await;
}

#[tokio::test]
async fn active_health_check_http_get_https_tunnel() {
    let pki = TestPki::generate();
    let probe_cancel = CancellationToken::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let https_target_addr =
        spawn_https_probe_target(&pki, hits.clone(), probe_cancel.clone()).await;
    let (srv, srv_addr) = start_proxy_server(ServerProtocol::Http1, None).await;

    let main_toml = format!(
        r#"
[admin]
enabled = false

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"

[routing.health_check]
enabled = true
mode = "http_get"
url = "https://localhost:{port}/generate_204"
expected_status = [204]
tls_insecure_skip_verify = true
interval = "60ms"
timeout = "2s"
check_on_startup = true

[[upstreams]]
name = "h1-proxy"
address = "{srv_addr}"
protocol = "http1"
"#,
        port = https_target_addr.port(),
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, std::path::Path::new(".")).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();

    wait_until(
        Duration::from_secs(3),
        "HTTPS inner tunnel http_get health check to succeed",
        || {
            hits.load(Ordering::Relaxed) >= 2
                && runtime.reloader.snapshots()[0]
                    .health_check
                    .as_ref()
                    .is_some_and(|hc| hc.healthy && hc.consecutive_successes >= 2)
        },
    )
    .await;

    probe_cancel.cancel();
    runtime.shutdown().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn active_health_check_handshake_connect_and_per_upstream_overrides() {
    let pki = TestPki::generate();
    let echo_addr = spawn_echo_server().await;
    let (srv_h1, h1_addr) = start_proxy_server(ServerProtocol::Http1, None).await;
    let (srv_h2c, h2c_addr) = start_proxy_server(ServerProtocol::H2c, None).await;
    let (srv_h3, h3_addr) = start_proxy_server(
        ServerProtocol::Http3,
        Some(ServerTlsConfig {
            cert: pki.server_cert_path.clone(),
            key: pki.server_key_path.clone(),
            client_ca_cert: None,
        }),
    )
    .await;

    let main_toml = format!(
        r#"
[admin]
enabled = false

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"

[routing.health_check]
enabled = true
mode = "handshake"
interval = "60ms"
timeout = "2s"
check_on_startup = true

[[upstreams]]
name = "h1-connect-override"
address = "{h1_addr}"
protocol = "http1"
  [upstreams.health_check]
  mode = "connect"
  target = "{echo_addr}"

[[upstreams]]
name = "h2c-handshake"
address = "{h2c_addr}"
protocol = "h2c"

[[upstreams]]
name = "h3-handshake"
address = "{h3_addr}"
protocol = "http3"
  [upstreams.tls]
  sni = "localhost"
  ca_cert = "{ca}"

[[upstreams]]
name = "disabled-override"
address = "{h1_addr}"
protocol = "http1"
  [upstreams.health_check]
  enabled = false
"#,
        ca = pki.ca_cert_path.display()
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, std::path::Path::new(".")).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();

    wait_until(
        Duration::from_secs(3),
        "connect (h1) and handshake (h2c, h3) probes to succeed",
        || {
            let snaps = runtime.reloader.snapshots();
            let u0 = snaps
                .iter()
                .find(|s| s.name == "h1-connect-override")
                .unwrap();
            let u1 = snaps.iter().find(|s| s.name == "h2c-handshake").unwrap();
            let u2 = snaps.iter().find(|s| s.name == "h3-handshake").unwrap();
            let u3 = snaps
                .iter()
                .find(|s| s.name == "disabled-override")
                .unwrap();
            u0.health_check.as_ref().is_some_and(|hc| {
                hc.mode == "connect" && hc.healthy && hc.consecutive_successes >= 1
            }) && u1.health_check.as_ref().is_some_and(|hc| {
                hc.mode == "handshake" && hc.healthy && hc.consecutive_successes >= 1
            }) && u2.health_check.as_ref().is_some_and(|hc| {
                hc.mode == "handshake" && hc.healthy && hc.consecutive_successes >= 1
            }) && u3.health_check.is_none()
        },
    )
    .await;

    runtime.shutdown().await;
    srv_h1.shutdown().await;
    srv_h2c.shutdown().await;
    srv_h3.shutdown().await;
}

#[tokio::test]
async fn active_health_check_preserves_closed_passive_failures_and_recovers_after_fresh_threshold()
{
    let (srv, srv_addr) = start_proxy_server(ServerProtocol::Http1, None).await;
    // Closed port target to force a 502 from proxy on business CONNECT, tripping passive circuit breaker!
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_target_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let main_toml = format!(
        r#"
[admin]
enabled = false

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"

[routing]
strategy = "failover"
max_retries = 0
failure_threshold = 2
cooldown = "60s"

[routing.health_check]
enabled = true
mode = "handshake"
interval = "40ms"
unhealthy_interval = "40ms"
timeout = "1s"
healthy_threshold = 2
unhealthy_threshold = 3
check_on_startup = true

[[upstreams]]
name = "h1-proxy"
address = "{srv_addr}"
protocol = "http1"
"#
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, std::path::Path::new(".")).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();

    // 1. Let active health checks accumulate >= 4 consecutive successes while healthy.
    wait_until(
        Duration::from_secs(2),
        "initial active handshake successes >= 4",
        || {
            runtime.reloader.snapshots()[0]
                .health_check
                .as_ref()
                .is_some_and(|hc| hc.consecutive_successes >= 4)
        },
    )
    .await;

    // 2. One business failure increments passive consecutive_failures to 1 (circuit still closed).
    let dead_target = TargetAddr::parse_authority(&dead_target_addr.to_string()).unwrap();
    assert!(
        runtime
            .reloader
            .current()
            .connect(&dead_target)
            .await
            .is_err()
    );
    let before_probes = runtime.reloader.snapshots()[0]
        .health_check
        .as_ref()
        .unwrap()
        .consecutive_successes;
    assert_eq!(runtime.reloader.snapshots()[0].consecutive_failures, 1);

    // Wait for >= 2 more healthy active probes: they MUST NOT wipe closed passive consecutive_failures!
    wait_until(
        Duration::from_secs(2),
        "more healthy active probes while passive circuit is closed",
        || {
            runtime.reloader.snapshots()[0]
                .health_check
                .as_ref()
                .is_some_and(|hc| hc.consecutive_successes >= before_probes + 2)
        },
    )
    .await;
    assert_eq!(
        runtime.reloader.snapshots()[0].consecutive_failures,
        1,
        "healthy active probes must not reset closed passive circuit failure count"
    );

    // 3. Second business failure trips passive circuit breaker (60s cooldown).
    let successes_before_open = runtime.reloader.snapshots()[0]
        .health_check
        .as_ref()
        .unwrap()
        .consecutive_successes;
    assert!(
        runtime
            .reloader
            .current()
            .connect(&dead_target)
            .await
            .is_err()
    );
    let snap = &runtime.reloader.snapshots()[0];
    assert!(!snap.healthy);
    assert_eq!(snap.health_status, "circuit_open");

    // 4. Active health check must clear the 60s circuit breaker early ONLY after `healthy_threshold`
    // (2) fresh consecutive successes following circuit-open.
    wait_until(
        Duration::from_secs(2),
        "active health check to clear passive circuit breaker after fresh threshold",
        || {
            let s = &runtime.reloader.snapshots()[0];
            s.healthy && s.health_status == "healthy"
        },
    )
    .await;
    let successes_after_recovery = runtime.reloader.snapshots()[0]
        .health_check
        .as_ref()
        .unwrap()
        .consecutive_successes;
    assert!(
        successes_after_recovery >= successes_before_open + 2,
        "expected >= 2 fresh active successes after circuit open (before={successes_before_open}, after={successes_after_recovery})"
    );

    runtime.shutdown().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn active_health_check_hot_reload_cancels_old_generation_and_prunes_stale_metrics() {
    let dir = TempDir::new().unwrap();
    let probe_cancel = CancellationToken::new();
    let v1_hits = Arc::new(AtomicUsize::new(0));
    let v2_hits = Arc::new(AtomicUsize::new(0));
    let v1_ok = Arc::new(AtomicBool::new(false));
    let v2_ok = Arc::new(AtomicBool::new(true));

    let probe_v1_addr =
        spawn_http_probe_target(v1_ok.clone(), v1_hits.clone(), probe_cancel.clone()).await;
    let probe_v2_addr =
        spawn_http_probe_target(v2_ok.clone(), v2_hits.clone(), probe_cancel.clone()).await;
    let (srv, srv_addr) = start_proxy_server(ServerProtocol::Http1, None).await;

    let upstreams_path = dir.path().join("upstreams.toml");
    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[routing.health_check]
enabled = true
mode = "http_get"
url = "http://{probe_v1_addr}/v1"
expected_status = [204]
interval = "40ms"
unhealthy_interval = "40ms"
timeout = "1s"
unhealthy_threshold = 2
check_on_startup = true

[[upstreams]]
name = "u-v1"
address = "{srv_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();

    let main_toml = r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = false

[admin]
enabled = true
listen = "127.0.0.1:0"
metrics = true

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"
"#;

    let resolved = ClientConfig::parse_and_resolve(main_toml, dir.path()).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();
    let admin_addr = runtime.admin_addr.expect("admin addr");

    // Wait until u-v1 is marked unhealthy (gauge == 0).
    wait_until(
        Duration::from_secs(3),
        "u-v1 to be marked unhealthy by v1 probe",
        || !runtime.reloader.snapshots()[0].healthy && v1_hits.load(Ordering::Relaxed) >= 2,
    )
    .await;
    let (code, prom_v1) = http_request(admin_addr, "GET", "/metrics", None).await;
    assert_eq!(code, 200);
    assert!(prom_v1.contains("http_connect_upstream_health{upstream=\"u-v1\"} 0"));

    // Hot reload to u-v2 pointing at probe_v2_addr.
    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[routing.health_check]
enabled = true
mode = "http_get"
url = "http://{probe_v2_addr}/v2"
expected_status = [204]
interval = "40ms"
timeout = "1s"
check_on_startup = true

[[upstreams]]
name = "u-v2"
address = "{srv_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();
    let st = runtime.reloader.reload("api").await.unwrap();
    assert_eq!(st.version, 2);

    // Wait for v2 probes to fire, then confirm v1 stopped completely AND stale u-v1 gauge was pruned!
    wait_until(
        Duration::from_secs(3),
        "v2 health check probes to fire after hot reload",
        || v2_hits.load(Ordering::Relaxed) >= 2,
    )
    .await;
    let v1_after_reload = v1_hits.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        v1_hits.load(Ordering::Relaxed),
        v1_after_reload,
        "old generation v1 health check tasks leaked after hot reload!"
    );

    let (code, prom_v2) = http_request(admin_addr, "GET", "/metrics", None).await;
    assert_eq!(code, 200);
    assert!(prom_v2.contains("http_connect_upstream_health{upstream=\"u-v2\"} 1"));
    assert!(
        !prom_v2.contains("http_connect_upstream_health{upstream=\"u-v1\"}"),
        "stale u-v1 health gauge was not pruned after hot reload:\n{prom_v2}"
    );

    probe_cancel.cancel();
    runtime.shutdown().await;
    srv.shutdown().await;
}
