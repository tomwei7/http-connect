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

    // 1. Self-contained HAProxy-style Dashboard HTML is served at `/` with no external CSS route
    let (code, html) = http_request(admin_addr, "GET", "/", None).await;
    assert_eq!(code, 200);
    assert!(html.contains("http-connect Dashboard"));
    assert!(html.contains("FRONTENDS / LISTENERS"));
    assert!(html.contains("BACKEND: upstreams"));
    assert!(!html.contains("/assets/pico.min.css"));

    let (code, _) = http_request(admin_addr, "GET", "/assets/pico.min.css", None).await;
    assert_eq!(code, 404);

    // 2. Protected `/api/overview` rejects missing token and accepts valid Bearer token
    let (code, _) = http_request(admin_addr, "GET", "/api/overview", None).await;
    assert_eq!(code, 401);

    let (code, ov_body) =
        http_request(admin_addr, "GET", "/api/overview", Some("admin-tok-123")).await;
    assert_eq!(code, 200);
    let ov: serde_json::Value = serde_json::from_str(&ov_body).unwrap();
    assert_eq!(ov["role"], "hc-client");
    assert_eq!(ov["routing_strategy"], "failover");
    assert_eq!(ov["max_active_connections"], 0);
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

    let (code, up_body) =
        http_request(admin_addr, "GET", "/api/upstreams", Some("admin-tok-123")).await;
    assert_eq!(code, 200);
    let ups: serde_json::Value = serde_json::from_str(&up_body).unwrap();
    assert_eq!(ups[0]["name"], "upstream-v1");
    assert!(ups[0]["max_active_connections"].as_u64().unwrap() >= 1);
    assert!(ups[0]["status_duration_secs"].is_u64());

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

    // 6. Verify traffic now flows through `upstream-v2` and overview reflects new strategy & peak conns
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

    let (code, ov2_body) =
        http_request(admin_addr, "GET", "/api/overview", Some("admin-tok-123")).await;
    assert_eq!(code, 200);
    let ov2: serde_json::Value = serde_json::from_str(&ov2_body).unwrap();
    assert_eq!(ov2["routing_strategy"], "round_robin");
    assert!(ov2["max_active_connections"].as_u64().unwrap() >= 1);
    assert!(ov2["backend_max_active_connections"].as_u64().unwrap() >= 1);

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
    assert!(runtime.reloader.reload("sighup").await.is_err());

    runtime.shutdown().await;
    srv1.shutdown().await;
}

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

#[tokio::test]
async fn pre_check_hook_periodic_check_and_manual_reload() {
    let dir = TempDir::new().unwrap();
    let (srv1, srv1_addr) = start_h1_server().await;
    let (srv2, srv2_addr) = start_h1_server().await;
    let (srv3, srv3_addr) = start_h1_server().await;

    let upstreams_path = dir.path().join("upstreams.toml");
    let v2_staged = dir.path().join("staged_v2.toml");
    let v2_done = dir.path().join("v2_applied");
    let v3_staged = dir.path().join("staged_v3.toml");
    let hook_log = dir.path().join("hook.log");
    let hook_script = dir.path().join("sync.sh");

    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-v1"
address = "{srv1_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();
    std::fs::write(
        &v2_staged,
        format!(
            r#"
[[upstreams]]
name = "upstream-v2"
address = "{srv2_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();
    std::fs::write(
        &v3_staged,
        format!(
            r#"
[[upstreams]]
name = "upstream-v3"
address = "{srv3_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();

    // Hook records trigger + custom env, copies staged_v2 once on periodic_check and staged_v3 on api.
    std::fs::write(
        &hook_script,
        format!(
            r#"#!/bin/sh
set -eu
echo "${{HC_RELOAD_TRIGGER}}:${{CUSTOM_TAG:-}}" >> "{log}"
if [ "$HC_RELOAD_TRIGGER" = "periodic_check" ] && [ ! -f "{done}" ]; then
  cp "{v2}" "$HC_UPSTREAMS_FILE"
  touch "{done}"
elif [ "$HC_RELOAD_TRIGGER" = "api" ]; then
  cp "{v3}" "$HC_UPSTREAMS_FILE"
fi
"#,
            log = hook_log.display(),
            done = v2_done.display(),
            v2 = v2_staged.display(),
            v3 = v3_staged.display(),
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let main_toml = format!(
        r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = true
debounce = "40ms"
check_interval = "150ms"

[reload.pre_check_hook]
command = "{}"
args = []
timeout = "5s"
env = {{ CUSTOM_TAG = "ok" }}

[admin]
enabled = true
listen = "127.0.0.1:0"

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"
"#,
        hook_script.display()
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, dir.path()).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();
    let admin_addr = runtime.admin_addr.expect("admin addr");

    // 1. Startup must NOT execute pre_check_hook.
    assert!(!hook_log.exists());
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-v1");
    assert_eq!(runtime.reloader.status().version, 1);

    // 2. Wait for periodic_check to run pre_check_hook and reload to v2.
    wait_until(
        Duration::from_secs(3),
        "periodic_check hook to reload upstream-v2",
        || runtime.reloader.snapshots()[0].name == "upstream-v2",
    )
    .await;
    assert_eq!(runtime.reloader.status().version, 2);
    assert_eq!(
        runtime.reloader.status().last_trigger.as_deref(),
        Some("periodic_check")
    );

    // 3. Wait for several additional check_interval ticks: hook runs again, file content is unchanged,
    // so version must remain 2 (no duplicate reload and no file_watch self-trigger loop).
    wait_until(
        Duration::from_secs(3),
        "periodic_check hook to run at least 3 times",
        || {
            std::fs::read_to_string(&hook_log)
                .map(|t| t.lines().filter(|l| *l == "periodic_check:ok").count() >= 3)
                .unwrap_or(false)
        },
    )
    .await;
    assert_eq!(runtime.reloader.status().version, 2);
    let log_text = std::fs::read_to_string(&hook_log).unwrap();
    assert!(
        !log_text.contains("file_watch"),
        "hook write during periodic_check should not re-trigger file_watch hook: {log_text}"
    );

    // 4. Trigger POST /api/reload -> hook runs with HC_RELOAD_TRIGGER=api and updates to v3.
    let (code, body) = http_request(admin_addr, "POST", "/api/reload", None).await;
    assert_eq!(code, 200, "body={body}");
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-v3");
    assert_eq!(runtime.reloader.status().version, 3);
    let log_text = std::fs::read_to_string(&hook_log).unwrap();
    assert!(log_text.lines().any(|l| l == "api:ok"));

    runtime.shutdown().await;
    srv1.shutdown().await;
    srv2.shutdown().await;
    srv3.shutdown().await;
}

#[tokio::test]
async fn pre_check_hook_notify_only_without_check_interval() {
    let dir = TempDir::new().unwrap();
    let (srv1, srv1_addr) = start_h1_server().await;
    let (srv2, srv2_addr) = start_h1_server().await;

    let upstreams_path = dir.path().join("upstreams.toml");
    let hook_log = dir.path().join("watch_hook.log");

    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-v1"
address = "{srv1_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();

    // Hook rewrites `upstream-raw` -> `upstream-processed` in-place to verify both hook execution
    // before load and absence of an infinite notify self-trigger loop.
    let hook_cmd = format!(
        r#"echo "$HC_RELOAD_TRIGGER" >> "{log}"; sed -i 's/upstream-raw/upstream-processed/g' "$HC_UPSTREAMS_FILE""#,
        log = hook_log.display()
    );

    let main_toml = format!(
        r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = true
debounce = "50ms"

[reload.pre_check_hook]
command = '''{hook_cmd}'''
timeout = "5s"

[admin]
enabled = false

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"
"#
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, dir.path()).unwrap();
    assert!(resolved.main.reload.check_interval.is_none());
    let runtime = ClientRuntime::start(resolved).await.unwrap();

    // Watcher is armed synchronously during ClientRuntime::start; startup must not invoke hook.
    assert!(!hook_log.exists());

    // Modify upstreams_file externally.
    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-raw"
address = "{srv2_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();

    wait_until(
        Duration::from_secs(3),
        "notify + pre_check_hook to load upstream-processed",
        || runtime.reloader.snapshots()[0].name == "upstream-processed",
    )
    .await;

    // Ensure the hook's in-place edit does not trigger an infinite loop.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(runtime.reloader.status().version, 2);
    let log_text = std::fs::read_to_string(&hook_log).unwrap();
    let runs: Vec<&str> = log_text.lines().collect();
    assert_eq!(runs, vec!["file_watch"]);

    runtime.shutdown().await;
    srv1.shutdown().await;
    srv2.shutdown().await;
}

#[tokio::test]
async fn pre_check_hook_file_watch_failure_and_invalid_toml_do_not_spin_loop() {
    let dir = TempDir::new().unwrap();
    let (srv1, srv1_addr) = start_h1_server().await;

    let upstreams_path = dir.path().join("upstreams.toml");
    let hook_log = dir.path().join("spin_check.log");
    let mode_file = dir.path().join("mode");
    let hook_script = dir.path().join("mutating_hook.sh");

    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-v1"
address = "{srv1_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();
    std::fs::write(&mode_file, "fail_after_write").unwrap();

    // Case A: hook modifies upstreams_file then exits non-zero.
    // Case B: hook writes invalid TOML to upstreams_file then exits 0.
    std::fs::write(
        &hook_script,
        format!(
            r##"#!/bin/sh
set -eu
mode=$(cat "{mode}")
echo "$mode" >> "{log}"
if [ "$mode" = "fail_after_write" ]; then
  echo "# mutated before fail" >> "$HC_UPSTREAMS_FILE"
  echo "hook failed after mutating file" >&2
  exit 1
elif [ "$mode" = "write_invalid_toml" ]; then
  echo "not valid = [ toml" > "$HC_UPSTREAMS_FILE"
  exit 0
fi
"##,
            mode = mode_file.display(),
            log = hook_log.display(),
        ),
    )
    .unwrap();

    let main_toml = format!(
        r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = true
debounce = "40ms"

[reload.pre_check_hook]
command = "/bin/sh"
args = ["{}"]
timeout = "5s"

[admin]
enabled = false

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"
"#,
        hook_script.display()
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, dir.path()).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();

    // Trigger A: external edit -> hook mutates file and exits 1 -> must NOT spin-loop!
    std::fs::write(&upstreams_path, "# trigger A\n").unwrap();
    wait_until(
        Duration::from_secs(3),
        "hook run for fail_after_write",
        || {
            std::fs::read_to_string(&hook_log)
                .map(|t| t.lines().any(|l| l == "fail_after_write"))
                .unwrap_or(false)
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(260)).await;
    let log_a = std::fs::read_to_string(&hook_log).unwrap();
    assert_eq!(
        log_a.lines().filter(|l| *l == "fail_after_write").count(),
        1,
        "file_watch must not spin-loop when hook mutates file and fails: {log_a}"
    );
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-v1");

    // Trigger B: external edit -> hook writes invalid TOML and exits 0 -> must NOT spin-loop!
    std::fs::write(&mode_file, "write_invalid_toml").unwrap();
    std::fs::write(&upstreams_path, "# trigger B\n").unwrap();
    wait_until(
        Duration::from_secs(3),
        "hook run for write_invalid_toml",
        || {
            std::fs::read_to_string(&hook_log)
                .map(|t| t.lines().any(|l| l == "write_invalid_toml"))
                .unwrap_or(false)
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(260)).await;
    let log_b = std::fs::read_to_string(&hook_log).unwrap();
    assert_eq!(
        log_b.lines().filter(|l| *l == "write_invalid_toml").count(),
        1,
        "file_watch must not spin-loop when hook writes invalid TOML: {log_b}"
    );
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-v1");

    runtime.shutdown().await;
    srv1.shutdown().await;
}

#[tokio::test]
async fn pre_check_hook_failure_timeout_and_secret_redaction() {
    let dir = TempDir::new().unwrap();
    let (srv1, srv1_addr) = start_h1_server().await;
    let (srv2, srv2_addr) = start_h1_server().await;

    let upstreams_path = dir.path().join("upstreams.toml");
    let audit_path = dir.path().join("audit.jsonl");
    let mode_file = dir.path().join("hook_mode");
    let hook_script = dir.path().join("hook.sh");

    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-v1"
address = "{srv1_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();
    std::fs::write(&mode_file, "fail").unwrap();

    std::fs::write(
        &hook_script,
        format!(
            r#"#!/bin/sh
mode=$(cat "{mode}")
if [ "$mode" = "fail" ]; then
  echo "TOP_SECRET_STDOUT_TOKEN_DO_NOT_LEAK"
  echo "remote sync failed: 503" >&2
  exit 42
elif [ "$mode" = "timeout" ]; then
  sleep 10
fi
exit 0
"#,
            mode = mode_file.display()
        ),
    )
    .unwrap();

    // Put a synthetic secret inside shell command to verify raw command is NEVER echoed into
    // ReloadStatus / HTTP 500 / audit.jsonl.
    let main_toml = format!(
        r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = false

[reload.pre_check_hook]
command = 'SECRET_CMD_TOKEN=super-secret-cmd-token /bin/sh "{}"'
timeout = "350ms"

[admin]
enabled = true
listen = "127.0.0.1:0"

[audit]
enabled = true
path = "{}"

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"
"#,
        hook_script.display(),
        audit_path.display()
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, dir.path()).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();
    let admin_addr = runtime.admin_addr.expect("admin addr");

    // Write valid v2 to disk — because hook fails, reload MUST abort and keep v1 active!
    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-v2"
address = "{srv2_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();

    // 1. Non-zero exit aborts reload via API, preserves upstream-v1, and does NOT leak command/stdout.
    let (code, body) = http_request(admin_addr, "POST", "/api/reload", None).await;
    assert_eq!(code, 500, "body={body}");
    assert!(body.contains("exit code 42"), "body={body}");
    assert!(body.contains("remote sync failed: 503"), "body={body}");
    assert!(!body.contains("super-secret-cmd-token"), "body={body}");
    assert!(
        !body.contains("TOP_SECRET_STDOUT_TOKEN_DO_NOT_LEAK"),
        "body={body}"
    );
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-v1");
    assert_eq!(runtime.reloader.status().version, 1);

    // 2. Timeout aborts check_and_reload promptly and preserves upstream-v1.
    std::fs::write(&mode_file, "timeout").unwrap();
    let t0 = tokio::time::Instant::now();
    let err = runtime
        .reloader
        .check_and_reload("periodic_check", None)
        .await
        .unwrap_err();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "hook timeout took too long: {:?}",
        t0.elapsed()
    );
    assert!(err.to_string().contains("timed out"), "err={err}");
    assert!(!err.to_string().contains("super-secret-cmd-token"));
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-v1");
    assert_eq!(runtime.reloader.status().version, 1);

    // 3. Once hook succeeds, check_and_reload loads v2 and clears last_error.
    std::fs::write(&mode_file, "ok").unwrap();
    let status = runtime
        .reloader
        .check_and_reload("periodic_check", None)
        .await
        .unwrap()
        .expect("should reload v2");
    assert_eq!(status.version, 2);
    assert!(status.last_error.is_none());
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-v2");

    // 4. Subsequent check_and_reload with unchanged file returns Ok(None) and keeps version 2.
    let unchanged = runtime
        .reloader
        .check_and_reload("periodic_check", None)
        .await
        .unwrap();
    assert!(unchanged.is_none());
    assert_eq!(runtime.reloader.status().version, 2);

    // 5. Verify audit log recorded failure + reload with trigger and NO leaked secrets.
    wait_until(
        Duration::from_secs(2),
        "audit.jsonl to contain reload events",
        || {
            std::fs::read_to_string(&audit_path)
                .map(|t| t.contains("upstreams_reload_failed") && t.contains("upstreams_reloaded"))
                .unwrap_or(false)
        },
    )
    .await;
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit_text.contains("trigger=api"));
    assert!(audit_text.contains("trigger=periodic_check"));
    assert!(!audit_text.contains("super-secret-cmd-token"));
    assert!(!audit_text.contains("TOP_SECRET_STDOUT_TOKEN_DO_NOT_LEAK"));

    runtime.shutdown().await;
    srv1.shutdown().await;
    srv2.shutdown().await;
}

#[tokio::test]
async fn pre_check_hook_large_output_working_dir_and_absolute_upstreams_env() {
    let dir = TempDir::new().unwrap();
    let (srv1, srv1_addr) = start_h1_server().await;
    let (srv2, srv2_addr) = start_h1_server().await;

    let hooks_dir = dir.path().join("nested/hooks");
    std::fs::create_dir_all(&hooks_dir).unwrap();
    let upstreams_path = dir.path().join("upstreams.toml");
    let v2_in_hooks = hooks_dir.join("v2.toml");

    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-v1"
address = "{srv1_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();
    std::fs::write(
        &v2_in_hooks,
        format!(
            r#"
[[upstreams]]
name = "upstream-v2"
address = "{srv2_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();

    // Emit >256 KiB on BOTH stdout and stderr (well past OS 64 KiB pipe buffer) to verify
    // concurrent bounded draining without deadlock, verify HC_UPSTREAMS_FILE is absolute even when
    // working_dir is a subdirectory, and verify custom env cannot shadow HC_RELOAD_TRIGGER.
    let hook_cmd = r#"
set -eu
case "$HC_UPSTREAMS_FILE" in
  /*) ;;
  *) echo "HC_UPSTREAMS_FILE is not absolute: $HC_UPSTREAMS_FILE" >&2; exit 2 ;;
esac
if [ "$HC_RELOAD_TRIGGER" != "api" ]; then
  echo "unexpected HC_RELOAD_TRIGGER=$HC_RELOAD_TRIGGER" >&2
  exit 3
fi
dd if=/dev/zero bs=4096 count=70 2>/dev/null | tr '\0' 'A'
dd if=/dev/zero bs=4096 count=70 2>/dev/null | tr '\0' 'B' >&2
cp ./v2.toml "$HC_UPSTREAMS_FILE"
"#;

    let main_toml = format!(
        r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = false

[reload.pre_check_hook]
command = '''{hook_cmd}'''
working_dir = "nested/hooks"
timeout = "10s"
env = {{ HC_RELOAD_TRIGGER = "spoofed", HC_UPSTREAMS_FILE = "relative/wrong.toml" }}

[admin]
enabled = false

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"
"#
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, dir.path()).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();

    let status = runtime.reloader.reload("api").await.unwrap();
    assert_eq!(status.version, 2);
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-v2");

    runtime.shutdown().await;
    srv1.shutdown().await;
    srv2.shutdown().await;
}

#[tokio::test]
async fn pre_check_hook_direct_exec_shell_false_with_spaces_in_path() {
    let dir = TempDir::new().unwrap();
    let (srv1, srv1_addr) = start_h1_server().await;
    let (srv2, srv2_addr) = start_h1_server().await;

    let spaced_dir = dir.path().join("dir with spaces");
    std::fs::create_dir_all(&spaced_dir).unwrap();
    let hook_bin = spaced_dir.join("my hook.sh");
    let upstreams_path = dir.path().join("upstreams.toml");

    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-v1"
address = "{srv1_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();
    std::fs::write(
        &hook_bin,
        format!(
            r#"#!/bin/sh
cat > "$HC_UPSTREAMS_FILE" <<'EOF'
[[upstreams]]
name = "upstream-direct"
address = "{srv2_addr}"
protocol = "http1"
EOF
"#
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let main_toml = format!(
        r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = false

[reload.pre_check_hook]
command = "{}"
shell = false
timeout = "5s"

[admin]
enabled = false

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"
"#,
        hook_bin.display()
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, dir.path()).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();

    let status = runtime.reloader.reload("api").await.unwrap();
    assert_eq!(status.version, 2);
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-direct");

    runtime.shutdown().await;
    srv1.shutdown().await;
    srv2.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn pre_check_hook_shutdown_kills_grandchild_process_group_promptly() {
    let dir = TempDir::new().unwrap();
    let (srv1, srv1_addr) = start_h1_server().await;

    let upstreams_path = dir.path().join("upstreams.toml");
    let pid_file = dir.path().join("grandchild.pid");
    std::fs::write(
        &upstreams_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-v1"
address = "{srv1_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();

    let main_toml = format!(
        r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = false
check_interval = "50ms"

[reload.pre_check_hook]
command = 'sleep 30 & echo $! > "{}" ; wait'
timeout = "30s"

[admin]
enabled = false

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"
"#,
        pid_file.display()
    );

    let resolved = ClientConfig::parse_and_resolve(&main_toml, dir.path()).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();

    // Wait until the periodic hook has spawned its `sleep 30` grandchild.
    wait_until(
        Duration::from_secs(3),
        "grandchild pid file to be written",
        || {
            std::fs::read_to_string(&pid_file)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .is_some()
        },
    )
    .await;
    let grandchild_pid: i32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // Shutdown must cancel the hook and terminate the entire process group promptly.
    let t0 = tokio::time::Instant::now();
    runtime.shutdown().await;
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "shutdown hung waiting for slow hook: {:?}",
        t0.elapsed()
    );

    // Wait briefly for OS to finish reaping the killed grandchild, then verify it's gone.
    wait_until(
        Duration::from_secs(2),
        "grandchild process to exit after SIGKILL",
        || unsafe { libc::kill(grandchild_pid, 0) != 0 },
    )
    .await;

    srv1.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn file_watcher_handles_symlink_atomic_swap() {
    let dir = TempDir::new().unwrap();
    let (srv1, srv1_addr) = start_h1_server().await;
    let (srv2, srv2_addr) = start_h1_server().await;

    let v1_path = dir.path().join("v1.toml");
    let v2_path = dir.path().join("v2.toml");
    let link_path = dir.path().join("upstreams.toml");
    let tmp_link = dir.path().join("upstreams.toml.tmp");

    std::fs::write(
        &v1_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-symlink-v1"
address = "{srv1_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();
    std::fs::write(
        &v2_path,
        format!(
            r#"
[[upstreams]]
name = "upstream-symlink-v2"
address = "{srv2_addr}"
protocol = "http1"
"#
        ),
    )
    .unwrap();
    std::os::unix::fs::symlink(&v1_path, &link_path).unwrap();

    let main_toml = r#"
upstreams_file = "upstreams.toml"

[reload]
watch_file = true
debounce = "40ms"

[admin]
enabled = false

[[inbounds]]
name = "redir"
mode = "redirect"
listen = "127.0.0.1:0"
"#;

    let resolved = ClientConfig::parse_and_resolve(main_toml, dir.path()).unwrap();
    let runtime = ClientRuntime::start(resolved).await.unwrap();
    assert_eq!(runtime.reloader.snapshots()[0].name, "upstream-symlink-v1");

    // Atomically swap symlink `upstreams.toml` -> `v2.toml`.
    std::os::unix::fs::symlink(&v2_path, &tmp_link).unwrap();
    std::fs::rename(&tmp_link, &link_path).unwrap();

    wait_until(
        Duration::from_secs(3),
        "symlink atomic swap to reload upstream-symlink-v2",
        || runtime.reloader.snapshots()[0].name == "upstream-symlink-v2",
    )
    .await;
    assert_eq!(runtime.reloader.status().version, 2);

    runtime.shutdown().await;
    srv1.shutdown().await;
    srv2.shutdown().await;
}

#[tokio::test]
async fn http_request_audit_filters_before_limiting_and_matches_jsonl() {
    let dir = TempDir::new().unwrap();
    let log = dir.path().join("client.jsonl");
    let cfg = format!(
        r#"
[admin]
listen = "127.0.0.1:0"
[audit]
enabled = true
path = "{}"
[audit.http]
enabled = true
include_path = true
[[inbounds]]
name = "proxy"
mode = "http"
listen = "127.0.0.1:0"
[[upstreams]]
name = "offline"
protocol = "http1"
address = "127.0.0.1:1"
"#,
        log.display()
    );
    let client = ClientRuntime::start(ClientConfig::parse_and_resolve(&cfg, dir.path()).unwrap())
        .await
        .unwrap();
    let (status, _) = http_request(
        client.bound_inbounds[0].1,
        "GET",
        "/local?private=1",
        Some("hidden-token"),
    )
    .await;
    assert_eq!(status, 400);
    client.audit.record(http_connect::audit::AuditEvent::new(
        "client",
        "test_marker",
        "ok",
    ));
    let (code, body) = http_request(
        client.admin_addr.unwrap(),
        "GET",
        "/api/audit/recent?event=http_request&limit=1",
        None,
    )
    .await;
    assert_eq!(code, 200);
    let records: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(records.len(), 1);
    let request = &records[0];
    assert_eq!(request["status_code"], 400);
    assert_eq!(request["status_source"], "proxy");
    assert_eq!(request["reason"], "invalid_request");
    assert!(request["request_id"].is_string() && request.get("path").is_none());
    client.shutdown().await;
    let next = ClientRuntime::start(ClientConfig::parse_and_resolve(&cfg, dir.path()).unwrap())
        .await
        .unwrap();
    let (status, _) = http_request(next.bound_inbounds[0].1, "GET", "/local", None).await;
    assert_eq!(status, 400);
    next.shutdown().await;
    let jsonl = std::fs::read_to_string(log).unwrap();
    assert!(!jsonl.contains("hidden-token") && !jsonl.contains("private=1"));
    let saved: Vec<serde_json::Value> = jsonl
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(saved.len(), 3);
    assert_eq!(&saved[0], request);
    assert!(saved[2]["request_id"].is_string());
    assert_ne!(saved[2]["request_id"], saved[0]["request_id"]);
    assert_eq!(saved[1]["event"], "test_marker");
    assert!(saved[1].get("request_id").is_none());
}

#[tokio::test]
async fn hc_server_dashboard_and_overview_fields() {
    let cfg = ServerConfig {
        admin: AdminConfig {
            enabled: true,
            listen: "127.0.0.1:0".parse().unwrap(),
            dashboard: true,
            metrics: true,
            auth_token: None,
        },
        auth: ServerAuthConfig::default(),
        acl: ServerAclConfig::default(),
        listeners: vec![ServerListenerConfig {
            name: "edge (h1)".into(),
            protocol: ServerProtocol::Http1,
            listen: "127.0.0.1:0".parse().unwrap(),
            tls: None,
        }],
        ..ServerConfig::default()
    };
    let rt = ServerRuntime::start(cfg).await.unwrap();
    let admin_addr = rt.admin_addr.expect("server admin addr");
    let bound_listener = rt.bound_listeners[0].2;

    let (code, html) = http_request(admin_addr, "GET", "/", None).await;
    assert_eq!(code, 200);
    assert!(html.contains("http-connect Dashboard"));
    assert!(!html.contains("/assets/pico.min.css"));

    let (code, _) = http_request(admin_addr, "GET", "/assets/pico.min.css", None).await;
    assert_eq!(code, 404);

    let (code, ov_body) = http_request(admin_addr, "GET", "/api/overview", None).await;
    assert_eq!(code, 200);
    let ov: serde_json::Value = serde_json::from_str(&ov_body).unwrap();
    assert_eq!(ov["role"], "hc-server");
    assert!(ov["routing_strategy"].is_null());
    assert!(ov["backend_max_active_connections"].is_null());
    assert!(ov["reload"].is_null());
    assert_eq!(ov["max_active_connections"], 0);
    assert_eq!(
        ov["listeners"],
        serde_json::json!([format!("edge (h1) (http1 @ {bound_listener})")])
    );

    let (code, up_body) = http_request(admin_addr, "GET", "/api/upstreams", None).await;
    assert_eq!(code, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&up_body).unwrap(),
        serde_json::json!([])
    );

    rt.shutdown().await;
}
