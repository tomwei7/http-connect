# `http-connect`

Linux-only transparent TCP proxy (`hc-client`) and full-protocol HTTP CONNECT proxy server (`hc-server`) written in Rust.

## Features

### `hc-client` (Linux Transparent Proxy Client)
- **Linux Transparent Interception**:
  - `REDIRECT` (`SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST`, IPv4/IPv6/dual-stack)
  - `TPROXY` (`IP_TRANSPARENT` / `IPV6_TRANSPARENT`)
  - Built-in self-loop detection & outbound `SO_MARK` (`fwmark`) on both TCP and QUIC UDP sockets
- **Optional Automatic `iptables` Management** (`[iptables].enabled` / `--auto-iptables`):
  - Automatically intercepts inbound `PREROUTING` TCP traffic whose destination is **not** the current host (`-m addrtype --dst-type LOCAL -j RETURN`)
  - Supports both `REDIRECT` (`nat`) and `TPROXY` (`mangle` + `ip rule` / `ip route`)
  - Supports `dry_run` preview and automatic rule cleanup on graceful exit
- **Optional Protocol Sniffing**: TLS ClientHello SNI and HTTP/1.x `Host` extraction with timeout fallback and zero byte loss
- **Rich HTTP CONNECT Upstream Protocols**:
  - `http1` (cleartext HTTP/1.x), `https1` (TLS + HTTP/1.x)
  - `http2` (TLS ALPN `h2`), `h2c` (cleartext HTTP/2) — with multiplexed connection pool, PING keepalive, and auto-reconnect
  - `http3` (QUIC / TLS 1.3 ALPN `h3`) — with `SO_MARK` UDP socket, multiplexed QUIC pool, and auto-reconnect
  - `auto` (TLS ALPN `["h2", "http/1.1"]` negotiation)
- **TLS & Auth**: Basic Auth (`Proxy-Authorization`), custom `CONNECT` headers, custom CA, mTLS client certificates, SNI override, optional `insecure_skip_verify`
- **Multi-Upstream Scheduling & Active Health Checks**: `failover`, `round_robin`, `least_conn`, `weighted`, passive circuit breaker, connect-phase retry, and optional active periodic probing (`handshake`, `connect`, `http_get` with configurable URL defaulting to Google's `generate_204`) with per-upstream overrides and hot-reload lifecycle management
- **External `upstreams_file` Hot Reload**:
  - Dynamically reload upstreams via file watcher (`notify`), optional periodic check (`[reload].check_interval`), `SIGHUP`, or `POST /api/reload` when `upstreams_file` is configured
  - Optional `[reload.pre_check_hook]` command executed (with timeout) before checking/reloading `upstreams_file`, aborting and preserving active upstreams on hook failure
  - Inline `[[upstreams]]` in the main config are static and explicitly disallow reload

### `hc-server` (HTTP CONNECT Proxy Server)
- **Protocols**: `http1`, `h2c`, `https` (ALPN `h2` + `http/1.1` on the same TCP port), `http2`, and `http3` (QUIC UDP, shareable port number with TCP)
- **Security**: Multi-user `Proxy-Authorization: Basic` (`407`), optional mTLS client CA verification, and target ACL (`deny_private_ips`, allow/deny ports, CIDRs, and wildcard domains returning `403`)

### Shared Observability (`hc-client` & `hc-server`)
- **Embedded Web Dashboard** (`GET /`): zero external CDN dependencies, real-time SSE throughput graph, live active connections table with one-click Disconnect, upstream health/pool view, recent audit log viewer, and Reload Upstreams control
- **Prometheus Metrics** (`GET /metrics`): OpenMetrics exposition covering active/total connections, TX/RX bytes, duration/handshake histograms, upstream health, H2/H3 pool connections & streams, sniffing, reload counts, and audit counters
- **Structured JSONL Audit Log**: asynchronous bounded writer, size-based rotation, `SIGHUP` reopen (`logrotate` friendly), strict credential redaction

## Quick Start

### Build
```bash
cargo build --release
# Produces target/release/hc-client and target/release/hc-server
```

### Run `hc-server`
```bash
# Using a config file
./target/release/hc-server -c examples/server.toml

# Quick-start plain HTTP/1.1 server with Basic Auth
./target/release/hc-server --listen 0.0.0.0:8080 --protocol http1 --auth alice:secret
```

### Run `hc-client`
```bash
# Using main config + hot-reloadable external upstreams.toml
./target/release/hc-client -c examples/client.toml

# Dry-run automatic iptables rules
./target/release/hc-client -c examples/client.toml --auto-iptables --iptables-dry-run

# Quick-start CLI mode (inline upstream, no hot reload)
./target/release/hc-client \
  --mode tproxy \
  --listen 0.0.0.0:12345 \
  --upstream h3://proxy.example.com:8443 \
  --proxy-auth alice:secret \
  --fwmark 0x1 \
  --sniff
```

### Hot Reload External Upstreams
```bash
# Trigger via SIGHUP
kill -HUP $(pidof hc-client)

# Or trigger via HTTP API
curl -X POST http://127.0.0.1:9090/api/reload
```

### Testing
```bash
cargo test
```
