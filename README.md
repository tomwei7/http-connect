# `http-connect`

Linux transparent TCP and local HTTP forward proxy (`hc-client`) and full-protocol HTTP CONNECT proxy server (`hc-server`) written in Rust.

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

### Use a local HTTP proxy

Start a loopback listener using your existing upstream configuration:

```bash
./target/release/hc-client --mode http --listen 127.0.0.1:3128 --upstreams-file /path/to/upstreams.toml
curl -x http://127.0.0.1:3128 http://example.com/
curl -x http://127.0.0.1:3128 https://example.com/
```

Applications can set both `http_proxy` and `https_proxy` to `http://127.0.0.1:3128`.
The client accepts absolute-form HTTP requests and HTTPS CONNECT tunnels. Configure
upstream credentials, transport protocol and certificates in the upstreams file.
Only processes with access to this loopback listener should be trusted to use those credentials.
Upstream authentication failures return HTTP 502 to the application.

To use the same listener in a client configuration:

```toml
upstreams_file = "./upstreams.toml"

[[inbounds]]
name = "local-http"
mode = "http"
listen = "127.0.0.1:3128"
```

HTTP inbounds use the destination in each request. They can coexist with transparent
listeners and work without firewall rules or sniffing. Use CONNECT for upgraded protocols;
the ordinary HTTP forwarding path supports streamed bodies and drops trailers.
An origin idle timeout before response headers returns 504. A timeout during a streamed
response interrupts the download. TCP resets release the upstream immediately. A TCP
FIN alone leaves the response readable, so a silent origin can keep that request alive
until the configured relay idle timeout.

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

## Development & Release Automation

A `Makefile` and `scripts/release.sh` are provided for day-to-day checks, benchmarks, local packaging, and releases:

```bash
# Show all available targets and supported variables
make help

# Run formatting, clippy (-D warnings), and all unit + integration tests
make ci

# Build optimized release binaries (thin LTO, debuginfo stripped)
make build-release

# Install hc-client and hc-server (defaults to ~/.local/bin; override with PREFIX=/usr/local)
make install

# Run multi-protocol throughput benchmark or rootless live Dashboard demo
make bench
make demo

# Package release tarball + SHA256 into dist/
make package

# Recommended CI release flow: verify CI & version, create annotated v<version> tag,
# and push it to trigger GitHub Actions multi-arch static musl release
make release-tag

# Local draft release flow: verify CI, package current host arch, and create a draft
# GitHub Release (or upload assets to an existing release) via gh without pushing a tag
make release

# Preview tag / gh mutation commands without pushing or calling gh create/upload
# (still runs `make ci` and builds packages unless SKIP_CI=1 / SKIP_BUILD=1 are also set)
DRY_RUN=1 make release-tag
DRY_RUN=1 make release
```

GitHub Actions workflows:
- `.github/workflows/ci.yml`: runs `make fmt-check`, `make lint`, `make test`, and `make build-release` (`--locked`) on pushes and pull requests to `main`.
- `.github/workflows/release.yml`:
  - On `v*.*.*` tag pushes: verifies the tag matches `Cargo.toml`, runs `make ci`, builds static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` archives (asserting no `PT_INTERP`), verifies checksums, and publishes them with `SHA256SUMS` to GitHub Releases (automatically marking `-` tags as prereleases).
  - On manual `workflow_dispatch`: runs a dry-run multi-arch build and uploads workflow artifacts without creating or modifying GitHub Releases.
