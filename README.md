# `http-connect`

Linux transparent TCP and HTTP forward proxy (`hc-client`) and full-protocol HTTP CONNECT proxy server (`hc-server`) written in Rust.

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

### Run the release images

Releases that include a **Container images** section provide `ghcr.io/tomwei7/hc-client`
and `ghcr.io/tomwei7/hc-server` for Linux amd64 and arm64. Copy the pull commands from
that section to pin the exact image digests. For the commands below, set `VERSION` to
the image tag from the release (omit the leading `v` and replace any `+` with `_`).

Both images run as UID/GID `65532:65532`. Mount each role's configuration directory
read-only at `/etc/http-connect`. For the server, put `server.toml` and its TLS files in
`./server-config`. Give the container user read access to the key and configure your
own credentials. The HTTPS and HTTP/3 listeners in `examples/server.toml` use the same
port number over TCP and UDP:

```bash
docker run --rm --name hc-server \
  -v "$PWD/server-config:/etc/http-connect:ro" \
  -p 8443:8443/tcp -p 8443:8443/udp "ghcr.io/tomwei7/hc-server:${VERSION}"
```

For a host application's HTTP proxy, put `client.toml` and `upstreams.toml` in
`./client-config`. Use the HTTP inbound shown below with `listen = "0.0.0.0:3128"`.
Configure an upstream reachable from the container. Mount the directory so upstream
file replacements remain visible to hot reload.

```bash
docker run --rm --name hc-client \
  -v "$PWD/client-config:/etc/http-connect:ro" \
  -p 127.0.0.1:3128:3128/tcp "ghcr.io/tomwei7/hc-client:${VERSION}"
```

The example files enable file auditing. To use it, set an absolute `audit.path` such as
`/var/log/http-connect/audit.jsonl` and mount its parent directory writable by UID 65532 (for example,
`-v "$PWD/logs:/var/log/http-connect"`). For DNS, publish both UDP and TCP on the
configured port and set `dns.allow_clients` for a non-loopback listener.

On a Linux gateway, the client image includes `iptables`, `ip6tables`, and `ip`.
To manage host PREROUTING rules with the transparent inbound, run in the host network
namespace with `--network host --user 0:0 --cap-add NET_ADMIN` and configure the gateway's
ingress interfaces and kernel routing support. The HTTP and DNS examples use unprivileged
ports and ordinary outbound sockets.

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

### Use an HTTP forward proxy

Start a loopback listener using your existing upstream configuration:

```bash
./target/release/hc-client --mode http --listen 127.0.0.1:3128 --upstreams-file /path/to/upstreams.toml
curl -x http://127.0.0.1:3128 http://example.com/
curl -x http://127.0.0.1:3128 https://example.com/
```

Applications can set both `http_proxy` and `https_proxy` to `http://127.0.0.1:3128`.
The client accepts absolute-form HTTP requests and HTTPS CONNECT tunnels. Configure
upstream credentials, transport protocol and certificates in the upstreams file.
The listener accepts requests without inbound authentication. Anyone who can reach it
can use the configured upstream credentials to proxy traffic.
Upstream authentication failures return HTTP 502 to the application.

To use the same listener in a client configuration:

```toml
upstreams_file = "./upstreams.toml"

[[inbounds]]
name = "local-http"
mode = "http"
listen = "127.0.0.1:3128"
```

To serve a trusted LAN, set `listen` (or `--listen`) to the host's LAN address and
restrict access to the intended clients with your firewall. For Docker bridge networking,
set `listen = "0.0.0.0:3128"` inside the container and publish the port with
`-p 127.0.0.1:3128:3128/tcp` for host applications. Containers on the same Docker
network can also reach the proxy directly, so use a network shared only with trusted services.

HTTP inbounds use the destination in each request. They can coexist with transparent
listeners and work without firewall rules or sniffing. Use CONNECT for upgraded protocols;
the ordinary HTTP forwarding path supports streamed bodies and drops trailers.
An origin idle timeout before response headers returns 504. A timeout during a streamed
response interrupts the download. TCP resets release the upstream immediately. A TCP
FIN alone leaves the response readable, so a silent origin can keep that request alive
until the configured relay idle timeout.

### Forward DNS over a CONNECT proxy

Add a `[dns]` section to the client configuration to serve DNS on **UDP and TCP at the same address**. This minimal configuration runs DNS on its own. You can also add the section alongside existing `[[inbounds]]` listeners.

```toml
upstreams_file = "./upstreams.toml"

[dns]
listen = "127.0.0.1:1053"
resolver = "https://dns.example.net/dns-query"
timeout = "5s"
max_inflight = 128
```

Replace the example URL with your resolver. Use `https://host/path` for DNS over HTTPS (HTTP/2 POST) or `tcp://host:53` for a TCP resolver reachable from the proxy. Both use the configured CONNECT proxy, its credentials and routing policy. The proxy's destination ACL must permit the resolver's address and port. For an absolute resolver name such as `dns.example.net.`, the CONNECT target keeps the trailing dot and TLS uses `dns.example.net` for certificate verification. For DoH, the client verifies the resolver's TLS certificate inside the tunnel. Set `dns.ca_cert` for a private CA. With DNS/TCP, the proxy-to-resolver leg is plaintext.

```sh
hc-client --config client.toml
# From another terminal
dig @127.0.0.1 -p 1053 example.org A
dig @127.0.0.1 -p 1053 example.org AAAA +tcp
```

- The default listen address is `127.0.0.1:1053`. To serve a LAN, bind its address and set `allow_clients = ["192.168.20.0/24"]` to the intended source networks. Both transports enforce the list.
- UDP replies respect the client's EDNS size (512 bytes without EDNS, up to 1232 with EDNS). When a delegation and its glue records do not fit, the reply sets the truncation flag and preserves a matching EDNS Cookie. Clients can retry over TCP on the same port to retrieve the full answer.
- Each standard, single-question query shares one deadline across proxy selection, pool wait and resolver I/O. When several proxies are eligible, a slow connection attempt leaves time for the next proxy. Exhausted capacity and transport failures yield `SERVFAIL`. Resolver replies, including `NXDOMAIN`, retain their DNS semantics.
- Reloading the external upstreams file switches new queries to the new proxies and lets current queries finish. Restart the client after changing `[dns]`. Query metrics are available at the existing admin `/metrics` endpoint.
- To use an OS nameserver that expects port 53, listen on an available local port 53 or point the existing DNS service at port 1053. If the OS resolves names through this listener, configure the CONNECT proxy address as an IP with the appropriate proxy `tls.sni`, or supply a static host mapping for that proxy.

### Audit DNS queries and HTTP proxy requests

Enable either event type in the client configuration. Both default to off. The dashboard retains recent events in memory. Set `audit.enabled` and `audit.path` to also write them to the rotating JSONL file.

```toml
[audit]
enabled = true
path = "./logs/client-audit.jsonl"

[audit.dns]
enabled = true
include_answer_ips = false

[audit.http]
enabled = true
include_path = false
```

- Each identifiable DNS question produces one `dns_query` event, including queries that share a resolver connection. The event includes the client, name, type, inbound transport, resolver, selected upstream (the last proxy attempted on connection failure), response code, answer count and truncation flag. The `reason` distinguishes a local timeout from a resolver returning SERVFAIL. A delivery value of `sent` means the local socket accepted the reply. Enabling `include_answer_ips` adds up to eight A/AAAA addresses from the final Answer section, with `answer_ips_omitted` indicating further addresses.
- Each parsed HTTP proxy request produces one `http_request` event. The method, target, final status code, status source (`origin` or `proxy`) and time to the response headers describe the request. CONNECT records the tunnel handshake. Use the opaque string `request_id`, unique across restarts, to find the associated connection event for the byte counts, lifetime and transfer outcome. A request cancelled before headers has no status code. Enabling `include_path` logs the path of a validated HTTP target. Query strings, headers and payloads are excluded.
- Filter the dashboard by event type or request `/api/audit/recent?event=dns_query&limit=50` on the admin listener. The filter applies before the limit. The metrics `http_connect_audit_dropped_total` and `http_connect_audit_write_errors_total` report queue drops and failed file writes separately. `http_connect_audit_rotation_errors_total` counts failed rotation attempts. The writer keeps appending to the open file and retries on subsequent events.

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

# Run CI, create v0.0.2 on the current commit, and push the tag to publish
make release-tag VERSION=0.0.2

# Local draft release flow: verify CI, package current host arch, and create a draft
# GitHub Release (or update a matching draft) via gh without pushing a tag
make release VERSION=0.0.2

# Preview tag / gh mutation commands without pushing or calling gh create/upload
# A dry run still performs the CI and packaging steps for the selected command
DRY_RUN=1 make release-tag VERSION=0.0.2
DRY_RUN=1 make release VERSION=0.0.2
```

Git tags of the form `v<SemVer>` supply the release version. Pushing a tag directly,
such as `v0.0.2-rc.1`, triggers the same workflow. Cargo package publishing is disabled.
The version used for a release must fit in the 128-character OCI tag limit.
`make release` updates assets only in a draft for the current commit. When the tag
is pushed, the workflow publishes the matching draft with the verified archives,
checksums, and image digests.

`make build`, `make build-release`, and `make package` use an explicit `VERSION`, or
the single release tag at `HEAD`. If several release tags point to that commit, pass
`VERSION` to select one. An untagged checkout produces `0.0.0-dev+g<short-commit>`.
To start a new release on an untagged commit, supply `VERSION` explicitly.
With `SKIP_BUILD=1`, packaging reuses binaries only if both can run on the build host
and report the selected version. Otherwise it runs Cargo with that version.
For direct Cargo builds, use `HC_VERSION=0.0.2 cargo build --release --locked` to set
the CLI version. A plain Cargo build reports `0.0.0-dev`.

GitHub Actions workflows:
- `.github/workflows/ci.yml`: runs `make fmt-check`, `make lint`, `make test`, and `make build-release` (`--locked`) on pushes and pull requests to `main`.
- `.github/workflows/release.yml`:
  - On version tag pushes, it validates the triggering tag, injects its version into both binaries, runs `make ci`, and packages the two static musl targets. It builds the client and server images from those archives, compares the binaries byte for byte, checks their CLI versions and OCI labels on both architectures, and tests a CONNECT tunnel before pushing the two indexes to GHCR. GitHub Release notes contain the digest-pinned pull commands alongside the existing tarballs and `SHA256SUMS`.
  - Image tags use the exact release version, including prerelease suffixes. SemVer build metadata uses `_` in place of `+` in OCI tags. The publish job uses the repository's `GITHUB_TOKEN` with `packages: write`. On first publication, check the GHCR package visibility and grant read access to the intended users.
  - Manual `workflow_dispatch` uses the supplied version or `0.0.0-dev+g<short-commit>`. It runs the same build and smoke tests and uploads the tarballs and both OCI image archives as Actions artifacts. Registry and GitHub Release publication are gated on a tag push.
