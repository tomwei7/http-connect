# http-connect

Route application traffic and DNS queries through an HTTP CONNECT proxy on Linux.
`hc-client` gives applications a local HTTP or SOCKS5 proxy, a DNS listener, or a
transparent TCP gateway. It handles the upstream protocol, TLS, and credentials.
Point it at an existing CONNECT proxy or run the included `hc-server`.

```text
Application  -- HTTP / SOCKS5 ------+
Gateway TCP  -- REDIRECT / TPROXY --+--> hc-client -- CONNECT --> upstream proxy --> target
DNS client   -- UDP or TCP ---------+                 H1/H2/H3    (e.g. hc-server)
```

[Install](#installation) · [Quick start](#quick-start) · [Configuration](#configuration) · [Docker](#docker) · [Operations](#operations) · [Development](#development--release-automation)

## Installation

Linux releases include both binaries for x86-64 and ARM64. Download the archive
for your machine and its matching `.tar.gz.sha256` file from
[GitHub Releases](https://github.com/tomwei7/http-connect/releases/latest).

From the download directory, verify and install the binaries. Set `tag` to the
release you downloaded. Make sure `$HOME/.local/bin` is on your `PATH` in each
terminal used below.

```sh
tag=v0.0.2
bundle="http-connect-${tag}-$(uname -m)-unknown-linux-musl"
sha256sum -c "$bundle.tar.gz.sha256" &&
  tar -xzf "$bundle.tar.gz" &&
  install -D -t "$HOME/.local/bin" "$bundle/hc-client" "$bundle/hc-server"
```

To build from a checkout with stable Rust and GNU Make, run
`make install CARGO_FLAGS=--locked`. Container users can go straight to [Docker](#docker).

## Quick start

Run both roles on one Linux machine. This example uses loopback ports, a
throwaway password, and a local HTTP destination. It works offline once the
binaries are installed.

**Terminal 1** — start a CONNECT server that requires a password.

```sh
hc-server --listen 127.0.0.1:8080 --protocol http1 --auth demo:local-demo
```

**Terminal 2** — give applications a local proxy. Only `hc-client` needs the
upstream password.

```sh
hc-client --mode http --listen 127.0.0.1:3128 \
  --upstream http://127.0.0.1:8080 --proxy-auth demo:local-demo
```

**Terminal 3** — send a request through both processes to the server's health
endpoint. Clearing curl's bypass list makes it use the proxy even for loopback.

```sh
curl --noproxy '' --proxy http://127.0.0.1:3128 http://127.0.0.1:9091/healthz
```

The response is `{"status":"ok"}`. To try an HTTPS tunnel with Internet access,
run `curl --noproxy '' --proxy http://127.0.0.1:3128 https://example.org/`.
For a browser, set its HTTP and HTTPS proxy to `127.0.0.1:3128`. Stop the two
processes with Ctrl-C when finished.

## Configuration

### HTTP forward proxy

To keep the quick-start setup across runs, save the following two files in the
same directory. The local listener accepts ordinary HTTP requests and HTTPS
CONNECT tunnels. Applications that honor proxy environment variables can set
both `http_proxy` and `https_proxy` to `http://127.0.0.1:3128`.

**client.toml**

```toml
upstreams_file = "./upstreams.toml"

[[inbounds]]
name = "local-http"
mode = "http"
listen = "127.0.0.1:3128"
```

**upstreams.toml**

```toml
[[upstreams]]
name = "local-server"
address = "127.0.0.1:8080"
protocol = "http1"

[upstreams.auth]
username = "demo"
password = "local-demo"
```

Keep the quick-start server running, stop the CLI client, then run
`hc-client -c client.toml` from that directory. Repeat the curl check.
To use a remote TLS-enabled proxy, change the upstream address and credentials
and choose its protocol below.

| Upstream protocol | Connection from hc-client to the CONNECT proxy |
| --- | --- |
| `http1` / `https1` | HTTP/1.x over plain TCP / TLS |
| `h2c` / `http2` | HTTP/2 over plain TCP / TLS, with multiplexed streams |
| `http3` | HTTP/3 over QUIC (UDP) with TLS 1.3 and multiplexed streams |
| `auto` | TLS with ALPN negotiation for HTTP/2 or HTTP/1.1 |

The local HTTP listener accepts requests without authentication. Anyone who can
reach it can use its upstream credentials. For a LAN deployment, bind the LAN
address and restrict access to the intended clients with your firewall. An
upstream authentication failure appears to the application as HTTP 502.

<details>
<summary>HTTP streaming and connection lifetime</summary>

Ordinary HTTP forwarding streams request and response bodies and drops trailers.
Use CONNECT for upgraded protocols. An origin idle timeout before response
headers returns 504. A timeout during a streamed response interrupts the
download. A TCP reset releases the upstream immediately. A client that closes
only its write side can still read the response until the relay idle timeout.

</details>

### SOCKS5 proxy

With the quick-start server running, stop the previous client and start a
SOCKS5 listener. Run curl in another terminal.

```sh
hc-client --mode socks5 --listen 127.0.0.1:1080 \
  --upstream http://127.0.0.1:8080 --proxy-auth demo:local-demo
```

```sh
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:9091/healthz
```

For hostnames, curl's `socks5h://` passes the name through the tunnel setup
for the upstream proxy to resolve. With `socks5://`, curl resolves it locally.
Neither mode requires a `[dns]` listener. SOCKS5 supports TCP CONNECT to IPv4,
IPv6 and domain targets. BIND and UDP ASSOCIATE return command unsupported.
The reply reports `0.0.0.0:0` because HTTP CONNECT omits the remote bind address.

To run both proxies, append this block to the HTTP example's `client.toml`.

```toml
[[inbounds]]
name = "local-socks"
mode = "socks5"
listen = "127.0.0.1:1080"

[inbounds.socks5]
handshake_timeout = "15s"
# allow_clients = ["127.0.0.0/8", "192.168.1.0/24"]

# [inbounds.socks5.auth]
# username = "local-user"
# password = "replace-me"
```

The default 15-second timeout covers method selection, optional authentication
and the CONNECT request. Upstream connection timeouts apply separately.
Leave sniffing disabled. Only transparent listeners use automatic iptables rules.

An empty `allow_clients` allows only loopback clients. Binding a non-loopback
address requires an explicit list of allowed client CIDRs in TOML. When set,
the list replaces the loopback default. Without `[inbounds.socks5.auth]`, any
allowed client can connect without a password. Enabling the section requires
both fields (1–255 bytes each) and disables anonymous access. SOCKS5 sends
credentials in cleartext, so use a trusted network. The upstream always uses
its own credentials from `--proxy-auth` or `[upstreams.auth]`.

Check `http_connect_socks5_handshakes_total` for negotiation results before
upstream selection. Rejected handshakes appear as `connection_rejected` audit
events. Established tunnels use the regular dashboard and connection counters.

### DNS forwarding

Add this block to `client.toml` and restart `hc-client`. The HTTP listener and
DNS listener can run together. For a DNS-only client, omit `[[inbounds]]`.

```toml
[dns]
listen = "127.0.0.1:1053"
resolver = "https://dns.google/dns-query"
timeout = "5s"
max_inflight = 128
```

```text
dig -- UDP or TCP --> hc-client == CONNECT tunnel via proxy ==> resolver
                      :1053        HTTP/2 POST over TLS (DoH)
                                   or length-prefixed DNS over TCP
```

Choose a resolver the CONNECT proxy can reach and whose port its ACL permits.
With DoH, `hc-client` verifies the resolver certificate inside the tunnel. Set
`dns.ca_cert` for a private CA. With `resolver = "tcp://10.0.0.53:53"`, the
proxy-to-resolver connection uses plaintext DNS. The client reuses resolver
connections and forwards each query without caching answers.

```sh
dig @127.0.0.1 -p 1053 example.org A
dig @127.0.0.1 -p 1053 example.org AAAA +tcp
```

A successful lookup shows `status: NOERROR` and the local port 1053 as the server.
To serve a LAN, bind its address and set `dns.allow_clients` to the intended
CIDRs. The same allowlist applies to UDP and TCP.

<details>
<summary>DNS limits, error responses, and system resolver setup</summary>

- UDP replies respect the client's EDNS size, from 512 bytes without EDNS up to 1232 bytes. Truncated replies allow a TCP retry on the same port and preserve a matching EDNS Cookie.
- Each standard single-question query has one deadline across proxy selection, pool wait, and resolver I/O. Capacity and transport failures yield `SERVFAIL`. Resolver responses such as `NXDOMAIN` pass through.
- A successful upstream reload switches new queries to the new proxies and lets in-flight queries finish. Changes to `[dns]` take effect on restart.
- System resolvers commonly expect port 53. Bind an available local port 53 or configure the existing DNS service to forward to 1053. If the system itself uses this listener, give the proxy a static host mapping or use its IP address with the correct proxy `tls.sni` to avoid a DNS dependency loop.

</details>

### Transparent Linux gateway

Use `redirect` or `tproxy` to intercept routed TCP traffic from devices without
application proxy settings. Optional sniffing extracts TLS SNI or the HTTP Host
while preserving the original bytes. The client supports IPv4 and IPv6,
self-loop detection, and outbound socket marks on TCP and QUIC.

Start from the [gateway client config](examples/client.toml) and
[upstream config](examples/upstreams.toml). Set your ingress interfaces and
upstream addresses. Match the upstream `fwmark` to the gateway's
`bypass_fwmark`. On a gateway with the required socket and routing privileges,
start the client with a preview of the automatic firewall rules.

```sh
hc-client -c examples/client.toml --auto-iptables --iptables-dry-run
```

The dry run prints the planned firewall commands. To apply them, omit
`--iptables-dry-run`. Automatic rules intercept non-local inbound TCP in
`PREROUTING` and support cleanup on graceful exit. TPROXY also uses policy
routing. See the [reference routing script](examples/linux-routing.sh).

### CONNECT server and upstream routing

Run `hc-server -c examples/server.toml` after setting your credentials and TLS
certificate paths. The example serves HTTPS on TCP and HTTP/3 on UDP at port
8443. The HTTPS listener negotiates HTTP/2 or HTTP/1.1 via ALPN. The server
supports Basic auth, optional mTLS, and destination rules for ports, domains,
CIDRs, and private addresses. See the [server configuration](examples/server.toml).

The client supports custom CONNECT headers, private CAs, mTLS, and SNI
overrides per upstream. With multiple proxies, choose `failover`, `round_robin`,
`least_conn`, or `weighted`. Connection retries and passive failure detection
can be combined with active `handshake`, `connect`, or `http_get` probes.
The [upstream example](examples/upstreams.toml) includes pool and health-check settings.

## Docker

Releases provide separate client and server images for Linux amd64 and arm64.
Set `VERSION` to the image tag (e.g. `0.0.2`). Each release's **Container
images** section also lists digest-pinned pull commands.

| Role | Configuration on the host | Ports in these examples |
| --- | --- | --- |
| Server | Put `server.toml` and its TLS files in `./server-config/`. Set your credentials and make the key readable by UID 65532. | 8443/tcp for HTTPS, 8443/udp for QUIC |
| Client | Put the [HTTP proxy config](#http-forward-proxy) in `./client-config/`. Bind its HTTP listener to `0.0.0.0:3128`. | 3128/tcp published on host loopback |

On the Docker network below, set the client upstream to `address = "hc-server:8443"`
and `protocol = "http2"` for the sample TLS server. Match its credentials and set
`upstreams.tls.sni` to the name on its certificate. For a private CA, mount
the CA file in the client config directory and set `upstreams.tls.ca_cert` to
its path inside the container.

If you copied a config that enables file auditing, set `audit.enabled = false`
for a first run, or set `audit.path = "/var/log/http-connect/audit.jsonl"` and
add a writable directory mount at `/var/log/http-connect` for that role. Both
images run as `65532:65532`.

```sh
VERSION=0.0.2
docker network create hc-net
docker run -d --rm --name hc-server --network hc-net \
  -v "$PWD/server-config:/etc/http-connect:ro" \
  -p 8443:8443/tcp -p 8443:8443/udp "ghcr.io/tomwei7/hc-server:${VERSION}"

docker run -d --rm --name hc-client --network hc-net \
  -v "$PWD/client-config:/etc/http-connect:ro" \
  -p 127.0.0.1:3128:3128/tcp "ghcr.io/tomwei7/hc-client:${VERSION}"
```

Mounting the configuration directory makes file replacements visible to hot
reload. Other containers on the same network can reach the HTTP listener
directly. Use a network shared with trusted services. To stop the example,
run `docker stop hc-client hc-server` followed by `docker network rm hc-net`.

For DNS, bind the container's DNS listener to a reachable address, set
`dns.allow_clients`, and publish both UDP and TCP on its port. A transparent
gateway that manages host rules needs Linux host networking, root in the
container, and `NET_ADMIN` (`--network host --user 0:0 --cap-add NET_ADMIN`).
The client image includes `iptables`, `ip6tables`, and `ip`.

## Operations

| Task | Where to look |
| --- | --- |
| Inspect or disconnect active connections | Open the embedded dashboard at `http://127.0.0.1:9090/` (client) or `http://127.0.0.1:9091/` (server) by default. |
| Monitor traffic and upstream health | Scrape `/metrics` on the admin listener for OpenMetrics counters, histograms, and pool statistics. |
| Reload an external upstream file | The client watches `upstreams_file` by default. Trigger an immediate check with `curl -X POST http://127.0.0.1:9090/api/reload` or send the client `SIGHUP`. |
| Inspect recent DNS or HTTP events | Enable the event type below, then use the dashboard or `/api/audit/recent?event=dns_query&limit=50`. |

Inline upstreams are static. External upstreams support an optional periodic
check and a pre-check hook. A failed reload keeps the last working configuration.

### Audit DNS queries and HTTP proxy requests

Request auditing is opt-in. The dashboard keeps recent events in memory. To also
write them to a rotating JSONL file, configure the client as follows.

```toml
[audit]
enabled = true
path = "./logs/client-audit.jsonl"
max_size_mb = 100
max_backups = 5

[audit.dns]
enabled = true
include_answer_ips = false

[audit.http]
enabled = true
include_path = false
```

- `dns_query` records the client, question, transport, upstream, resolver, and result. The reason distinguishes a local timeout from a resolver returning `SERVFAIL`. Optional answer logging includes up to eight A/AAAA addresses and flags additional addresses.
- `http_request` records the method, target, status source, and time to headers. For CONNECT, use `request_id` to match the handshake to connection bytes, lifetime, and outcome. Path logging is optional. Query strings, headers, credentials, and payloads are excluded.
- The bounded writer rotates by size and reopens on `SIGHUP` for external log rotation. The `http_connect_audit_dropped_total`, `http_connect_audit_write_errors_total`, and `http_connect_audit_rotation_errors_total` counters distinguish queue pressure, write failures, and rotation failures.

## Development & Release Automation

Run the same checks as pull request CI from a Linux checkout with stable Rust,
rustfmt, Clippy, GNU Make, and Python 3.

```sh
make ci CARGO_FLAGS=--locked
make build-release CARGO_FLAGS=--locked
```

`make ci` runs formatting, Clippy, and the Rust and release-script tests.
`make demo` starts a local traffic and dashboard demo. Use `make bench` for
protocol benchmarks or `make help` for all targets.

<details>
<summary>Packaging, versioning, and publishing a release</summary>

| Command | Result |
| --- | --- |
| `make package` | Writes a release archive and SHA-256 checksum to `dist/`. |
| `make release VERSION=0.1.0` | Runs CI and packages the host architecture, then creates or updates a matching GitHub draft. |
| `make release-tag VERSION=0.1.0` | Runs CI and pushes an annotated Git tag, triggering publication of archives and images. |

Tags use `v<SemVer>`. Make builds take an explicit `VERSION` or the single
release tag at `HEAD`. For multiple tags at one commit, select one explicitly.
An untagged checkout produces `0.0.0-dev+g<short-commit>`. Direct Cargo builds
accept `HC_VERSION` and default to `0.0.0-dev`. Cargo package publishing is
disabled. `SKIP_BUILD=1` reuses host-runnable binaries when both report the
selected version. Prefix either release command with `DRY_RUN=1` to preview
publication while still running its local checks.

The tag workflow builds static musl archives and packages the same binaries in
the images. It verifies the binaries, OCI labels, and a CONNECT tunnel before
publishing archives, `SHA256SUMS`, and image digests. OCI tags omit the leading
`v` and map `+` to `_` to fit the registry format. A manual workflow run builds
and tests artifacts for download. See the [CI workflow](.github/workflows/ci.yml)
and [release workflow](.github/workflows/release.yml).

</details>

## License

Dual-licensed under MIT or Apache-2.0, as declared in [Cargo.toml](Cargo.toml).
