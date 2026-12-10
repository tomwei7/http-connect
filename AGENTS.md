# Working on http-connect

Build and test on Linux with stable Rust, rustfmt, and Clippy. The crate builds
two binaries, `hc-client` and `hc-server`. The transparent proxy uses Linux
socket options for REDIRECT, TPROXY, and outbound packet marks.

## Where to make changes

| Area | Start here |
| --- | --- |
| Client HTTP forward proxy and CONNECT requests | `src/client/inbound/http_proxy.rs` |
| Transparent listeners and routing rules | `src/client/inbound/redirect.rs`, `src/client/inbound/tproxy.rs`, `src/client/iptables.rs` |
| DNS listeners, wire format, and resolver connections | `src/client/dns/` |
| Upstream selection, health checks, and HTTP/2 or HTTP/3 connection reuse | `src/client/upstream/`, `src/client/pool/` |
| Client CONNECT protocols, TLS, and sockets | `src/protocol/`, `src/transport/` |
| Server protocol handlers, authentication, and destination access rules | `src/server/` |
| Audit events, admin API, and dashboard | `src/audit.rs`, `src/admin/`, `assets/dashboard.html` |

## Behavior to preserve

- The HTTP forward proxy gets its upstream credentials from the selected
  upstream's configuration. Strip incoming proxy credentials before forwarding.
- Keep credentials out of audit events. HTTP request events omit headers, query
  strings, and payloads. Record the validated request path only when
  `include_path` is enabled.
- Inline upstreams are static. For an external `upstreams_file`, validate the
  replacement before switching traffic to it. A failed reload must leave the
  active upstreams usable. The reload path lives in `src/client/reload.rs`.

## Configuration changes

When changing a CLI option or TOML field, check the corresponding parser,
defaults, and validation. Update the affected examples in `examples/client.toml`,
`examples/server.toml`, or `examples/upstreams.toml` and the relevant usage in
[README.md](README.md). Exercise both startup and reload when changing the
external upstream format.

## Verification

Run the integration suite for the area you changed while iterating.

| Change | Command |
| --- | --- |
| HTTP forward proxy | `cargo test --locked --test http_proxy_lifecycle` |
| DNS forwarding | `cargo test --locked --test dns_forwarder` |
| CONNECT protocol handling | `cargo test --locked --test e2e_protocols` |
| Reload, audit, or dashboard | `cargo test --locked --test reload_audit_dashboard` |
| Active health checks | `cargo test --locked --test active_health_check` |

To reproduce the pull request checks locally, run both commands from the repo root.

```sh
make ci CARGO_FLAGS=--locked
make build-release CARGO_FLAGS=--locked
```

`make ci` checks formatting, runs Clippy with warnings denied, and runs the
Rust tests plus the shell and Python release tests. The second command builds
both optimized binaries. See the [Makefile](Makefile) and [CI workflow](.github/workflows/ci.yml).

## Release conventions

Release versions come from `v<SemVer>` Git tags. The build injects the version
into both binaries through `HC_VERSION`. Keep `publish = false` in `Cargo.toml`
and leave the package version unset.

`make package` creates the local archive and checksum. `make release` creates
or updates a GitHub draft. `make release-tag` creates and pushes the tag that
triggers publication of the release binaries and container images. For version
selection, command examples, and dry runs, see the
[release guide](README.md#development--release-automation).
