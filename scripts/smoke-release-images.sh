#!/usr/bin/env bash
# Exercise the default config paths and an authenticated CONNECT through both images.
set -euo pipefail
work=$(mktemp -d)
network="hc-smoke-${work##*.}"
server=
client=
cleanup() {
  if [[ -n "$client" ]]; then docker rm -f "$client" >/dev/null; fi
  if [[ -n "$server" ]]; then docker rm -f "$server" >/dev/null; fi
  docker network rm "$network" >/dev/null
  rm -rf "$work"
}
docker network create "$network" >/dev/null
trap cleanup EXIT

cat > "$work/server.toml" <<'TOML'
[[listeners]]
name = "proxy"
protocol = "http1"
listen = "0.0.0.0:8080"
[auth]
required = true
[[auth.users]]
username = "smoke"
password = "smoke"
[acl]
allow_ports = [9091]
TOML
cat > "$work/client.toml" <<'TOML'
[admin]
enabled = false
[[inbounds]]
name = "http"
mode = "http"
listen = "0.0.0.0:3128"
[[upstreams]]
name = "server"
protocol = "http1"
address = "server:8080"
[upstreams.auth]
username = "smoke"
password = "smoke"
TOML
chmod 755 "$work"
chmod 644 "$work"/*.toml
server=$(docker run -d --platform linux/amd64 --network "$network" --network-alias server \
  --mount "type=bind,src=$work/server.toml,dst=/etc/http-connect/server.toml,readonly" hc-server:test-amd64)
client=$(docker run -d --platform linux/amd64 --network "$network" -p 127.0.0.1::3128 \
  --mount "type=bind,src=$work/client.toml,dst=/etc/http-connect/client.toml,readonly" hc-client:test-amd64)
proxy=$(docker port "$client" 3128/tcp)
if ! curl -fsS --max-time 3 --retry 8 --retry-delay 1 --retry-all-errors --noproxy '' \
    --proxy "http://$proxy" --proxytunnel http://127.0.0.1:9091/healthz | jq -e '.status == "ok"'; then
  docker logs "$server" >&2
  docker logs "$client" >&2
  exit 1
fi
