#!/usr/bin/env bash
# Reference Linux iptables setup for routing inbound non-local TCP traffic into hc-client.
# Note: hc-client can also install and clean up these rules automatically via:
#   [iptables] enabled = true   (or CLI flag --auto-iptables)

set -euo pipefail

MODE="${1:-tproxy}"          # tproxy | redirect
LISTEN_PORT="${2:-12345}"
BYPASS_FWMARK="${3:-0x1}"
TPROXY_MARK="${4:-0x10}"
ROUTE_TABLE="${5:-100}"

if [[ "$MODE" == "redirect" ]]; then
  iptables -t nat -N HTTP_CONNECT_REDIRECT 2>/dev/null || true
  iptables -t nat -F HTTP_CONNECT_REDIRECT
  # Bypass traffic destined to this host itself
  iptables -t nat -A HTTP_CONNECT_REDIRECT -m addrtype --dst-type LOCAL -j RETURN
  iptables -t nat -A HTTP_CONNECT_REDIRECT -m addrtype --dst-type MULTICAST -j RETURN
  iptables -t nat -A HTTP_CONNECT_REDIRECT -m addrtype --dst-type BROADCAST -j RETURN
  iptables -t nat -A HTTP_CONNECT_REDIRECT -d 127.0.0.0/8 -j RETURN
  iptables -t nat -A HTTP_CONNECT_REDIRECT -m mark --mark "$BYPASS_FWMARK" -j RETURN
  iptables -t nat -A HTTP_CONNECT_REDIRECT -p tcp -j REDIRECT --to-ports "$LISTEN_PORT"
  iptables -t nat -C PREROUTING -p tcp -j HTTP_CONNECT_REDIRECT 2>/dev/null || \
    iptables -t nat -A PREROUTING -p tcp -j HTTP_CONNECT_REDIRECT
  echo "Installed REDIRECT rules -> port $LISTEN_PORT"

elif [[ "$MODE" == "tproxy" ]]; then
  ip -4 rule show | grep -q "fwmark ${TPROXY_MARK}/${TPROXY_MARK} lookup ${ROUTE_TABLE}" || \
    ip -4 rule add fwmark "${TPROXY_MARK}/${TPROXY_MARK}" lookup "$ROUTE_TABLE"
  ip -4 route replace local 0.0.0.0/0 dev lo table "$ROUTE_TABLE"

  iptables -t mangle -N HTTP_CONNECT_DIVERT 2>/dev/null || true
  iptables -t mangle -F HTTP_CONNECT_DIVERT
  iptables -t mangle -A HTTP_CONNECT_DIVERT -j MARK --set-mark "$TPROXY_MARK"
  iptables -t mangle -A HTTP_CONNECT_DIVERT -j ACCEPT

  iptables -t mangle -N HTTP_CONNECT_TPROXY 2>/dev/null || true
  iptables -t mangle -F HTTP_CONNECT_TPROXY
  # Bypass traffic destined to this host itself
  iptables -t mangle -A HTTP_CONNECT_TPROXY -m addrtype --dst-type LOCAL -j RETURN
  iptables -t mangle -A HTTP_CONNECT_TPROXY -m addrtype --dst-type MULTICAST -j RETURN
  iptables -t mangle -A HTTP_CONNECT_TPROXY -m addrtype --dst-type BROADCAST -j RETURN
  iptables -t mangle -A HTTP_CONNECT_TPROXY -d 127.0.0.0/8 -j RETURN
  iptables -t mangle -A HTTP_CONNECT_TPROXY -m mark --mark "$BYPASS_FWMARK" -j RETURN
  iptables -t mangle -A HTTP_CONNECT_TPROXY -p tcp -m socket --transparent -j HTTP_CONNECT_DIVERT
  iptables -t mangle -A HTTP_CONNECT_TPROXY -p tcp -j TPROXY --on-port "$LISTEN_PORT" --tproxy-mark "${TPROXY_MARK}/${TPROXY_MARK}"
  iptables -t mangle -C PREROUTING -p tcp -j HTTP_CONNECT_TPROXY 2>/dev/null || \
    iptables -t mangle -A PREROUTING -p tcp -j HTTP_CONNECT_TPROXY
  echo "Installed TPROXY rules -> port $LISTEN_PORT (table $ROUTE_TABLE)"
else
  echo "Usage: $0 [tproxy|redirect] [listen_port] [bypass_fwmark] [tproxy_mark] [route_table]" >&2
  exit 1
fi
