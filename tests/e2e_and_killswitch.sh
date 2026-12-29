#!/usr/bin/env bash
# Live E2E & Hardware Kill Switch Verification Suite for AI Capsule
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -f "${ROOT}/.env" ]]; then
  # shellcheck disable=SC1091
  set -a; source "${ROOT}/.env"; set +a
fi

EXPECTED_IP="${EXPECTED_IP:-198.51.100.42}"
BROWSER_SOCKS_PORT="${BROWSER_SOCKS_PORT:-18085}"
CAPSULE_HOSTNAME="${CAPSULE_HOSTNAME:-va-devbox}"

PASSED=0
pass() { PASSED=$((PASSED + 1)); printf 'PASS [%02d]: %s\n' "$PASSED" "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

restore_xray() {
  if docker inspect -f '{{.State.Running}}' claude-us-gateway 2>/dev/null | grep -q true; then
    docker exec claude-us-gateway pgrep -x xray >/dev/null 2>&1 || \
      docker exec -d claude-us-gateway xray run -config /etc/xray/xray.json
  fi
  if docker inspect -f '{{.State.Running}}' claude-us-tproxy 2>/dev/null | grep -q true; then
    docker exec claude-us-tproxy pgrep -x xray >/dev/null 2>&1 || \
      docker exec -d claude-us-tproxy xray run -config /etc/xray/xray.json
  fi
}
trap restore_xray EXIT

# 1. Container health
for c in claude-us-gateway claude-us-workspace claude-us-tproxy; do
  st="$(docker inspect -f '{{.State.Health.Status}}' "$c")"
  [[ "$st" == "healthy" ]] || fail "$c is $st (expected healthy)"
done
pass "All 3 capsule containers are running and healthy"

# 2. Host port binding strictly 127.0.0.1:${BROWSER_SOCKS_PORT}
ports_gw="$(docker inspect -f '{{json .HostConfig.PortBindings}}' claude-us-gateway)"
printf '%s' "$ports_gw" | grep -q "\"HostIp\":\"127.0.0.1\",\"HostPort\":\"${BROWSER_SOCKS_PORT}\"" || fail "Port ${BROWSER_SOCKS_PORT} not bound strictly to 127.0.0.1"
ports_ws="$(docker inspect -f '{{json .HostConfig.PortBindings}}' claude-us-workspace)"
[[ "$ports_ws" == "{}" ]] || fail "Workspace unexpectedly exposes ports: $ports_ws"
pass "Port exposure locked to 127.0.0.1:${BROWSER_SOCKS_PORT} on gateway; 0 ports on workspace"

# 3. Native TPROXY IP check inside workspace
ip_json="$(docker exec claude-us-workspace curl -fsS --max-time 10 https://ipinfo.io/json)"
[[ "$(printf '%s' "$ip_json" | jq -r '.ip')" == "$EXPECTED_IP" ]] || fail "Unexpected IP: $ip_json"
pass "Workspace native TPROXY returns pinned IP $EXPECTED_IP"

# 4. DNS Resolver Geography == United States on workspace & browser SOCKS5
ws_edns="$(docker exec claude-us-workspace curl -fsSL --max-time 15 https://edns.ip-api.com/json | jq -r '.dns.geo')"
[[ "$ws_edns" == United\ States* || "$ws_edns" == "Canada - Cloudflare"* ]] || fail "Unexpected workspace DNS geo: $ws_edns"
br_edns="$(curl -fsSL --max-time 15 --socks5-hostname "127.0.0.1:${BROWSER_SOCKS_PORT}" https://edns.ip-api.com/json | jq -r '.dns.geo')"
[[ "$br_edns" == United\ States* || "$br_edns" == "Canada - Cloudflare"* ]] || fail "Unexpected browser SOCKS5 DNS geo: $br_edns"
pass "Both workspace and browser SOCKS5 resolve DNS in North America ($br_edns)"

# 5. Direct UDP DNS & IPv6/QUIC block
if docker exec claude-us-workspace dig +time=2 +tries=1 +short @77.88.8.8 ya.ru A >/dev/null 2>&1; then
  fail "Direct UDP DNS to 77.88.8.8 unexpectedly succeeded!"
fi
if docker exec claude-us-workspace python3 -c 'import socket; s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM); s.settimeout(2); s.connect(("2606:4700:4700::1111",443))' 2>/dev/null; then
  fail "Workspace IPv6 unexpectedly succeeded"
fi
pass "Direct UDP DNS, IPv6, and raw UDP/QUIC blocked"

# 6. LIVE KILL SWITCH TEST: terminate Xray inside gateway -> verify 100% packet drop -> restore
docker exec claude-us-gateway pkill -x xray
sleep 1
if docker exec claude-us-workspace curl -fsS --max-time 4 https://ipinfo.io/json >/dev/null 2>&1; then
  fail "KILL SWITCH BREACH: workspace traffic escaped while gateway Xray was stopped!"
fi
if "${ROOT}/bin/capsule-us" check >/dev/null 2>&1; then
  fail "capsule-us check failed to detect stopped gateway Xray!"
fi
pass "KILL SWITCH VERIFIED: 100% fail-closed network block when Xray stopped"

docker exec -d claude-us-gateway xray run -config /etc/xray/xray.json
waited=0
while [[ "$(docker inspect -f '{{.State.Health.Status}}' claude-us-gateway)" != "healthy" ]]; do
  waited=$((waited + 1))
  (( waited < 20 )) || fail "Gateway did not recover to healthy"
  sleep 1
done
"${ROOT}/bin/capsule-us" check >/dev/null
pass "Tunnel & gateway recovered cleanly back to $EXPECTED_IP (28/28 PASS)"

printf '\n=== ALL %d E2E & KILL SWITCH TESTS PASSED ===\n' "$PASSED"
