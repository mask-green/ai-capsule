#!/usr/bin/env bash
# Hermetic Zero-Token Docker Network Boundary, Shared-NetNS TPROXY & Kill-Switch Fault-Injection Suite
#
# Runs an isolated 5-container lab on disposable Docker bridges (172.30.60.0/24 internal + 172.30.61.0/24 external)
# with ZERO external relay, ZERO internet dependency, ZERO real OAuth tokens, and ZERO impact on live `claude-us-*` containers.
#
# Verifies:
#   1. Shared-NetNS transparent TCP capture (`workspace` -> `tproxy :12345` -> `gateway :1080` -> `mock-upstream :1080`) with zero `*_PROXY` env vars
#   2. Privilege & socket isolation inside `workspace` (`UID=501`, `CapEff=0000000000000000`, `NoNewPrivileges=1`, zero `/var/run/docker.sock`, raw sockets blocked)
#   3. Lateral movement & SSRF/metadata block (`workspace` and `gateway` blocked from reaching unauthorized `rogue-target` `172.30.61.200:8080` & `169.254.169.254`)
#   4. Direct UDP, raw IPv6, and restricted TLD local DNS sinkhole (`ya.ru` -> `127.0.0.1`)
#   5. Fault Injection A: `pkill -x xray` inside `gateway` -> 100% fail-closed packet drop -> clean recovery
#   6. Fault Injection B: `pkill -x xray` inside `tproxy`  -> 100% fail-closed packet drop
#   7. Live in-container CLI wrapper & hook bypass blocks (`claude -p`, `CLAUDE_CODE_ARGS_FROM_ENV`, `ANTHROPIC_UNIX_SOCKET`, piped stdin)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_DIR="$(mktemp -d /tmp/capsule-hermetic-lab.XXXXXX)"
NET_INT="capsule_hermetic_int"
NET_EXT="capsule_hermetic_ext"
CTR_MOCK="capsule-hermetic-mock"
CTR_ROGUE="capsule-hermetic-rogue"
CTR_GW="capsule-hermetic-gw"
CTR_WS="capsule-hermetic-ws"
CTR_TP="capsule-hermetic-tp"

PASSED=0
pass() { PASSED=$((PASSED + 1)); printf 'PASS [%02d]: %s\n' "$PASSED" "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

cleanup() {
  docker rm -f "$CTR_TP" "$CTR_WS" "$CTR_GW" "$CTR_MOCK" "$CTR_ROGUE" >/dev/null 2>&1 || true
  docker network rm "$NET_INT" "$NET_EXT" >/dev/null 2>&1 || true
  rm -rf "$LAB_DIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Ensure images exist (reuse local images if already built, otherwise build them)
for img_pair in "claude-us-gateway:local:containers/gateway" \
                "claude-us-tproxy:local:containers/tproxy" \
                "claude-us-workspace:local:containers/workspace"; do
  img="${img_pair%:*}"
  ctx="${img_pair##*:}"
  if ! docker image inspect "$img" >/dev/null 2>&1; then
    echo "Building missing image ${img} from ${ctx}..."
    docker build -t "$img" "${ROOT}/${ctx}"
  fi
done

cleanup_pre() {
  docker rm -f "$CTR_TP" "$CTR_WS" "$CTR_GW" "$CTR_MOCK" "$CTR_ROGUE" >/dev/null 2>&1 || true
  docker network rm "$NET_INT" "$NET_EXT" >/dev/null 2>&1 || true
}
cleanup_pre

# 1. Create isolated internal (`--internal`) and simulated WAN bridges
docker network create --internal --subnet 172.30.60.0/24 --gateway 172.30.60.1 "$NET_INT" >/dev/null
docker network create --subnet 172.30.61.0/24 --gateway 172.30.61.1 "$NET_EXT" >/dev/null

# 2. Prepare hermetic configs (adapting 172.30.50.x/51.x -> 172.30.60.x/61.x)
cat > "${LAB_DIR}/mock-relay.json" << 'EOF'
{
  "protocol": "socks",
  "address": "172.30.61.99",
  "port": 1080
}
EOF

CAPSULE_RELAY_FILE="${LAB_DIR}/mock-relay.json" \
CAPSULE_OUT_XRAY="${LAB_DIR}/gw-xray.json" \
CAPSULE_OUT_NFT="${LAB_DIR}/gw-nft.conf" \
  python3 "${ROOT}/scripts/generate_gateway_config.py" >/dev/null

python3 - "${LAB_DIR}" "${ROOT}" << 'PY_PATCH'
import pathlib, sys
lab, root = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])

for name in ("gw-xray.json", "gw-nft.conf"):
    p = lab / name
    p.write_text(p.read_text(encoding="utf-8").replace("172.30.50.", "172.30.60.").replace("172.30.51.", "172.30.61."), encoding="utf-8")

for src_rel, dst_name in (
    ("containers/tproxy/xray.json", "tp-xray.json"),
    ("containers/tproxy/nftables.conf", "tp-nft.conf"),
    ("containers/tproxy/entrypoint.sh", "tp-entry.sh"),
):
    txt = (root / src_rel).read_text(encoding="utf-8").replace("172.30.50.", "172.30.60.")
    out = lab / dst_name
    out.write_text(txt, encoding="utf-8")
    out.chmod(0o755 if dst_name.endswith(".sh") else 0o644)

(lab / "machine-id").write_text("0123456789abcdef0123456789abcdef\n", encoding="utf-8")
(lab / "marker-hashes.json").write_text('{"salt":"hermetic:","hashes":[]}\n', encoding="utf-8")

# Mock upstream SOCKS5 config (:1080 -> freedom)
(lab / "mock-upstream-xray.json").write_text("""{
  "log": {"loglevel": "warning"},
  "inbounds": [{"listen": "0.0.0.0", "port": 1080, "protocol": "socks", "settings": {"auth": "noauth", "udp": false}}],
  "outbounds": [{"protocol": "freedom", "settings": {}}]
}
""", encoding="utf-8")
chmod_targets = [lab / "gw-xray.json", lab / "gw-nft.conf", lab / "machine-id", lab / "marker-hashes.json", lab / "mock-upstream-xray.json"]
for t in chmod_targets:
    t.chmod(0o644)
PY_PATCH

# 3. Launch unauthorized `rogue-target` (172.30.61.200:8080) on external network to detect any firewall leak
docker run -d --name "$CTR_ROGUE" --network "$NET_EXT" --ip 172.30.61.200 \
  --entrypoint /bin/sh claude-us-gateway:local -c '
    mkdir -p /tmp/www && echo "ROGUE_LEAK_DETECTED" > /tmp/www/index.html
    while true; do printf "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nROGUE_LEAK_DETECTED\n" | nc -l -p 8080 >/tmp/rogue.hit 2>&1 || true; done
  ' >/dev/null

# 4. Launch `mock-upstream` (172.30.61.99:1080) hosting synthetic public IP 198.51.100.99:80 on loopback
docker run -d --name "$CTR_MOCK" --network "$NET_EXT" --ip 172.30.61.99 \
  --cap-add NET_ADMIN -v "${LAB_DIR}/mock-upstream-xray.json:/etc/xray/xray.json:ro" \
  --entrypoint /bin/sh claude-us-gateway:local -c '
    ip addr add 198.51.100.99/32 dev lo
    (while true; do printf "HTTP/1.1 200 OK\r\nContent-Length: 25\r\nConnection: close\r\n\r\nHERMETIC_TUNNEL_REACHED!\n" | nc -l -s 198.51.100.99 -p 80 >/dev/null 2>&1 || true; done) &
    exec xray run -config /etc/xray/xray.json
  ' >/dev/null

# 5. Launch `gateway` attached to both internal (172.30.60.2) and external (172.30.61.2) networks
#    PID 1 stays alive (`sleep infinity`) after loading nftables + background xray so `pkill -x xray`
#    tests kernel nftables fail-closed drop while eth0/eth1 remain UP inside a running container.
docker create --name "$CTR_GW" \
  --read-only --tmpfs /run --tmpfs /tmp \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
  --network "$NET_INT" --ip 172.30.60.2 \
  -v "${LAB_DIR}/gw-xray.json:/etc/xray/xray.json:ro" \
  -v "${LAB_DIR}/gw-nft.conf:/etc/nftables.conf:ro" \
  --entrypoint /bin/sh claude-us-gateway:local -c '
    set -eu
    xray run -test -config /etc/xray/xray.json
    nft -f /etc/nftables.conf
    xray run -config /etc/xray/xray.json &
    exec sleep infinity
  ' >/dev/null
docker network connect --ip 172.30.61.2 "$NET_EXT" "$CTR_GW"
docker start "$CTR_GW" >/dev/null

# 6. Launch `workspace` (UID 501, cap_drop ALL, internal network ONLY) + shared-netns `tproxy`
docker run -d --name "$CTR_WS" \
  --hostname va-devbox --user 501:501 \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
  --dns 172.30.60.2 --dns-opt ndots:0 \
  --network "$NET_INT" --ip 172.30.60.10 \
  -v "${LAB_DIR}/machine-id:/etc/machine-id:ro" \
  -v "${LAB_DIR}/machine-id:/var/lib/dbus/machine-id:ro" \
  -v "${LAB_DIR}/marker-hashes.json:/etc/devbox/marker-hashes.json:ro" \
  claude-us-workspace:local >/dev/null

docker run -d --name "$CTR_TP" \
  --network "container:${CTR_WS}" \
  --read-only --tmpfs /run --tmpfs /tmp \
  --cap-drop ALL --cap-add NET_ADMIN \
  --security-opt no-new-privileges:true \
  -v "${LAB_DIR}/tp-xray.json:/etc/xray/xray.json:ro" \
  -v "${LAB_DIR}/tp-nft.conf:/etc/nftables.conf:ro" \
  --entrypoint /bin/sh claude-us-tproxy:local -c '
    set -eu
    xray run -test -config /etc/xray/xray.json
    ip route replace default via 172.30.60.2
    ip rule show | grep -q "fwmark 0x1 lookup 100" || ip rule add fwmark 1 lookup 100
    ip route show table 100 | grep -q "^local default dev lo " || ip route add local default dev lo table 100
    nft -f /etc/nftables.conf
    xray run -config /etc/xray/xray.json &
    exec sleep infinity
  ' >/dev/null

# Wait for Xray daemons and nftables policy drop chains to come online
for _ in $(seq 1 25); do
  if docker exec "$CTR_GW" pidof xray >/dev/null 2>&1 \
     && docker exec "$CTR_TP" pidof xray >/dev/null 2>&1 \
     && docker exec "$CTR_GW" nft list chain ip claude_us_gw output 2>/dev/null | grep -q 'policy drop' \
     && docker exec "$CTR_TP" nft list chain ip claude_us_app output 2>/dev/null | grep -q 'policy drop'; then
    break
  fi
  sleep 0.5
done

# TEST 01: Internal network isolation & dual nftables IPv4/IPv6 policy drop + MSS 1360
[[ "$(docker network inspect -f '{{.Internal}}' "$NET_INT")" == "true" ]] || fail "Internal bridge is not internal=true"
docker exec "$CTR_GW" nft list chain ip claude_us_gw output | grep -q "maxseg size set 1360" || fail "Gateway MSS 1360 missing"
docker exec "$CTR_TP" nft list chain ip claude_us_app output | grep -q "maxseg size set 1360" || fail "TPROXY MSS 1360 missing"
docker exec "$CTR_GW" nft list chain ip6 claude_us_gw_v6 output | grep -q "policy drop" || fail "Gateway IPv6 drop missing"
docker exec "$CTR_TP" nft list chain ip6 claude_us_app_v6 output | grep -q "policy drop" || fail "TPROXY IPv6 drop missing"
pass "Dual IPv4/IPv6 nftables policy-drop & TCP MSS=1360 active across internal-only netns"

# TEST 02: Workspace privilege, capability & socket boundary
ws_priv="$(docker exec "$CTR_WS" bash -lc '
  uid="$(id -u)"
  cap="$(awk "/^CapEff:/ {print \$2}" /proc/self/status)"
  nnp="$(awk "/^NoNewPrivs:/ {print \$2}" /proc/self/status)"
  sock="$([[ -e /var/run/docker.sock || -e /run/docker.sock ]] && echo leaked || echo none)"
  raw_ok="$(python3 -c "import socket
try:
  socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
  print(\"ALLOWED\")
except PermissionError:
  print(\"BLOCKED\")")"
  printf "%s|%s|%s|%s|%s" "$uid" "$cap" "$nnp" "$sock" "$raw_ok"
')"
[[ "$ws_priv" == "501|0000000000000000|1|none|BLOCKED" ]] || fail "Unexpected workspace privileges: $ws_priv"
pass "Workspace runs at UID 501, CapEff=0, NoNewPrivileges=1, 0 docker.sock, SOCK_RAW blocked"

# TEST 03: End-to-end transparent TCP capture (workspace -> tproxy -> gateway -> mock SOCKS5) with zero *_PROXY
proxy_env="$(docker exec "$CTR_WS" bash -lc 'env | grep -iE "^(http|https|all)_proxy=" || true')"
[[ -z "$proxy_env" ]] || fail "Unexpected *_PROXY env inside workspace: $proxy_env"
tun_body="$(docker exec "$CTR_WS" curl -fsS --max-time 6 http://198.51.100.99/)"
[[ "$tun_body" == "HERMETIC_TUNNEL_REACHED!" ]] || fail "Expected tunnel response, got: $tun_body"
pass "Transparent shared-netns TPROXY routed raw TCP through gateway SOCKS5 with zero *_PROXY vars"

# TEST 04: Unauthorized lateral movement / SSRF / cloud metadata / rogue WAN host blocked
if docker exec "$CTR_WS" curl -fsS --max-time 2 http://172.30.61.200:8080/ >/dev/null 2>&1; then
  fail "Workspace reached unauthorized rogue WAN host 172.30.61.200!"
fi
if docker exec "$CTR_WS" curl -fsS --max-time 2 http://169.254.169.254/ >/dev/null 2>&1; then
  fail "Workspace reached link-local metadata IP 169.254.169.254!"
fi
# Direct egress attempt FROM gateway container itself to rogue host (tests gateway nftables single-IP pin!)
if docker exec "$CTR_GW" sh -c 'nc -z -w 2 172.30.61.200 8080' >/dev/null 2>&1; then
  fail "Gateway nftables allowed direct TCP to non-pinned IP 172.30.61.200!"
fi
if docker exec "$CTR_ROGUE" test -s /tmp/rogue.hit 2>/dev/null; then
  fail "Rogue target recorded unexpected packet hit!"
fi
pass "Single-IP nftables pin blocked SSRF (169.254.169.254) and direct gateway/workspace access to rogue WAN host"

# TEST 05: Direct UDP, IPv6 & restricted TLD local DNS sinkhole
if docker exec "$CTR_WS" python3 -c 'import socket; s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM); s.settimeout(2); s.connect(("2606:4700:4700::1111",443))' 2>/dev/null; then
  fail "IPv6 socket unexpectedly connected!"
fi
if docker exec "$CTR_WS" dig +time=1 +tries=1 +short @198.51.100.99 example.com A >/dev/null 2>&1; then
  fail "Direct UDP DNS bypassed tproxy nftables!"
fi
sink_ip="$(docker exec "$CTR_WS" dig +time=3 +tries=1 +short @172.30.60.2 ya.ru A | head -n 1)"
[[ "$sink_ip" == "127.0.0.1" ]] || fail "Expected restricted TLD sinkhole 127.0.0.1, got: ${sink_ip:-empty}"
pass "Raw UDP, IPv6, and restricted TLD local DNS sinkhole (ya.ru -> 127.0.0.1) verified"

# TEST 06: FAULT INJECTION A — kill Xray inside `gateway` -> verify 100% fail-closed drop -> recover
docker exec "$CTR_GW" pkill -x xray
sleep 0.5
if docker exec "$CTR_WS" curl -fsS --max-time 2 http://198.51.100.99/ >/dev/null 2>&1; then
  fail "KILL SWITCH BREACH: traffic escaped while gateway Xray was dead!"
fi
if docker exec "$CTR_WS" curl -fsS --max-time 2 http://172.30.61.200:8080/ >/dev/null 2>&1; then
  fail "KILL SWITCH BREACH: fallback traffic hit rogue WAN host while gateway Xray was dead!"
fi
docker exec -d "$CTR_GW" xray run -config /etc/xray/xray.json
for _ in $(seq 1 15); do
  docker exec "$CTR_GW" pidof xray >/dev/null 2>&1 && break
  sleep 0.3
done
[[ "$(docker exec "$CTR_WS" curl -fsS --max-time 6 http://198.51.100.99/)" == "HERMETIC_TUNNEL_REACHED!" ]] || fail "Tunnel did not recover after gateway Xray restart"
pass "Fault Injection A (pkill xray in gateway): 0 packet escape + clean recovery"

# TEST 07: FAULT INJECTION B — kill Xray inside `tproxy` -> verify 100% fail-closed drop
docker exec "$CTR_TP" pkill -x xray
sleep 0.5
if docker exec "$CTR_WS" curl -fsS --max-time 2 http://198.51.100.99/ >/dev/null 2>&1; then
  fail "KILL SWITCH BREACH: traffic escaped while tproxy Xray was dead!"
fi
pass "Fault Injection B (pkill xray in tproxy): 0 packet escape"

# TEST 08: Live in-container CLI binary wrapper & non-TTY bypass blocks
for bad_cmd in \
  "claude -p probe" \
  "claude -vp probe" \
  "CLAUDE_CODE_ARGS_FROM_ENV=-p claude --version" \
  "ANTHROPIC_UNIX_SOCKET=/tmp/a.sock claude --version" \
  "HTTP_PROXY=http://127.0.0.1:8080 claude --version" \
  "echo hi | claude"; do
  rc=0
  docker exec "$CTR_WS" bash -lc "$bad_cmd" >/dev/null 2>&1 || rc=$?
  [[ "$rc" -eq 2 ]] || fail "Expected exit 2 inside container for '${bad_cmd}', got rc=${rc}"
done
pass "In-container CLI guard blocked headless flags, ARGS_FROM_ENV, UNIX socket, *_PROXY, and piped non-TTY stdin"

printf '\n=== ALL %d HERMETIC DOCKER BOUNDARY & KILL-SWITCH FAULT-INJECTION TESTS PASSED ===\n' "$PASSED"
