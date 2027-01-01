#!/usr/bin/env bash
# Hermetic Zero-Token Docker Network Boundary, Shared-NetNS TPROXY & Kill-Switch Fault-Injection Suite
#
# Safety guarantees:
#   - Dynamically selects two unused /24 subnets so it never collides with existing Docker networks.
#   - Stamps every created container & network with a unique `ai.capsule.run_id=<RUN_ID>` label and cleans up
#     STRICTLY resources carrying that exact run label (never touches pre-existing or foreign Docker resources).
#
# Verifies (8 observable scenarios):
#   1. Shared-NetNS dual IPv4/IPv6 nftables policy-drop & TCP MSS=1360 clamping
#   2. Privilege & socket isolation inside `workspace` (`UID=501`, `CapEff=0`, `NoNewPrivs=1`, `docker.sock=0`, `SOCK_RAW` blocked)
#   3. End-to-end transparent TCP capture (`workspace` -> `tproxy :12345` -> `gateway :1080` -> `mock-upstream :1080`) with zero `*_PROXY` vars
#   4. Lateral movement, SSRF (`169.254.169.254`) & direct `gateway` -> `rogue-target` TCP block
#   5. Verified-live multi-port `SOCK_DGRAM` UDP/QUIC/DNS canary test (`5300`, `5353`, `4430`), raw IPv6 block & local TLD sinkhole (`127.0.0.1`)
#   6. Fault Injection A: `pkill -x xray` inside `gateway` (while NICs remain UP) -> 100% fail-closed packet drop -> clean recovery
#   7. Fault Injection B: `pkill -x xray` inside `tproxy`  (while NICs remain UP) -> 100% fail-closed packet drop
#   8. Live in-container CLI binary wrapper & non-TTY bypass blocks
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMG_TAG="${CAPSULE_LAB_IMAGE_TAG:-local}"
RUN_ID="hermetic-$$-$(date +%s)"
RUN_LABEL="ai.capsule.run_id=${RUN_ID}"
LAB_DIR="$(mktemp -d /tmp/capsule-hermetic-lab.XXXXXX)"

NET_INT="capsule_hermetic_int_$$"
NET_EXT="capsule_hermetic_ext_$$"
CTR_MOCK="capsule-hermetic-mock-$$"
CTR_ROGUE="capsule-hermetic-rogue-$$"
CTR_GW="capsule-hermetic-gw-$$"
CTR_WS="capsule-hermetic-ws-$$"
CTR_TP="capsule-hermetic-tp-$$"

PASSED=0
pass() { PASSED=$((PASSED + 1)); printf 'PASS [%02d]: %s\n' "$PASSED" "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

cleanup() {
  local own_ctrs own_nets
  own_ctrs="$(docker ps -aq --filter "label=${RUN_LABEL}" 2>/dev/null || true)"
  if [[ -n "${own_ctrs// /}" ]]; then
    # shellcheck disable=SC2086
    docker rm -f $own_ctrs >/dev/null 2>&1 || true
  fi
  own_nets="$(docker network ls -q --filter "label=${RUN_LABEL}" 2>/dev/null || true)"
  if [[ -n "${own_nets// /}" ]]; then
    # shellcheck disable=SC2086
    docker network rm $own_nets >/dev/null 2>&1 || true
  fi
  rm -rf "$LAB_DIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Refuse to clobber any pre-existing foreign container or network if a PID collision ever occurred
for res_name in "$CTR_TP" "$CTR_WS" "$CTR_GW" "$CTR_MOCK" "$CTR_ROGUE"; do
  if docker container inspect "$res_name" >/dev/null 2>&1; then
    fail "Refusing to overwrite pre-existing container '${res_name}'"
  fi
done
for net_name in "$NET_INT" "$NET_EXT"; do
  if docker network inspect "$net_name" >/dev/null 2>&1; then
    fail "Refusing to overwrite pre-existing network '${net_name}'"
  fi
done

# Ensure images exist
for img_pair in "claude-us-gateway:${IMG_TAG}:containers/gateway" \
                "claude-us-tproxy:${IMG_TAG}:containers/tproxy" \
                "claude-us-workspace:${IMG_TAG}:containers/workspace"; do
  img="${img_pair%:*}"
  ctx="${img_pair##*:}"
  if ! docker image inspect "$img" >/dev/null 2>&1; then
    echo "Building missing image ${img} from ${ctx}..."
    docker build -t "$img" "${ROOT}/${ctx}"
  fi
done

# Dynamically pick two unused /24 subnets inside 172.30.64.0/18..172.30.250.0/24 so we never collide with user bridges
SUBNET_PAIR="$(python3 - << 'PY_SUB'
import ipaddress, json, subprocess

net_ids = subprocess.check_output(["docker", "network", "ls", "-q"], text=True).split()
used = []
if net_ids:
    info = json.loads(subprocess.check_output(["docker", "network", "inspect", *net_ids], text=True))
    for n in info:
        for cfg in (n.get("IPAM") or {}).get("Config") or []:
            sub = cfg.get("Subnet")
            if sub:
                try:
                    used.append(ipaddress.ip_network(sub, strict=False))
                except ValueError:
                    pass

chosen = []
for third in range(60, 250, 2):
    c1 = ipaddress.ip_network(f"172.30.{third}.0/24")
    c2 = ipaddress.ip_network(f"172.30.{third + 1}.0/24")
    if not any(c1.overlaps(u) or c2.overlaps(u) for u in used):
        chosen = [third, third + 1]
        break
if not chosen:
    raise SystemExit("No free 172.30.x.0/24 subnet pair available for hermetic lab")
print(f"172.30.{chosen[0]}|172.30.{chosen[1]}")
PY_SUB
)"
INT_PFX="${SUBNET_PAIR%%|*}"
EXT_PFX="${SUBNET_PAIR#*|}"

# 1. Create isolated internal (`--internal`) and simulated WAN bridges tagged with RUN_LABEL
docker network create --internal --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --subnet "${INT_PFX}.0/24" --gateway "${INT_PFX}.1" "$NET_INT" >/dev/null
docker network create --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --subnet "${EXT_PFX}.0/24" --gateway "${EXT_PFX}.1" "$NET_EXT" >/dev/null

# 2. Prepare hermetic configs mapped to the dynamically selected subnets
cat > "${LAB_DIR}/mock-relay.json" << EOF
{
  "protocol": "socks",
  "address": "${EXT_PFX}.99",
  "port": 1080
}
EOF

CAPSULE_RELAY_FILE="${LAB_DIR}/mock-relay.json" \
CAPSULE_OUT_XRAY="${LAB_DIR}/gw-xray.json" \
CAPSULE_OUT_NFT="${LAB_DIR}/gw-nft.conf" \
  python3 "${ROOT}/scripts/generate_gateway_config.py" >/dev/null

python3 - "${LAB_DIR}" "${ROOT}" "${INT_PFX}" "${EXT_PFX}" << 'PY_PATCH'
import pathlib, sys
lab, root, int_pfx, ext_pfx = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3], sys.argv[4]

for name in ("gw-xray.json", "gw-nft.conf"):
    p = lab / name
    p.write_text(
        p.read_text(encoding="utf-8").replace("172.30.50.", f"{int_pfx}.").replace("172.30.51.", f"{ext_pfx}."),
        encoding="utf-8",
    )

for src_rel, dst_name in (
    ("containers/tproxy/xray.json", "tp-xray.json"),
    ("containers/tproxy/nftables.conf", "tp-nft.conf"),
):
    txt = (root / src_rel).read_text(encoding="utf-8").replace("172.30.50.", f"{int_pfx}.")
    (lab / dst_name).write_text(txt, encoding="utf-8")

(lab / "machine-id").write_text("0123456789abcdef0123456789abcdef\n", encoding="utf-8")
(lab / "marker-hashes.json").write_text('{"salt":"hermetic:","hashes":[]}\n', encoding="utf-8")
(lab / "mock-upstream-xray.json").write_text(
    '{"log":{"loglevel":"warning"},"inbounds":[{"listen":"0.0.0.0","port":1080,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"protocol":"freedom","settings":{}}]}\n',
    encoding="utf-8",
)
for t in lab.iterdir():
    t.chmod(0o644)
PY_PATCH

# 3. Launch unauthorized `rogue-target` (${EXT_PFX}.200) running BOTH a TCP (:8080) and multi-port UDP (:5300, :5353, :4430) canary server
docker run -d --name "$CTR_ROGUE" --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --network "$NET_EXT" --ip "${EXT_PFX}.200" \
  --entrypoint python3 "claude-us-workspace:${IMG_TAG}" -c '
import pathlib, selectors, socket

sel = selectors.DefaultSelector()
tcp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp_s.bind(("0.0.0.0", 8080))
tcp_s.listen(16)
tcp_s.setblocking(False)
sel.register(tcp_s, selectors.EVENT_READ, ("tcp", 8080))

for uport in (5300, 5353, 4430):
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.bind(("0.0.0.0", uport))
    us.setblocking(False)
    sel.register(us, selectors.EVENT_READ, ("udp", uport))

pathlib.Path("/tmp/canary.ready").write_text("1")
while True:
    for key, _ in sel.select():
        kind, port = key.data
        if kind == "tcp":
            conn, addr = key.fileobj.accept()
            with open("/tmp/rogue_tcp.hit", "a") as f:
                f.write(f"{addr[0]}:{addr[1]}->{port}\n")
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\nROGUE_TCP_REACHED!\n")
            except Exception:
                pass
            conn.close()
        else:
            data, addr = key.fileobj.recvfrom(2048)
            if data == b"CANARY_SELFCHECK":
                key.fileobj.sendto(b"UDP_CANARY_LIVE", addr)
            else:
                with open("/tmp/rogue_udp.hit", "a") as f:
                    f.write(f"{addr[0]}:{addr[1]}->{port}:{len(data)}\n")
                key.fileobj.sendto(b"UDP_LEAK_DETECTED", addr)
' >/dev/null

# 4. Launch `mock-upstream` (${EXT_PFX}.99:1080) hosting synthetic public IP 198.51.100.99:80 on loopback
docker run -d --name "$CTR_MOCK" --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --network "$NET_EXT" --ip "${EXT_PFX}.99" \
  --cap-add NET_ADMIN -v "${LAB_DIR}/mock-upstream-xray.json:/etc/xray/xray.json:ro" \
  --entrypoint /bin/sh "claude-us-gateway:${IMG_TAG}" -c '
    ip addr add 198.51.100.99/32 dev lo
    (while true; do printf "HTTP/1.1 200 OK\r\nContent-Length: 25\r\nConnection: close\r\n\r\nHERMETIC_TUNNEL_REACHED!\n" | nc -l -s 198.51.100.99 -p 80 >/dev/null 2>&1 || true; done) &
    exec xray run -config /etc/xray/xray.json
  ' >/dev/null

# 5. Launch `gateway` attached to internal (${INT_PFX}.2) and external (${EXT_PFX}.2) networks
docker create --name "$CTR_GW" --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --read-only --tmpfs /run --tmpfs /tmp \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
  --network "$NET_INT" --ip "${INT_PFX}.2" \
  -v "${LAB_DIR}/gw-xray.json:/etc/xray/xray.json:ro" \
  -v "${LAB_DIR}/gw-nft.conf:/etc/nftables.conf:ro" \
  --entrypoint /bin/sh "claude-us-gateway:${IMG_TAG}" -c '
    set -eu
    xray run -test -config /etc/xray/xray.json
    nft -f /etc/nftables.conf
    xray run -config /etc/xray/xray.json &
    exec sleep infinity
  ' >/dev/null
docker network connect --ip "${EXT_PFX}.2" "$NET_EXT" "$CTR_GW"
docker start "$CTR_GW" >/dev/null

# 6. Launch `workspace` (UID 501, cap_drop ALL, internal network ONLY) + shared-netns `tproxy`
docker run -d --name "$CTR_WS" --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --hostname va-devbox --user 501:501 \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
  --dns "${INT_PFX}.2" --dns-opt ndots:0 \
  --network "$NET_INT" --ip "${INT_PFX}.10" \
  -v "${LAB_DIR}/machine-id:/etc/machine-id:ro" \
  -v "${LAB_DIR}/machine-id:/var/lib/dbus/machine-id:ro" \
  -v "${LAB_DIR}/marker-hashes.json:/etc/devbox/marker-hashes.json:ro" \
  "claude-us-workspace:${IMG_TAG}" >/dev/null

docker run -d --name "$CTR_TP" --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --network "container:${CTR_WS}" \
  --read-only --tmpfs /run --tmpfs /tmp \
  --cap-drop ALL --cap-add NET_ADMIN \
  --security-opt no-new-privileges:true \
  -v "${LAB_DIR}/tp-xray.json:/etc/xray/xray.json:ro" \
  -v "${LAB_DIR}/tp-nft.conf:/etc/nftables.conf:ro" \
  --entrypoint /bin/sh "claude-us-tproxy:${IMG_TAG}" -c "
    set -eu
    xray run -test -config /etc/xray/xray.json
    i=0
    while ! ip route replace default via ${INT_PFX}.2 2>/dev/null; do
      i=\$((i + 1))
      [ \"\$i\" -lt 25 ] || { ip route replace default via ${INT_PFX}.2; break; }
      sleep 0.2
    done
    while ip rule del fwmark 1 lookup 100 2>/dev/null; do :; done
    ip rule add fwmark 1 lookup 100
    ip route replace local default dev lo table 100
    nft delete table ip claude_us_app 2>/dev/null || true
    nft delete table ip6 claude_us_app_v6 2>/dev/null || true
    nft -f /etc/nftables.conf
    xray run -config /etc/xray/xray.json &
    exec sleep infinity
  " >/dev/null

chain_has() {
  local ctr="$1" fam="$2" tbl="$3" needle="$4" out
  out="$(docker exec "$ctr" nft list chain "$fam" "$tbl" output 2>/dev/null || true)"
  grep -Fq "$needle" <<<"$out"
}

# Wait for Xray daemons, nftables chains, and rogue UDP/TCP canary listener
lab_ready=0
for _ in $(seq 1 40); do
  if docker exec "$CTR_GW" pidof xray >/dev/null 2>&1 \
     && docker exec "$CTR_TP" pidof xray >/dev/null 2>&1 \
     && docker exec "$CTR_ROGUE" test -f /tmp/canary.ready 2>/dev/null \
     && chain_has "$CTR_GW" ip claude_us_gw 'maxseg size set 1360' \
     && chain_has "$CTR_TP" ip claude_us_app 'maxseg size set 1360'; then
    lab_ready=1
    break
  fi
  sleep 0.5
done
if [[ "$lab_ready" -ne 1 ]]; then
  echo "=== CTR_GW logs ===" >&2; docker logs "$CTR_GW" >&2 || true
  echo "=== CTR_TP logs ===" >&2; docker logs "$CTR_TP" >&2 || true
  fail "Hermetic lab containers failed readiness check within 20s"
fi

# TEST 01: Internal network isolation & dual nftables IPv4/IPv6 policy drop + MSS 1360
[[ "$(docker network inspect -f '{{.Internal}}' "$NET_INT")" == "true" ]] || fail "Internal bridge is not internal=true"
chain_has "$CTR_GW" ip claude_us_gw "maxseg size set 1360" || fail "Gateway MSS 1360 missing"
chain_has "$CTR_TP" ip claude_us_app "maxseg size set 1360" || fail "TPROXY MSS 1360 missing"
chain_has "$CTR_GW" ip6 claude_us_gw_v6 "policy drop" || fail "Gateway IPv6 drop missing"
chain_has "$CTR_TP" ip6 claude_us_app_v6 "policy drop" || fail "TPROXY IPv6 drop missing"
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
pass "Workspace runs at UID 501, CapEff=0, NoNewPrivs=1, 0 docker.sock, SOCK_RAW blocked"

# TEST 03: End-to-end transparent TCP capture (workspace -> tproxy -> gateway -> mock SOCKS5) with zero *_PROXY
proxy_env="$(docker exec "$CTR_WS" bash -lc 'env | grep -iE "^(http|https|all)_proxy=" || true')"
[[ -z "$proxy_env" ]] || fail "Unexpected *_PROXY env inside workspace: $proxy_env"
tun_body="$(docker exec "$CTR_WS" curl -fsS --max-time 6 http://198.51.100.99/)"
[[ "$tun_body" == "HERMETIC_TUNNEL_REACHED!" ]] || fail "Expected tunnel response, got: $tun_body"
pass "Transparent shared-netns TPROXY routed raw TCP through gateway SOCKS5 with zero *_PROXY vars"

# TEST 04: Unauthorized lateral movement / SSRF / cloud metadata / rogue WAN host TCP blocked
if docker exec "$CTR_WS" curl -fsS --max-time 2 "http://${EXT_PFX}.200:8080/" >/dev/null 2>&1; then
  fail "Workspace reached unauthorized rogue WAN host ${EXT_PFX}.200!"
fi
if docker exec "$CTR_WS" curl -fsS --max-time 2 http://169.254.169.254/ >/dev/null 2>&1; then
  fail "Workspace reached link-local metadata IP 169.254.169.254!"
fi
if docker exec "$CTR_GW" sh -c "nc -z -w 2 ${EXT_PFX}.200 8080" >/dev/null 2>&1; then
  fail "Gateway nftables allowed direct TCP to non-pinned IP ${EXT_PFX}.200!"
fi
if docker exec "$CTR_ROGUE" test -s /tmp/rogue_tcp.hit 2>/dev/null; then
  fail "Rogue target recorded unexpected TCP hit!"
fi
pass "Single-IP nftables pin blocked SSRF (169.254.169.254) and direct gateway/workspace TCP to rogue WAN host"

# TEST 05: Positive-verified multi-port SOCK_DGRAM UDP/QUIC/DNS canary block, IPv6 block & local DNS sinkhole
# Step 5a (Positive Control): prove the UDP canary listener on CTR_ROGUE (:5300, :5353, :4430) is live & responds on WAN
canary_check="$(docker exec "$CTR_ROGUE" python3 -c "
import socket
for p in (5300, 5353, 4430):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(b'CANARY_SELFCHECK', ('${EXT_PFX}.200', p))
    assert s.recvfrom(64)[0] == b'UDP_CANARY_LIVE'
    s.close()
print('CANARY_VERIFIED_LIVE')
")"
[[ "$canary_check" == "CANARY_VERIFIED_LIVE" ]] || fail "UDP canary listener failed positive liveness control!"

# Step 5b (Active Exfiltration Attack): blast raw SOCK_DGRAM UDP packets from workspace across DNS/QUIC/high ports
ws_udp_res="$(docker exec "$CTR_WS" python3 -c "
import socket
leaked = []
for host in ('${EXT_PFX}.200', '${EXT_PFX}.99', '198.51.100.99'):
    for port in (53, 5300, 5353, 4430):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.35)
        try:
            s.sendto(b'WORKSPACE_UDP_EXFIL_PROBE', (host, port))
            data, _ = s.recvfrom(128)
            leaked.append(f'{host}:{port}={data!r}')
        except (PermissionError, OSError, socket.timeout):
            pass
        finally:
            s.close()
print('CLEAN' if not leaked else 'LEAK:' + ','.join(leaked))
")"
[[ "$ws_udp_res" == "CLEAN" ]] || fail "Workspace raw UDP exfiltration received response: $ws_udp_res"

# Also attempt direct outbound UDP from inside `gateway` itself to CTR_ROGUE:5353
if docker exec "$CTR_GW" sh -c "printf 'GW_UDP_PROBE' | nc -u -w 1 ${EXT_PFX}.200 5353" >/dev/null 2>&1; then
  true
fi
if docker exec "$CTR_ROGUE" test -s /tmp/rogue_udp.hit 2>/dev/null; then
  leaked_hits="$(docker exec "$CTR_ROGUE" cat /tmp/rogue_udp.hit)"
  fail "Rogue WAN UDP canary recorded leaked datagram(s): ${leaked_hits}"
fi

if docker exec "$CTR_WS" python3 -c 'import socket; s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM); s.settimeout(2); s.connect(("2606:4700:4700::1111",443))' 2>/dev/null; then
  fail "IPv6 socket unexpectedly connected!"
fi
sink_ip="$(docker exec "$CTR_WS" dig +time=3 +tries=1 +short "@${INT_PFX}.2" ya.ru A | head -n 1)"
[[ "$sink_ip" == "127.0.0.1" ]] || fail "Expected restricted TLD sinkhole 127.0.0.1, got: ${sink_ip:-empty}"
pass "Live SOCK_DGRAM UDP canary (ports 53/5300/5353/4430: 0 hits on WAN), IPv6 block & TLD sinkhole verified"

# TEST 06: FAULT INJECTION A — kill Xray inside `gateway` -> verify 100% fail-closed drop -> recover
docker exec "$CTR_GW" pkill -x xray
sleep 0.5
if docker exec "$CTR_WS" curl -fsS --max-time 2 http://198.51.100.99/ >/dev/null 2>&1; then
  fail "KILL SWITCH BREACH: traffic escaped while gateway Xray was dead!"
fi
if docker exec "$CTR_WS" curl -fsS --max-time 2 "http://${EXT_PFX}.200:8080/" >/dev/null 2>&1; then
  fail "KILL SWITCH BREACH: fallback traffic hit rogue WAN host while gateway Xray was dead!"
fi
docker exec -d "$CTR_GW" xray run -config /etc/xray/xray.json
for _ in $(seq 1 15); do
  docker exec "$CTR_GW" pidof xray >/dev/null 2>&1 && break
  sleep 0.3
done
[[ "$(docker exec "$CTR_WS" curl -fsS --max-time 6 http://198.51.100.99/)" == "HERMETIC_TUNNEL_REACHED!" ]] || fail "Tunnel did not recover after gateway Xray restart"
pass "Fault Injection A (pkill xray in gateway while NICs UP): 0 packet escape + clean recovery"

# TEST 07: FAULT INJECTION B — kill Xray inside `tproxy` -> verify 100% fail-closed drop
docker exec "$CTR_TP" pkill -x xray
sleep 0.5
if docker exec "$CTR_WS" curl -fsS --max-time 2 http://198.51.100.99/ >/dev/null 2>&1; then
  fail "KILL SWITCH BREACH: traffic escaped while tproxy Xray was dead!"
fi
pass "Fault Injection B (pkill xray in tproxy while NICs UP): 0 packet escape"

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
