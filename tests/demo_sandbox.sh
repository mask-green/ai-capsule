#!/usr/bin/env bash
# Zero-Relay, Zero-Token Evaluation Sandbox (`make demo` / `./bin/capsule-us demo`)
#
# Boots an isolated, disposable 4-container evaluation lab (172.30.62.0/24 internal + 172.30.63.0/24 local mock WAN)
# so developers and reviewers can evaluate AI Capsule's live UX, shared-netns TPROXY, dual nftables kill switch,
# and CLI/hook guards immediately after `git clone` — WITHOUT configuring an external relay, WITHOUT real OAuth tokens,
# and WITHOUT weakening the production `compose.yaml` / `capsule-us up` fail-closed profile.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WALKTHROUGH_ONLY=0
for arg in "$@"; do
  [[ "$arg" == "--walkthrough" || "$arg" == "--non-interactive" ]] && WALKTHROUGH_ONLY=1
done

DEMO_DIR="$(mktemp -d /tmp/capsule-demo-lab.XXXXXX)"
NET_INT="capsule_demo_int"
NET_EXT="capsule_demo_ext"
CTR_MOCK="capsule-demo-mock"
CTR_GW="capsule-demo-gw"
CTR_WS="capsule-demo-ws"
CTR_TP="capsule-demo-tp"

CYAN=$'\033[0;36m'
GREEN=$'\033[0;32m'
YELLOW=$'\033[1;33m'
BOLD=$'\033[1m'
NC=$'\033[0m'

cleanup() {
  docker rm -f "$CTR_TP" "$CTR_WS" "$CTR_GW" "$CTR_MOCK" >/dev/null 2>&1 || true
  docker network rm "$NET_INT" "$NET_EXT" >/dev/null 2>&1 || true
  rm -rf "$DEMO_DIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT

for img_pair in "claude-us-gateway:local:containers/gateway" \
                "claude-us-tproxy:local:containers/tproxy" \
                "claude-us-workspace:local:containers/workspace"; do
  img="${img_pair%:*}"
  ctx="${img_pair##*:}"
  if ! docker image inspect "$img" >/dev/null 2>&1; then
    echo -e "${CYAN}Building ${img} (${ctx})...${NC}"
    docker build -t "$img" "${ROOT}/${ctx}"
  fi
done

docker rm -f "$CTR_TP" "$CTR_WS" "$CTR_GW" "$CTR_MOCK" >/dev/null 2>&1 || true
docker network rm "$NET_INT" "$NET_EXT" >/dev/null 2>&1 || true

echo -e "${BOLD}=== AI Capsule Zero-Relay Evaluation Sandbox (Isolated Demo Contour) ===${NC}"
echo -e "${CYAN}Note:${NC} Runs on disposable networks (${NET_INT} / ${NET_EXT}); production profile remains untouched.\n"

docker network create --internal --subnet 172.30.62.0/24 --gateway 172.30.62.1 "$NET_INT" >/dev/null
docker network create --subnet 172.30.63.0/24 --gateway 172.30.63.1 "$NET_EXT" >/dev/null

cat > "${DEMO_DIR}/mock-relay.json" << 'EOF'
{
  "protocol": "socks",
  "address": "172.30.63.99",
  "port": 1080
}
EOF

CAPSULE_RELAY_FILE="${DEMO_DIR}/mock-relay.json" \
CAPSULE_OUT_XRAY="${DEMO_DIR}/gw-xray.json" \
CAPSULE_OUT_NFT="${DEMO_DIR}/gw-nft.conf" \
  python3 "${ROOT}/scripts/generate_gateway_config.py" >/dev/null

python3 - "${DEMO_DIR}" "${ROOT}" << 'PY'
import pathlib, sys
d, root = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
for fn in ("gw-xray.json", "gw-nft.conf"):
    p = d / fn
    p.write_text(p.read_text(encoding="utf-8").replace("172.30.50.", "172.30.62.").replace("172.30.51.", "172.30.63."), encoding="utf-8")
for src_rel, dst in (("containers/tproxy/xray.json", "tp-xray.json"), ("containers/tproxy/nftables.conf", "tp-nft.conf")):
    (d / dst).write_text((root / src_rel).read_text(encoding="utf-8").replace("172.30.50.", "172.30.62."), encoding="utf-8")
(d / "machine-id").write_text("fedcba9876543210fedcba9876543210\n", encoding="utf-8")
(d / "marker-hashes.json").write_text('{"salt":"demo:","hashes":[]}\n', encoding="utf-8")
(d / "mock-xray.json").write_text('{"log":{"loglevel":"warning"},"inbounds":[{"listen":"0.0.0.0","port":1080,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"protocol":"freedom","settings":{}}]}\n', encoding="utf-8")
for p in d.iterdir():
    p.chmod(0o644)
PY

docker run -d --name "$CTR_MOCK" --network "$NET_EXT" --ip 172.30.63.99 \
  --cap-add NET_ADMIN -v "${DEMO_DIR}/mock-xray.json:/etc/xray/xray.json:ro" \
  --entrypoint /bin/sh claude-us-gateway:local -c '
    ip addr add 198.51.100.99/32 dev lo
    (while true; do printf "HTTP/1.1 200 OK\r\nContent-Length: 44\r\nConnection: close\r\n\r\n{\"egress\":\"198.51.100.99\",\"mode\":\"DEMO_OK\"}\n" | nc -l -s 198.51.100.99 -p 80 >/dev/null 2>&1 || true; done) &
    exec xray run -config /etc/xray/xray.json
  ' >/dev/null

docker create --name "$CTR_GW" \
  --read-only --tmpfs /run --tmpfs /tmp \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
  --network "$NET_INT" --ip 172.30.62.2 \
  -v "${DEMO_DIR}/gw-xray.json:/etc/xray/xray.json:ro" \
  -v "${DEMO_DIR}/gw-nft.conf:/etc/nftables.conf:ro" \
  --entrypoint /bin/sh claude-us-gateway:local -c '
    set -eu; nft -f /etc/nftables.conf; xray run -config /etc/xray/xray.json & exec sleep infinity
  ' >/dev/null
docker network connect --ip 172.30.63.2 "$NET_EXT" "$CTR_GW"
docker start "$CTR_GW" >/dev/null

docker run -d --name "$CTR_WS" \
  --hostname demo-devbox --user 501:501 \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
  --dns 172.30.62.2 --dns-opt ndots:0 \
  --network "$NET_INT" --ip 172.30.62.10 \
  -v "${DEMO_DIR}/machine-id:/etc/machine-id:ro" \
  -v "${DEMO_DIR}/machine-id:/var/lib/dbus/machine-id:ro" \
  -v "${DEMO_DIR}/marker-hashes.json:/etc/devbox/marker-hashes.json:ro" \
  claude-us-workspace:local >/dev/null

docker run -d --name "$CTR_TP" \
  --network "container:${CTR_WS}" \
  --read-only --tmpfs /run --tmpfs /tmp \
  --cap-drop ALL --cap-add NET_ADMIN \
  --security-opt no-new-privileges:true \
  -v "${DEMO_DIR}/tp-xray.json:/etc/xray/xray.json:ro" \
  -v "${DEMO_DIR}/tp-nft.conf:/etc/nftables.conf:ro" \
  --entrypoint /bin/sh claude-us-tproxy:local -c '
    set -eu
    ip route replace default via 172.30.62.2
    ip rule add fwmark 1 lookup 100 2>/dev/null || true
    ip route add local default dev lo table 100 2>/dev/null || true
    nft -f /etc/nftables.conf
    xray run -config /etc/xray/xray.json &
    exec sleep infinity
  ' >/dev/null

for _ in $(seq 1 25); do
  if docker exec "$CTR_GW" pidof xray >/dev/null 2>&1 && docker exec "$CTR_TP" pidof xray >/dev/null 2>&1; then
    break
  fi
  sleep 0.4
done

echo -e "${GREEN}[1/4] Transparent TPROXY Egress (zero *_PROXY env vars):${NC}"
echo "  \$ curl -s http://198.51.100.99/"
printf "  -> %s\n\n" "$(docker exec "$CTR_WS" curl -fsS --max-time 5 http://198.51.100.99/)"

echo -e "${GREEN}[2/4] Local DNS Sinkhole for Restricted TLDs (zero external packets):${NC}"
echo "  \$ dig +short @172.30.62.2 ya.ru A"
printf "  -> %s\n\n" "$(docker exec "$CTR_WS" dig +time=3 +tries=1 +short @172.30.62.2 ya.ru A | head -n 1)"

echo -e "${GREEN}[3/4] Existence-Checked CLI Binary Guard (claude-cli-guard):${NC}"
echo "  \$ DISABLE_TELEMETRY=0 claude --version"
rc_guard=0
guard_msg="$(docker exec "$CTR_WS" bash -lc 'DISABLE_TELEMETRY=0 claude --version' 2>&1)" || rc_guard=$?
printf "  -> exit=%d | %s\n\n" "$rc_guard" "$(printf '%s' "$guard_msg" | grep 'BLOCKED:' | sed 's/^[[:space:]]*//')"

echo -e "${GREEN}[4/4] Live Kill-Switch Fault Injection (killing xray inside gateway while NICs remain UP):${NC}"
docker exec "$CTR_GW" pkill -x xray
sleep 0.4
if docker exec "$CTR_WS" curl -fsS --max-time 2 http://198.51.100.99/ >/dev/null 2>&1; then
  echo "  -> ERROR: traffic escaped!"
  exit 1
else
  echo "  -> PASS: 100% packet drop while gateway xray is stopped (fail-closed verified)"
fi
docker exec -d "$CTR_GW" xray run -config /etc/xray/xray.json
sleep 0.6
printf "  -> Recovered after xray restart: %s\n\n" "$(docker exec "$CTR_WS" curl -fsS --max-time 5 http://198.51.100.99/)"

if [[ "$WALKTHROUGH_ONLY" -eq 0 && -t 0 && -t 1 ]]; then
  echo -e "${YELLOW}${BOLD}Entering interactive evaluation shell (type 'exit' to tear down disposable demo containers):${NC}"
  echo -e "Try running: ${CYAN}claude -p test${NC}, ${CYAN}curl -s http://198.51.100.99/${NC}, or ${CYAN}cat /proc/self/status | grep -E 'CapEff|NoNewPrivs'${NC}\n"
  docker exec -it -w /workspace "$CTR_WS" /bin/bash -l || true
fi

echo -e "${GREEN}${BOLD}Demo walkthrough complete — tearing down disposable evaluation lab.${NC}"
