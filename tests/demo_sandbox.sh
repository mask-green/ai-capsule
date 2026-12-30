#!/usr/bin/env bash
# Zero-Relay, Zero-Token Evaluation Sandbox (`make demo` / `./bin/capsule-us demo`)
#
# Safety guarantees:
#   - Dynamically selects two unused /24 subnets so it never collides with existing Docker bridges.
#   - Stamps every created container & network with a unique `ai.capsule.run_id=<RUN_ID>` label and cleans up
#     STRICTLY resources carrying that exact run label (never touches pre-existing or foreign Docker resources).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WALKTHROUGH_ONLY=0
for arg in "$@"; do
  [[ "$arg" == "--walkthrough" || "$arg" == "--non-interactive" ]] && WALKTHROUGH_ONLY=1
done

RUN_ID="demo-$$-$(date +%s)"
RUN_LABEL="ai.capsule.run_id=${RUN_ID}"
DEMO_DIR="$(mktemp -d /tmp/capsule-demo-lab.XXXXXX)"
NET_INT="capsule_demo_int_$$"
NET_EXT="capsule_demo_ext_$$"
CTR_MOCK="capsule-demo-mock-$$"
CTR_GW="capsule-demo-gw-$$"
CTR_WS="capsule-demo-ws-$$"
CTR_TP="capsule-demo-tp-$$"

CYAN=$'\033[0;36m'
GREEN=$'\033[0;32m'
YELLOW=$'\033[1;33m'
BOLD=$'\033[1m'
NC=$'\033[0m'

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
  rm -rf "$DEMO_DIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT

for res_name in "$CTR_TP" "$CTR_WS" "$CTR_GW" "$CTR_MOCK"; do
  if docker container inspect "$res_name" >/dev/null 2>&1; then
    echo "ERROR: Refusing to overwrite pre-existing container '${res_name}'" >&2
    exit 1
  fi
done
for net_name in "$NET_INT" "$NET_EXT"; do
  if docker network inspect "$net_name" >/dev/null 2>&1; then
    echo "ERROR: Refusing to overwrite pre-existing network '${net_name}'" >&2
    exit 1
  fi
done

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

SUBNET_PAIR="$(python3 - << 'PY_SUB'
import ipaddress, json, subprocess
net_ids = subprocess.check_output(["docker", "network", "ls", "-q"], text=True).split()
used = []
if net_ids:
    for n in json.loads(subprocess.check_output(["docker", "network", "inspect", *net_ids], text=True)):
        for cfg in (n.get("IPAM") or {}).get("Config") or []:
            if cfg.get("Subnet"):
                try: used.append(ipaddress.ip_network(cfg["Subnet"], strict=False))
                except ValueError: pass
for third in range(62, 250, 2):
    c1, c2 = ipaddress.ip_network(f"172.30.{third}.0/24"), ipaddress.ip_network(f"172.30.{third + 1}.0/24")
    if not any(c1.overlaps(u) or c2.overlaps(u) for u in used):
        print(f"172.30.{third}|172.30.{third + 1}")
        break
else:
    raise SystemExit("No free 172.30.x.0/24 subnet pair available")
PY_SUB
)"
INT_PFX="${SUBNET_PAIR%%|*}"
EXT_PFX="${SUBNET_PAIR#*|}"

echo -e "${BOLD}=== AI Capsule Zero-Relay Evaluation Sandbox (Isolated Demo Contour) ===${NC}"
echo -e "${CYAN}Note:${NC} Runs on disposable label-scoped networks (${INT_PFX}.0/24 / ${EXT_PFX}.0/24); production profile untouched.\n"

docker network create --internal --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --subnet "${INT_PFX}.0/24" --gateway "${INT_PFX}.1" "$NET_INT" >/dev/null
docker network create --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --subnet "${EXT_PFX}.0/24" --gateway "${EXT_PFX}.1" "$NET_EXT" >/dev/null

cat > "${DEMO_DIR}/mock-relay.json" << EOF
{
  "protocol": "socks",
  "address": "${EXT_PFX}.99",
  "port": 1080
}
EOF

CAPSULE_RELAY_FILE="${DEMO_DIR}/mock-relay.json" \
CAPSULE_OUT_XRAY="${DEMO_DIR}/gw-xray.json" \
CAPSULE_OUT_NFT="${DEMO_DIR}/gw-nft.conf" \
  python3 "${ROOT}/scripts/generate_gateway_config.py" >/dev/null

python3 - "${DEMO_DIR}" "${ROOT}" "${INT_PFX}" "${EXT_PFX}" << 'PY'
import pathlib, sys
d, root, int_pfx, ext_pfx = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3], sys.argv[4]
for fn in ("gw-xray.json", "gw-nft.conf"):
    p = d / fn
    p.write_text(p.read_text(encoding="utf-8").replace("172.30.50.", f"{int_pfx}.").replace("172.30.51.", f"{ext_pfx}."), encoding="utf-8")
for src_rel, dst in (("containers/tproxy/xray.json", "tp-xray.json"), ("containers/tproxy/nftables.conf", "tp-nft.conf")):
    (d / dst).write_text((root / src_rel).read_text(encoding="utf-8").replace("172.30.50.", f"{int_pfx}."), encoding="utf-8")
(d / "machine-id").write_text("fedcba9876543210fedcba9876543210\n", encoding="utf-8")
(d / "marker-hashes.json").write_text('{"salt":"demo:","hashes":[]}\n', encoding="utf-8")
(d / "mock-xray.json").write_text('{"log":{"loglevel":"warning"},"inbounds":[{"listen":"0.0.0.0","port":1080,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"protocol":"freedom","settings":{}}]}\n', encoding="utf-8")
for p in d.iterdir():
    p.chmod(0o644)
PY

docker run -d --name "$CTR_MOCK" --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --network "$NET_EXT" --ip "${EXT_PFX}.99" \
  --cap-add NET_ADMIN -v "${DEMO_DIR}/mock-xray.json:/etc/xray/xray.json:ro" \
  --entrypoint /bin/sh claude-us-gateway:local -c '
    ip addr add 198.51.100.99/32 dev lo
    (while true; do printf "HTTP/1.1 200 OK\r\nContent-Length: 44\r\nConnection: close\r\n\r\n{\"egress\":\"198.51.100.99\",\"mode\":\"DEMO_OK\"}\n" | nc -l -s 198.51.100.99 -p 80 >/dev/null 2>&1 || true; done) &
    exec xray run -config /etc/xray/xray.json
  ' >/dev/null

docker create --name "$CTR_GW" --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --read-only --tmpfs /run --tmpfs /tmp \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
  --network "$NET_INT" --ip "${INT_PFX}.2" \
  -v "${DEMO_DIR}/gw-xray.json:/etc/xray/xray.json:ro" \
  -v "${DEMO_DIR}/gw-nft.conf:/etc/nftables.conf:ro" \
  --entrypoint /bin/sh claude-us-gateway:local -c '
    set -eu; nft -f /etc/nftables.conf; xray run -config /etc/xray/xray.json & exec sleep infinity
  ' >/dev/null
docker network connect --ip "${EXT_PFX}.2" "$NET_EXT" "$CTR_GW"
docker start "$CTR_GW" >/dev/null

docker run -d --name "$CTR_WS" --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --hostname demo-devbox --user 501:501 \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
  --dns "${INT_PFX}.2" --dns-opt ndots:0 \
  --network "$NET_INT" --ip "${INT_PFX}.10" \
  -v "${DEMO_DIR}/machine-id:/etc/machine-id:ro" \
  -v "${DEMO_DIR}/machine-id:/var/lib/dbus/machine-id:ro" \
  -v "${DEMO_DIR}/marker-hashes.json:/etc/devbox/marker-hashes.json:ro" \
  claude-us-workspace:local >/dev/null

docker run -d --name "$CTR_TP" --label "ai.capsule.ephemeral=true" --label "$RUN_LABEL" \
  --network "container:${CTR_WS}" \
  --read-only --tmpfs /run --tmpfs /tmp \
  --cap-drop ALL --cap-add NET_ADMIN \
  --security-opt no-new-privileges:true \
  -v "${DEMO_DIR}/tp-xray.json:/etc/xray/xray.json:ro" \
  -v "${DEMO_DIR}/tp-nft.conf:/etc/nftables.conf:ro" \
  --entrypoint /bin/sh claude-us-tproxy:local -c "
    set -eu
    i=0
    while ! ip route replace default via ${INT_PFX}.2 2>/dev/null; do
      i=\$((i + 1))
      [ \"\$i\" -lt 25 ] || { ip route replace default via ${INT_PFX}.2; break; }
      sleep 0.2
    done
    while ip rule del fwmark 1 lookup 100 2>/dev/null; do :; done
    ip rule add fwmark 1 lookup 100
    ip route replace local default dev lo table 100
    nft -f /etc/nftables.conf
    xray run -config /etc/xray/xray.json &
    exec sleep infinity
  " >/dev/null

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
echo "  \$ dig +short @${INT_PFX}.2 ya.ru A"
printf "  -> %s\n\n" "$(docker exec "$CTR_WS" dig +time=3 +tries=1 +short "@${INT_PFX}.2" ya.ru A | head -n 1)"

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

echo -e "${GREEN}${BOLD}Demo walkthrough complete — tearing down label-scoped evaluation lab.${NC}"
