#!/usr/bin/env bash
# Server-side IP-pin watchdog (runs every 60s via systemd timer).
# Probes https://1.1.1.1/cdn-cgi/trace over local relay SOCKS5 (127.0.0.1:18086).
# On 2 consecutive non-pinned IP or non-US responses (3s apart), stops the relay container fail-closed.
set -uo pipefail

EXPECTED_IP="${EXPECTED_IP:-198.51.100.42}"
EXPECTED_LOC="${EXPECTED_LOC:-US}"
RELAY_CONTAINER="${RELAY_CONTAINER:-capsule-us-relay}"
WATCHDOG_SOCKS="${WATCHDOG_SOCKS:-127.0.0.1:18086}"
LOG_FILE="${LOG_FILE:-/var/log/capsule-ip-guard.log}"
FAIL_STATE="/run/capsule-ip-guard.empty-streak"
TG_ENV_FILE="${TG_ENV_FILE:-/etc/capsule-watch.env}"

ts() { date -u "+%Y-%m-%d %H:%M:%S UTC"; }

send_alert() {
  local text="$1"
  [[ -r "$TG_ENV_FILE" ]] || return 0
  # shellcheck disable=SC1090
  source "$TG_ENV_FILE"
  [[ -n "${TG_TOKEN:-}" && -n "${TG_CHAT_ID:-}" ]] || return 0
  printf '%s' "$text" | curl --config /dev/fd/3 -fsS --max-time 10 -X POST \
    -d "chat_id=${TG_CHAT_ID}" -d "parse_mode=HTML" --data-urlencode text@- >/dev/null 2>&1 \
    3< <(printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$TG_TOKEN") || true
}

if [[ "$(docker inspect -f '{{.State.Running}}' "$RELAY_CONTAINER" 2>/dev/null || echo false)" != "true" ]]; then
  exit 0
fi

probe_once() {
  local out ip loc
  out="$(curl -fsS --max-time 8 --socks5-hostname "$WATCHDOG_SOCKS" https://1.1.1.1/cdn-cgi/trace 2>/dev/null || true)"
  [[ -n "$out" ]] || { echo "EMPTY"; return 0; }
  ip="$(awk -F= '/^ip=/ {print $2; exit}' <<<"$out")"
  loc="$(awk -F= '/^loc=/ {print $2; exit}' <<<"$out")"
  printf '%s|%s' "$ip" "$loc"
}

res1="$(probe_once)"
if [[ "$res1" == "EMPTY" ]]; then
  streak=0
  [[ -f "$FAIL_STATE" ]] && streak="$(cat "$FAIL_STATE" 2>/dev/null || echo 0)"
  streak=$((streak + 1))
  printf '%s\n' "$streak" > "$FAIL_STATE"
  if [[ "$streak" -eq 3 ]]; then
    echo "[$(ts)] WARNING | 3 consecutive empty trace probes on ${WATCHDOG_SOCKS}" >> "$LOG_FILE"
    send_alert "[WARN] <b>AI Capsule Relay WARNING</b>: 3 consecutive timeout probes on ${RELAY_CONTAINER}"
  fi
  exit 0
fi

if [[ -f "$FAIL_STATE" ]]; then
  prev="$(cat "$FAIL_STATE" 2>/dev/null || echo 0)"
  rm -f "$FAIL_STATE"
  if [[ "${prev:-0}" -ge 3 ]]; then
    echo "[$(ts)] RESOLVED | upstream connectivity restored (${res1})" >> "$LOG_FILE"
    send_alert "[OK] <b>AI Capsule Relay RESOLVED</b>: upstream trace restored (<code>${res1}</code>)"
  fi
fi

if [[ "$res1" == "${EXPECTED_IP}|${EXPECTED_LOC}" ]]; then
  exit 0
fi

# Confirm mismatch once after 3s to eliminate false positives on mid-handshake resets
sleep 3
res2="$(probe_once)"
if [[ "$res2" != "EMPTY" && "$res2" != "${EXPECTED_IP}|${EXPECTED_LOC}" ]]; then
  docker stop "$RELAY_CONTAINER" >/dev/null 2>&1 || true
  echo "[$(ts)] CRITICAL | IP DRIFT DETECTED (${res1} -> ${res2}, expected ${EXPECTED_IP}|${EXPECTED_LOC}) — relay stopped fail-closed!" >> "$LOG_FILE"
  send_alert "[CRITICAL] <b>AI Capsule Relay FAIL-CLOSED</b>
Detected egress drift: <code>${res2}</code> (expected <code>${EXPECTED_IP}|${EXPECTED_LOC}</code>).
Container <code>${RELAY_CONTAINER}</code> stopped immediately."
  exit 2
fi
