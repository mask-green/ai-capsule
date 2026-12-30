#!/bin/sh
set -eu

xray run -test -config /etc/xray/xray.json
i=0
while ! ip route replace default via 172.30.50.2 2>/dev/null; do
  i=$((i + 1))
  [ "$i" -lt 25 ] || { ip route replace default via 172.30.50.2; break; }
  sleep 0.2
done
while ip rule del fwmark 1 lookup 100 2>/dev/null; do :; done
ip rule add fwmark 1 lookup 100
ip route replace local default dev lo table 100
nft delete table ip claude_us_app 2>/dev/null || true
nft delete table ip6 claude_us_app_v6 2>/dev/null || true
nft -f /etc/nftables.conf

exec xray run -config /etc/xray/xray.json
