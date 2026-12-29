#!/bin/sh
set -eu

xray run -test -config /etc/xray/xray.json
ip route replace default via 172.30.50.2
ip rule show | grep -q 'fwmark 0x1 lookup 100' || ip rule add fwmark 1 lookup 100
ip route show table 100 | grep -q '^local default dev lo ' || ip route add local default dev lo table 100
nft delete table ip claude_us_app 2>/dev/null || true
nft delete table ip6 claude_us_app_v6 2>/dev/null || true
nft -f /etc/nftables.conf

exec xray run -config /etc/xray/xray.json
