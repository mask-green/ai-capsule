#!/bin/sh
set -eu

xray run -test -config /etc/xray/xray.json
nft delete table ip claude_us_gw 2>/dev/null || true
nft delete table ip6 claude_us_gw_v6 2>/dev/null || true
nft -f /etc/nftables.conf

exec xray run -config /etc/xray/xray.json
