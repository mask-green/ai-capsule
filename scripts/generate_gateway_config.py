#!/usr/bin/env python3
"""Render containers/gateway/xray.json (0600) and nftables.conf (0644) from config/.relay-client.json.

Enforces:
- Strict IPv4 literal validation for the nftables hardware kill switch (single allowed IP:port).
- Local DNS sinkhole (127.0.0.1) + outbound blackhole for restricted TLDs and external IP-leak probes.
- Tunnel-only TCP DNS (tcp://1.1.1.1:53) over VLESS+REALITY with TCP keepalive (30s/15s) and MSS=1360.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import shutil
import sys
import uuid
from pathlib import Path

ROOT = Path(os.environ.get("CAPSULE_ROOT", Path(__file__).resolve().parent.parent))
DEFAULT_RELAY = ROOT / "config" / ".relay-client.json"
if not DEFAULT_RELAY.is_file() and (ROOT / ".relay-client.json").is_file():
    DEFAULT_RELAY = ROOT / ".relay-client.json"

RELAY_FILE = Path(os.environ.get("CAPSULE_RELAY_FILE", DEFAULT_RELAY))
TRANSIT_FILE = Path(os.environ.get("CAPSULE_TRANSIT_FILE", ROOT / "config" / ".transit.json"))
OUT_XRAY = Path(os.environ.get("CAPSULE_OUT_XRAY", ROOT / "containers" / "gateway" / "xray.json"))
NFT_TEMPLATE = ROOT / "containers" / "gateway" / "nftables.conf.template"
OUT_NFT = Path(os.environ.get("CAPSULE_OUT_NFT", ROOT / "containers" / "gateway" / "nftables.conf"))
RFC7748_EXAMPLE_PUBKEY = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"


def require_ipv4_and_port(label: str, addr: str, port_val) -> tuple[str, int]:
    try:
        ip_obj = ipaddress.IPv4Address(str(addr).strip())
    except Exception as exc:
        raise ValueError(f"{label} address must be a literal IPv4 address for nftables kill switch (got {addr!r})") from exc
    port = int(port_val)
    if not (1 <= port <= 65535):
        raise ValueError(f"{label} port out of range: {port}")
    return str(ip_obj), port


def validate_vless_reality_peer(label: str, peer: dict) -> None:
    try:
        uuid.UUID(str(peer.get("uuid", "")).strip())
    except Exception as exc:
        raise ValueError(f"{label} uuid must be a valid UUID (got {peer.get('uuid')!r})") from exc

    pk = str(peer.get("publicKey", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{43,44}=?", pk):
        raise ValueError(
            f"{label} publicKey must be a 32-byte X25519 URL-safe base64 key (generate via 'xray x25519', got {pk!r})"
        )
    padded = pk + "=" * ((4 - len(pk) % 4) % 4)
    try:
        raw_pk = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise ValueError(f"{label} publicKey is not valid URL-safe base64: {pk!r}") from exc
    if len(raw_pk) != 32:
        raise ValueError(f"{label} publicKey decoded to {len(raw_pk)} bytes (expected 32-byte X25519 key)")
    if pk.rstrip("=") == RFC7748_EXAMPLE_PUBKEY:
        print(
            f"NOTE: {label} uses RFC 7748 example publicKey — replace with your real 'xray x25519' publicKey before live traffic.",
            file=sys.stderr,
        )

    sid = str(peer.get("shortId", "")).strip()
    if len(sid) > 16 or len(sid) % 2 != 0 or (sid and not re.fullmatch(r"[0-9a-fA-F]+", sid)):
        raise ValueError(f"{label} shortId must be even-length hex (0-16 hex chars, got {sid!r})")


def build_configs(cp: dict, transit: dict | None = None) -> tuple[dict, str]:
    validate_vless_reality_peer("relay", cp)
    relay_ip, relay_port = require_ipv4_and_port("relay", cp["address"], cp["port"])
    egress_ip, egress_port = relay_ip, relay_port
    if transit:
        validate_vless_reality_peer("transit", transit)
        egress_ip, egress_port = require_ipv4_and_port("transit", transit["address"], transit["port"])

    config = {
        "log": {"loglevel": "warning"},
        "dns": {
            "tag": "internal-dns",
            "queryStrategy": "UseIPv4",
            "disableFallback": False,
            "hosts": {
                "domain:ru": "127.0.0.1",
                "domain:su": "127.0.0.1",
                "domain:xn--p1ai": "127.0.0.1",
                "domain:by": "127.0.0.1",
                "domain:ip.net.coffee": "127.0.0.1",
                "domain:ip138.com": "127.0.0.1",
                "domain:ip.cn": "127.0.0.1",
            },
            "servers": [
                "tcp://1.1.1.1:53",
                "tcp://1.0.0.1:53",
                "tcp://8.8.8.8:53",
            ],
        },
        "inbounds": [
            {
                "tag": "dns-in",
                "listen": "172.30.50.2",
                "port": 53,
                "protocol": "tunnel",
                "settings": {"address": "1.1.1.1", "port": 53, "network": "tcp,udp"},
            },
            {
                "tag": "explicit-socks",
                "listen": "172.30.50.2",
                "port": 1080,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": True},
            },
            {
                "tag": "host-socks",
                "listen": "0.0.0.0",
                "port": 18085,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": True},
            },
        ],
        "outbounds": [
            {"tag": "deny", "protocol": "blackhole", "settings": {}},
            {"tag": "dns-out", "protocol": "dns", "settings": {}},
            {
                "tag": "us-vless-reality",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": relay_ip,
                            "port": relay_port,
                            "users": [
                                {
                                    "id": cp["uuid"],
                                    "encryption": "none",
                                    "flow": cp.get("flow", "xtls-rprx-vision"),
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": {
                    "network": cp.get("network", "raw"),
                    "security": "reality",
                    "realitySettings": {
                        "fingerprint": cp.get("fingerprint", "firefox"),
                        "serverName": cp["serverName"],
                        "publicKey": cp["publicKey"],
                        "shortId": cp["shortId"],
                        "spiderX": cp.get("spiderX", "/en-us/"),
                    },
                    "sockopt": {
                        "mark": 255,
                        "domainStrategy": "UseIPv4",
                        "tcpKeepAliveIdle": 30,
                        "tcpKeepAliveInterval": 15,
                        **({"dialerProxy": "transit-hop"} if transit else {}),
                    },
                },
            },
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out"},
                {"type": "field", "inboundTag": ["internal-dns"], "network": "tcp", "outboundTag": "us-vless-reality"},
                {
                    "type": "field",
                    "ip": [
                        "0.0.0.0/8",
                        "127.0.0.0/8",
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "100.64.0.0/10",
                        "169.254.0.0/16",
                        "224.0.0.0/4",
                        "::/0",
                    ],
                    "outboundTag": "deny",
                },
                {"type": "field", "network": "udp", "outboundTag": "deny"},
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "deny"},
                {
                    "type": "field",
                    "domain": [
                        "domain:ru",
                        "domain:su",
                        "domain:xn--p1ai",
                        "domain:by",
                        "domain:ip.net.coffee",
                        "domain:ip138.com",
                        "domain:ip.cn",
                    ],
                    "outboundTag": "deny",
                },
                {
                    "type": "field",
                    "inboundTag": ["explicit-socks", "host-socks"],
                    "network": "tcp",
                    "outboundTag": "us-vless-reality",
                },
                {"type": "field", "network": "tcp,udp", "outboundTag": "deny"},
            ],
        },
    }

    if transit:
        t_stream = {
            "network": transit.get("network", "grpc"),
            "security": "reality",
            "realitySettings": {
                "fingerprint": transit.get("fingerprint", "firefox"),
                "serverName": transit["serverName"],
                "publicKey": transit["publicKey"],
                "shortId": transit["shortId"],
                "spiderX": transit.get("spiderX", "/"),
            },
            "sockopt": {
                "mark": 255,
                "domainStrategy": "UseIPv4",
                "tcpKeepAliveIdle": 30,
                "tcpKeepAliveInterval": 15,
            },
        }
        if t_stream["network"] == "grpc":
            t_stream["grpcSettings"] = {
                "serviceName": transit.get("serviceName", "grpc"),
                "multiMode": transit.get("mode", "gun") == "multi",
            }
        config["outbounds"].append(
            {
                "tag": "transit-hop",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": egress_ip,
                            "port": egress_port,
                            "users": [{"id": transit["uuid"], "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": t_stream,
            }
        )

    nft_tpl = NFT_TEMPLATE.read_text(encoding="utf-8")
    nft_rendered = nft_tpl.replace("__RELAY_EGRESS_IP__", egress_ip).replace("__RELAY_EGRESS_PORT__", str(egress_port))
    return config, nft_rendered


def main() -> int:
    if not RELAY_FILE.is_file():
        print(
            f"ERROR: Missing {RELAY_FILE}. Copy config/relay-client.example.json -> config/.relay-client.json first.",
            file=sys.stderr,
        )
        return 1
    cp = json.loads(RELAY_FILE.read_text(encoding="utf-8"))
    transit = json.loads(TRANSIT_FILE.read_text(encoding="utf-8")) if TRANSIT_FILE.is_file() else None
    try:
        xray_cfg, nft_cfg = build_configs(cp, transit)
    except (KeyError, ValueError) as exc:
        print(f"ERROR: Invalid relay configuration: {exc}", file=sys.stderr)
        return 1

    for out_p in (OUT_XRAY, OUT_NFT):
        if out_p.is_dir() and not out_p.is_symlink():
            shutil.rmtree(out_p)
    OUT_XRAY.parent.mkdir(parents=True, exist_ok=True)
    OUT_XRAY.write_text(json.dumps(xray_cfg, indent=2) + "\n", encoding="utf-8")
    os.chmod(OUT_XRAY, 0o600)

    OUT_NFT.write_text(nft_cfg, encoding="utf-8")
    os.chmod(OUT_NFT, 0o644)
    print("GATEWAY_XRAY_AND_NFTABLES_WRITTEN_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
