#!/usr/bin/env python3
"""Initialize persistent hardware & content-guard identity files for a new AI Capsule instance.

1. Generates containers/workspace/machine-id (32 lowercase hex chars, mounted :ro to /etc/machine-id & /var/lib/dbus/machine-id).
2. Generates a locally-administered unicast MAC address (02:xx:xx:xx:xx:xx) and writes it to .env.
3. Optionally compiles custom forbidden infrastructure tokens into one-way salted SHA-256 16-hex prefixes
   (containers/workspace/marker-hashes.json) so zero plaintext infrastructure strings ever reside inside the container.
"""
import argparse
import hashlib
import json
import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def gen_mac() -> str:
    b = [0x02, *[secrets.randbelow(256) for _ in range(5)]]
    return ":".join(f"{x:02x}" for x in b)


def main() -> int:
    ap = argparse.ArgumentParser(description="Initialize AI Capsule machine-id, MAC, and salted marker hashes")
    ap.add_argument("--force", action="store_true", help="Overwrite existing containers/workspace/machine-id")
    ap.add_argument(
        "--markers",
        nargs="*",
        default=[],
        help="Sensitive host/domain/IP tokens to hash into containers/workspace/marker-hashes.json (min 5 chars each)",
    )
    args = ap.parse_args()

    ws_dir = ROOT / "containers" / "workspace"
    mid_path = ws_dir / "machine-id"
    if mid_path.exists() and not args.force:
        mid = mid_path.read_text(encoding="utf-8").strip()
        print(f"[keep] containers/workspace/machine-id already exists: {mid[:6]}..{mid[-6:]}")
    else:
        mid = secrets.token_hex(16)
        mid_path.write_text(mid + "\n", encoding="utf-8")
        os.chmod(mid_path, 0o644)
        print(f"[init] Created containers/workspace/machine-id: {mid[:6]}..{mid[-6:]}")

    env_path = ROOT / ".env"
    env_ex = ROOT / ".env.example"
    if not env_path.exists() and env_ex.exists():
        mac = gen_mac()
        txt = env_ex.read_text(encoding="utf-8").replace("02:42:ac:1e:32:0a", mac)
        env_path.write_text(txt, encoding="utf-8")
        os.chmod(env_path, 0o600)
        print(f"[init] Created .env (0600) with unique MAC {mac} — edit EXPECTED_IP & PROJECTS_DIR next.")
    else:
        print(f"[info] Suggested locally-administered MAC (if needed): {gen_mac()}")

    if args.markers:
        salt = f"capsule-policy-{secrets.token_hex(4)}:"
        hashes = sorted(
            {
                hashlib.sha256((salt + tok.strip().lower().strip(".-")).encode("utf-8")).hexdigest()[:16]
                for tok in args.markers
                if len(tok.strip().strip(".-")) >= 5
            }
        )
        mh_path = ws_dir / "marker-hashes.json"
        mh_path.write_text(json.dumps({"salt": salt, "hashes": hashes}, indent=2) + "\n", encoding="utf-8")
        os.chmod(mh_path, 0o600)
        print(f"[init] Wrote {len(hashes)} salted SHA-256 marker hash(es) -> containers/workspace/marker-hashes.json")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
