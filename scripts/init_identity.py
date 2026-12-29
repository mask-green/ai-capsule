#!/usr/bin/env python3
"""Initialize persistent hardware & content-guard identity files for a new AI Capsule instance.

1. Generates containers/workspace/machine-id (32 lowercase hex chars, mounted :ro to /etc/machine-id & /var/lib/dbus/machine-id).
2. Generates a locally-administered unicast MAC address (02:xx:xx:xx:xx:xx) and writes it to .env.
3. Optionally compiles custom forbidden infrastructure tokens into one-way salted SHA-256 16-hex prefixes
   (containers/workspace/marker-hashes.json) so zero plaintext infrastructure strings ever reside inside the container.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
from pathlib import Path

ROOT = Path(os.environ.get("CAPSULE_ROOT", Path(__file__).resolve().parent.parent))
DEFAULT_EXAMPLE_MARKERS = ("203.0.113.10", "198.51.100.42", "corp-internal", "prod-bastion")


def gen_mac() -> str:
    b = [0x02, *[secrets.randbelow(256) for _ in range(5)]]
    return ":".join(f"{x:02x}" for x in b)


def clean_accidental_dir(p: Path) -> None:
    if p.is_dir() and not p.is_symlink():
        shutil.rmtree(p)


def write_marker_hashes(mh_path: Path, tokens: list[str], *, salt: str | None = None) -> int:
    use_salt = salt or f"capsule-policy-{secrets.token_hex(4)}:"
    hashes = sorted(
        {
            hashlib.sha256((use_salt + tok.strip().lower().strip(".-")).encode("utf-8")).hexdigest()[:16]
            for tok in tokens
            if len(tok.strip().strip(".-")) >= 5
        }
    )
    mh_path.write_text(json.dumps({"salt": use_salt, "hashes": hashes}, indent=2) + "\n", encoding="utf-8")
    os.chmod(mh_path, 0o644)
    return len(hashes)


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
    ws_dir.mkdir(parents=True, exist_ok=True)
    (ROOT / "projects").mkdir(parents=True, exist_ok=True)

    mid_path = ws_dir / "machine-id"
    clean_accidental_dir(mid_path)
    if mid_path.is_file() and not args.force:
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
        print(f"[init] Created .env (0600) with unique MAC {mac} — edit EXPECTED_IP & RELAY_ENTRY_IP next.")
    else:
        print(f"[info] Suggested locally-administered MAC (if needed): {gen_mac()}")

    mh_path = ws_dir / "marker-hashes.json"
    clean_accidental_dir(mh_path)
    if args.markers:
        cnt = write_marker_hashes(mh_path, list(args.markers))
        print(f"[init] Wrote {cnt} salted SHA-256 marker hash(es) -> containers/workspace/marker-hashes.json")
    elif not mh_path.is_file():
        cnt = write_marker_hashes(mh_path, list(DEFAULT_EXAMPLE_MARKERS), salt="capsule-policy-v1:")
        print(f"[init] Initialized default marker-hashes.json ({cnt} RFC 5737 baseline hashes)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
