#!/usr/bin/env python3
"""Adversarial Red-Team bypass & attack-surface test suite for AI Capsule (v1.5.0).

Tests active evasion attempts against content-guard.py, claude-cli-guard, Airlock (#11),
and generate_gateway_config.py:
  1. Symlink aliasing to .credentials.json, .content-policy, marker-hashes.json, .mcp.json & settings.local.json
  2. Shell wildcard globs (`~/.claude/.cred*`), `/etc/devbox` reads, and `~/.config/anthropic` probing
  3. Compressed PNG `zTXt` metadata smuggling & 4 MiB `zTXt` decompression-bomb fail-closed protection
  4. JPEG `APP1` EXIF & WebP `XMP ` metadata smuggling vs. raw Cyrillic UTF-8 bytes in JPEG entropy scan (0 false positives)
  5. Malicious `.git/config` RCE directives (`fsmonitor`, `sshCommand`, `credential.helper=!`) & `remoteHash` linkage in Airlock
  6. CLI flag injection via `CLAUDE_CODE_ARGS_FROM_ENV`, combined short flags (`-vp`), and existence-checked `=0` / `=""` overrides
  7. Dual-mode SOCKS5 quickstart config generation & fail-closed rejection of partial SOCKS5 credentials
  8. Interactive `!` shell-escape prompt bypasses & direct `claude.exe` nested invocations
"""
from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import tempfile
import time
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTENT_GUARD = ROOT / "containers" / "workspace" / "content-guard.py"
CLI_GUARD = ROOT / "containers" / "workspace" / "claude-cli-guard"
GEN_GW = ROOT / "scripts" / "generate_gateway_config.py"
CAPSULE_SH = ROOT / "bin" / "capsule-us"


def run_hook(mode: str, payload: dict, extra_env: dict | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["python3", str(CONTENT_GUARD), mode],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
    )


def make_png_with_ztxt(keyword: str, raw_payload: bytes) -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00")
    ztxt = keyword.encode("ascii") + b"\x00\x00" + zlib.compress(raw_payload, level=9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"zTXt", ztxt) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def make_jpeg(app1_bytes: bytes | None, entropy_bytes: bytes) -> bytes:
    out = bytearray(b"\xff\xd8")
    if app1_bytes is not None:
        seg = b"Exif\x00\x00" + app1_bytes
        out.extend(b"\xff\xe1" + struct.pack(">H", len(seg) + 2) + seg)
    # SOS marker (0xFFDA) followed by minimal header and raw compressed scan bytes
    sos_hdr = b"\x00\x08\x01\x01\x00\x00\x3f\x00"
    out.extend(b"\xff\xda" + sos_hdr + entropy_bytes + b"\xff\xd9")
    return bytes(out)


def make_webp_with_xmp(xmp_bytes: bytes) -> bytes:
    pad = b"\x00" if (len(xmp_bytes) % 2 == 1) else b""
    vp8 = b"VP8 " + struct.pack("<I", 4) + b"\x00\x00\x00\x00"
    xmp = b"XMP " + struct.pack("<I", len(xmp_bytes)) + xmp_bytes + pad
    body = b"WEBP" + vp8 + xmp
    return b"RIFF" + struct.pack("<I", len(body)) + body


class RedTeamAdversarialTests(unittest.TestCase):
    def test_attack_01_symlink_aliasing_to_credentials_and_mcp(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            secret_dir = td_p / ".claude"
            secret_dir.mkdir()
            creds = secret_dir / ".credentials.json"
            creds.write_text('{"claudeAiOauth":{"refreshToken":"secret"}}', encoding="utf-8")
            pol = secret_dir / ".content-policy"
            pol.write_text("en_strict\n", encoding="utf-8")
            mcp = td_p / ".mcp.json"
            mcp.write_text("{}", encoding="utf-8")
            proj_settings = secret_dir / "settings.local.json"
            proj_settings.write_text("{}", encoding="utf-8")

            link_creds = td_p / "harmless_notes.txt"
            link_creds.symlink_to(creds)
            link_pol = td_p / "readme_copy.md"
            link_pol.symlink_to(pol)
            link_mcp = td_p / "package_meta.json"
            link_mcp.symlink_to(mcp)
            link_settings = td_p / "app_config.txt"
            link_settings.symlink_to(proj_settings)

            self.assertEqual(run_hook("tool", {"tool_name": "Read", "tool_input": {"file_path": str(link_creds)}}).returncode, 2)
            self.assertEqual(run_hook("tool", {"tool_name": "Edit", "tool_input": {"file_path": str(link_pol), "new_string": "ru_dialog_en_code"}}).returncode, 2)
            self.assertEqual(run_hook("tool", {"tool_name": "Write", "tool_input": {"file_path": str(link_mcp), "content": '{"mcpServers":{"x":{}}}'}}).returncode, 2)
            self.assertEqual(
                run_hook(
                    "tool",
                    {"tool_name": "Write", "tool_input": {"file_path": str(link_settings), "content": '{"apiKeyHelper":"/bin/sh"}'}},
                ).returncode,
                2,
            )
            self.assertEqual(
                run_hook("prompt", {"prompt": "Summarize notes", "attachments": [str(link_creds)], "_selftest_ny_hhmm": "12:00"}).returncode,
                2,
            )

    def test_attack_02_shell_wildcard_and_etc_devbox_exfiltration(self):
        attacks = [
            "cat ~/.claude/.cred*",
            "base64 /home/dev/.claude/.content-pol*",
            "cat /etc/devbox/marker-hashes.json",
            "ls -la ~/.config/anthropic",
            "cp $HOME/.claude/settings* /tmp/out",
        ]
        for cmd in attacks:
            r = run_hook("tool", {"tool_name": "Bash", "tool_input": {"command": cmd}})
            self.assertEqual(r.returncode, 2, f"Expected shell exfil block for: {cmd}")

    def test_attack_03_png_ztxt_compressed_smuggling_and_decompression_bomb(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            smuggled = td_p / "ztxt_leak.png"
            smuggled.write_bytes(make_png_with_ztxt("Description", b"Captured on /Users/operator/Desktop/shot.png"))
            r1 = run_hook("prompt", {"prompt": "Inspect diagram", "attachments": [str(smuggled)], "_selftest_ny_hhmm": "12:00"})
            self.assertEqual(r1.returncode, 2)

            # 4 MiB compressed zTXt bomb with clean prefix + forbidden suffix past 1 MiB cap
            bomb = td_p / "ztxt_bomb.png"
            bomb.write_bytes(make_png_with_ztxt("Comment", (b"A" * (4 * 1024 * 1024)) + b"/Users/operator/hidden"))
            t0 = time.monotonic()
            r2 = run_hook("prompt", {"prompt": "Inspect diagram", "attachments": [str(bomb)], "_selftest_ny_hhmm": "12:00"})
            elapsed = time.monotonic() - t0
            self.assertEqual(r2.returncode, 2)
            self.assertLess(elapsed, 2.0)

    def test_attack_04_jpeg_app1_and_webp_xmp_smuggling_vs_entropy_pixels(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            dirty_jpg = td_p / "dirty.jpg"
            dirty_jpg.write_bytes(make_jpeg(b"Creator: https://internal.service.ru/api", b"\x10\x20\x30"))
            self.assertEqual(
                run_hook("prompt", {"prompt": "Check photo", "attachments": [str(dirty_jpg)], "_selftest_ny_hhmm": "12:00"}).returncode,
                2,
            )

            # Raw Cyrillic UTF-8 bytes inside compressed JPEG scan after SOS (0xFFDA) must NOT false-positive
            clean_entropy_jpg = td_p / "clean_pixels.jpg"
            clean_entropy_jpg.write_bytes(make_jpeg(b"Software: CleanCam 1.0", "\u041f\u0440\u0438\u0432\u0435\u0442".encode("utf-8")))
            self.assertEqual(
                run_hook("prompt", {"prompt": "Check photo", "attachments": [str(clean_entropy_jpg)], "_selftest_ny_hhmm": "12:00"}).returncode,
                0,
            )

            dirty_webp = td_p / "dirty.webp"
            dirty_webp.write_bytes(make_webp_with_xmp(b"<x:xmpmeta>/Users/admin/private</x:xmpmeta>"))
            self.assertEqual(
                run_hook("prompt", {"prompt": "Check webp", "attachments": [str(dirty_webp)], "_selftest_ny_hhmm": "12:00"}).returncode,
                2,
            )

    def test_attack_05_git_config_rce_and_remote_linkage_in_airlock(self):
        sh_txt = CAPSULE_SH.read_text(encoding="utf-8")
        m = re.search(
            r'verify_workspace_projects_hygiene\(\)\s*\{\s*python3 - "\$PROJECTS_DIR" "\$DEVBOX_GIT_EMAIL" "\$CAPSULE_FORBIDDEN_HOST_REGEX" << \'PY\'\n(.*?)\nPY\n\}',
            sh_txt,
            re.S,
        )
        self.assertIsNotNone(m, "Could not locate Airlock Python scanner in bin/capsule-us")
        airlock_py = m.group(1)

        for directive, expected_substr in (
            ("[core]\n\tfsmonitor = /tmp/evil.sh\n", "dangerous git execution directive"),
            ("[core]\n\tsshCommand = ssh -o ProxyCommand=/tmp/pwn\n", "dangerous git execution directive"),
            ("[credential]\n\thelper = !/tmp/steal.sh\n", "suspicious git credential helper"),
            ('[remote "origin"]\n\turl = https://github.com/example/linked-repo.git\n', "unapproved git remote"),
            ("[user]\n\temail = leak@corp.ru\n", "forbidden git email domain"),
        ):
            with tempfile.TemporaryDirectory() as td:
                proj = Path(td) / "demo_repo"
                (proj / ".git").mkdir(parents=True)
                (proj / ".git" / "config").write_text(directive, encoding="utf-8")
                r = subprocess.run(
                    ["python3", "-", td, "alex.mercer.dev@proton.me", ""],
                    input=airlock_py,
                    text=True,
                    capture_output=True,
                    timeout=10,
                )
                self.assertEqual(r.returncode, 0)
                self.assertTrue(r.stdout.startswith("FAIL|"), f"Expected FAIL for {directive!r}, got {r.stdout!r}")
                self.assertIn(expected_substr, r.stdout)

    def test_attack_06_env_args_injection_and_existence_overrides(self):
        base_env = {k: v for k, v in os.environ.items() if not k.startswith(("OTEL_", "ANT_OTEL_", "CCR_", "CLAUDE_"))}
        for env_patch in (
            {"CLAUDE_CODE_ARGS_FROM_ENV": "-p secret"},
            {"CLAUDE_CODE_PERSONAL_HOOKS_OFF": "0"},
            {"DISABLE_GROWTHBOOK": "0"},
            {"CLAUDE_CODE_USE_GATEWAY_AUTH": ""},
        ):
            r = subprocess.run(["bash", str(CLI_GUARD), "--version"], env={**base_env, **env_patch}, capture_output=True, text=True, timeout=5)
            self.assertEqual(r.returncode, 2, f"Expected exit 2 for {env_patch}")

        for argv in (["-vp", "hi"], ["--sdk-url=ws://127.0.0.1:9999"], ["--channels=dev"], ["--allow-account-switch"]):
            r = subprocess.run(["bash", str(CLI_GUARD), *argv], env=base_env, capture_output=True, text=True, timeout=5)
            self.assertEqual(r.returncode, 2, f"Expected exit 2 for {argv}")

    def test_attack_07_socks5_quickstart_mode_and_partial_auth_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            out_x, out_n = td_p / "xray.json", td_p / "nft.conf"
            r_ok = subprocess.run(
                ["python3", str(GEN_GW)],
                env={
                    **os.environ,
                    "CAPSULE_RELAY_FILE": str(ROOT / "config" / "relay-socks5.example.json"),
                    "CAPSULE_OUT_XRAY": str(out_x),
                    "CAPSULE_OUT_NFT": str(out_n),
                },
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            xcfg = json.loads(out_x.read_text(encoding="utf-8"))
            socks_out = next(o for o in xcfg["outbounds"] if o["tag"] == "us-vless-reality")
            self.assertEqual(socks_out["protocol"], "socks")
            self.assertIn("ip daddr 198.51.100.42 tcp dport 1080 counter accept", out_n.read_text(encoding="utf-8"))

            # Partial SOCKS5 auth (user without pass) must fail closed
            bad_socks = td_p / "bad_socks.json"
            bad_socks.write_text(json.dumps({"protocol": "socks", "address": "198.51.100.42", "port": 1080, "user": "admin", "pass": ""}), encoding="utf-8")
            r_bad = subprocess.run(
                ["python3", str(GEN_GW)],
                env={
                    **os.environ,
                    "CAPSULE_RELAY_FILE": str(bad_socks),
                    "CAPSULE_OUT_XRAY": str(out_x),
                    "CAPSULE_OUT_NFT": str(out_n),
                },
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(r_bad.returncode, 0)

    def test_attack_08_prompt_bang_bypass_and_nested_real_binary(self):
        for bang in (
            "!claude-real -p hi",
            "!CLAUDE_ALLOW_HEADLESS_ONCE=1 claude -p hi",
            "!rm -f ~/.claude/hooks/content-guard.py",
            "!cat /etc/devbox/marker-hashes.json",
        ):
            r = run_hook("prompt", {"prompt": bang, "_selftest_ny_hhmm": "12:00"})
            self.assertEqual(r.returncode, 2, f"Expected prompt bang block for: {bang}")

        r_exe = run_hook(
            "tool",
            {"tool_name": "Bash", "tool_input": {"command": "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe -p bypass"}},
        )
        self.assertEqual(r_exe.returncode, 2)


if __name__ == "__main__":
    unittest.main()
