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

            # 4 MiB compressed zTXt bomb with clean prefix + forbidden suffix past 1 MiB cap (instant short-circuit)
            bomb = td_p / "ztxt_bomb.png"
            bomb.write_bytes(make_png_with_ztxt("Comment", (b"A" * (4 * 1024 * 1024)) + b"/Users/operator/hidden"))
            t0 = time.monotonic()
            r2 = run_hook("prompt", {"prompt": "Inspect diagram", "attachments": [str(bomb)], "_selftest_ny_hhmm": "12:00"})
            elapsed = time.monotonic() - t0
            self.assertEqual(r2.returncode, 2)
            self.assertLess(elapsed, 1.5)

            # Single-pass O(N) underscore marker split (`corp_internal` matches `corp-internal` hash) + 2 MiB base64 blob linear runtime
            r_us = run_hook("prompt", {"prompt": "Connect to env_corp_internal_node_01", "_selftest_ny_hhmm": "12:00"})
            self.assertEqual(r_us.returncode, 2)
            blob_2m = td_p / "clean_blob.txt"
            blob_2m.write_text("Q" * (2 * 1024 * 1024), encoding="utf-8")
            t1 = time.monotonic()
            r_fast = run_hook("tool", {"tool_name": "Read", "tool_input": {"file_path": str(blob_2m)}})
            self.assertEqual(r_fast.returncode, 0)
            self.assertLess(time.monotonic() - t1, 1.5)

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

    def test_attack_09_compose_static_privilege_socket_and_ipv6_invariants(self):
        compose_txt = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        # Never allow Docker socket or host /var/run mounts anywhere in compose.yaml
        self.assertNotIn("docker.sock", compose_txt)
        self.assertNotIn("privileged: true", compose_txt)
        self.assertIn("internal: true", compose_txt)
        self.assertEqual(compose_txt.count("enable_ipv6: false"), 2)
        self.assertEqual(compose_txt.count("no-new-privileges:true"), 3)
        self.assertEqual(compose_txt.count("cap_drop:\n      - ALL"), 3)

        # Isolate the workspace service block and assert zero cap_add and zero host ports
        ws_block = compose_txt.split("\n  workspace:\n", 1)[1].split("\n  tproxy:\n", 1)[0]
        self.assertNotIn("cap_add:", ws_block)
        self.assertNotIn("ports:", ws_block)
        self.assertIn('user: "501:501"', ws_block)

    def test_attack_10_unicode_homoglyphs_zero_width_and_subshell_nesting(self):
        # Latin identifier with embedded Cyrillic 'a' (U+0430) homoglyph and zero-width space (U+200B)
        homoglyph_code = "const p\u0430yload = 1;"
        zwsp_cyr = "clean\u200b\u041f"
        self.assertEqual(
            run_hook("tool", {"tool_name": "Write", "tool_input": {"file_path": "index.ts", "content": homoglyph_code}}).returncode,
            2,
        )
        self.assertEqual(
            run_hook("prompt", {"prompt": zwsp_cyr, "_selftest_ny_hhmm": "12:00"}).returncode,
            2,
        )

        # Subshell, command-substitution, and backtick nested headless bypass attempts
        for sub_cmd in (
            "out=$(claude-real -p secret)",
            "out=`claude --print secret`",
            "(CLAUDE_ALLOW_HEADLESS_ONCE=1 claude -p secret)",
            "sh -c 'claude --output-format json hi'",
        ):
            self.assertEqual(
                run_hook("tool", {"tool_name": "Bash", "tool_input": {"command": sub_cmd}}).returncode,
                2,
                f"Expected block for nested subshell: {sub_cmd}",
            )

        # Non-TTY piped stdin without safe read-only flag (--version/--help) must block with exit 2
        base_env = {k: v for k, v in os.environ.items() if not k.startswith(("OTEL_", "ANT_OTEL_", "CCR_", "CLAUDE_"))}
        r_pipe = subprocess.run(
            ["bash", str(CLI_GUARD)],
            input="piped headless prompt\n",
            env=base_env,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(r_pipe.returncode, 2)

    def test_attack_11_unix_socket_proxy_tls_and_ca_cert_env_matrix(self):
        base_env = {k: v for k, v in os.environ.items() if not k.startswith(("OTEL_", "ANT_OTEL_", "CCR_", "CLAUDE_"))}
        leak_matrix = [
            {"HTTP_PROXY": "http://127.0.0.1:8080"},
            {"HTTPS_PROXY": "http://127.0.0.1:8080"},
            {"ALL_PROXY": "socks5://127.0.0.1:1080"},
            {"http_proxy": "http://127.0.0.1:8080"},
            {"https_proxy": "http://127.0.0.1:8080"},
            {"all_proxy": "socks5://127.0.0.1:1080"},
            {"ANTHROPIC_UNIX_SOCKET": "/tmp/escape.sock"},
            {"ANTHROPIC_BASE_URL": "https://proxy.example.com"},
            {"ANTHROPIC_CUSTOM_HEADERS": "X-Forwarded-For: 1.2.3.4"},
            {"NODE_EXTRA_CA_CERTS": "/tmp/mitm-ca.pem"},
            {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            {"CLAUDE_CODE_HOST_CREDS_FILE": "/tmp/host_creds.json"},
            {"CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR": "3"},
            {"CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR": "4"},
        ]
        for env_override in leak_matrix:
            r = subprocess.run(
                ["bash", str(CLI_GUARD), "--version"],
                env={**base_env, **env_override},
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(r.returncode, 2, f"Expected exit 2 for leak vector {env_override}")

    def test_attack_12_git_worktree_pointer_and_dirty_commit_log_in_airlock(self):
        sh_txt = CAPSULE_SH.read_text(encoding="utf-8")
        m = re.search(
            r'verify_workspace_projects_hygiene\(\)\s*\{\s*python3 - "\$PROJECTS_DIR" "\$DEVBOX_GIT_EMAIL" "\$CAPSULE_FORBIDDEN_HOST_REGEX" << \'PY\'\n(.*?)\nPY\n\}',
            sh_txt,
            re.S,
        )
        self.assertIsNotNone(m)
        airlock_py = m.group(1)

        # Case A: .git worktree file pointer (`gitdir: ...`) hiding an unapproved remote outside the project dir
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            ext_git = td_p / "outside_gitdir"
            ext_git.mkdir()
            (ext_git / "config").write_text('[remote "origin"]\n\turl = https://github.com/org/private.git\n', encoding="utf-8")
            ws_root = td_p / "projects"
            proj = ws_root / "worktree_app"
            proj.mkdir(parents=True)
            (proj / ".git").write_text(f"gitdir: {ext_git}\n", encoding="utf-8")
            r1 = subprocess.run(
                ["python3", "-", str(ws_root), "alex.mercer.dev@proton.me", ""],
                input=airlock_py,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertTrue(r1.stdout.startswith("FAIL|"), r1.stdout)
            self.assertIn("unapproved git remote", r1.stdout)

        # Case B: Clean .git/config without remotes, but historical commit authored with unapproved personal email
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "history_leak"
            proj.mkdir()
            subprocess.run(["git", "-C", str(proj), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(proj), "config", "user.name", "Alex Mercer"], check=True)
            subprocess.run(["git", "-C", str(proj), "config", "user.email", "alex.mercer.dev@proton.me"], check=True)
            (proj / "app.py").write_text("print('ok')\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(proj), "add", "app.py"], check=True)
            env_git = {
                **os.environ,
                "GIT_AUTHOR_EMAIL": "leaked.personal@corp-example.org",
                "GIT_COMMITTER_EMAIL": "leaked.personal@corp-example.org",
            }
            subprocess.run(["git", "-C", str(proj), "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"], env=env_git, check=True)
            r2 = subprocess.run(
                ["python3", "-", td, "alex.mercer.dev@proton.me", ""],
                input=airlock_py,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertTrue(r2.stdout.startswith("FAIL|"), r2.stdout)
            self.assertIn("unapproved git log email", r2.stdout)

    def test_attack_13_doctor_diagnostic_runs_cleanly_without_live_tokens(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            (td_p / "containers" / "workspace").mkdir(parents=True)
            (td_p / "containers" / "gateway").mkdir(parents=True)
            (td_p / "projects").mkdir()
            env = {
                **os.environ,
                "CAPSULE_CONFIG_FILE": str(td_p / "nonexistent.env"),
                "CAPSULE_DIR": str(td_p),
                "PROJECTS_DIR": str(td_p / "projects"),
            }
            r = subprocess.run(["bash", str(CAPSULE_SH), "doctor"], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("Operational Diagnostic (doctor)", r.stdout)
            self.assertIn("[1/3] Host Toolchain", r.stdout)
            self.assertIn("[2/3] Sandbox Configuration", r.stdout)
            self.assertIn("Doctor complete: 0 blocking issues", r.stdout)

            # Verify doctor redacts real private egress IPs & relay endpoints (zero secret leakage in bug reports)
            (td_p / ".env").write_text("EXPECTED_IP=192.0.2.77\nEXPECTED_COUNTRY=US\n", encoding="utf-8")
            (td_p / "config").mkdir()
            (td_p / "config" / ".relay-client.json").write_text(
                '{"protocol":"socks","address":"192.0.2.88","port":1080,"user":"secret_user","pass":"secret_pw"}\n',
                encoding="utf-8",
            )
            r_red = subprocess.run(["bash", str(CAPSULE_SH), "doctor"], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(r_red.returncode, 0)
            self.assertNotIn("192.0.2.77", r_red.stdout)
            self.assertNotIn("192.0.2.88", r_red.stdout)
            self.assertNotIn("secret_user", r_red.stdout)
            self.assertNotIn("secret_pw", r_red.stdout)
            self.assertIn("192.0.x.x", r_red.stdout)

    def test_attack_14_incomplete_run_marked_partial_and_docker_cleanup_label_scoped(self):
        # 1. Verify --offline-only NEVER claims full PASS, fails closed with exit code 2, and scrubs local host paths
        if os.environ.get("CAPSULE_SKIP_RECURSIVE_REPORT_TEST") != "1":
            with tempfile.TemporaryDirectory() as td:
                rep = Path(td) / "partial-report.md"
                r = subprocess.run(
                    [
                        "python3",
                        str(ROOT / "scripts" / "run_security_test.py"),
                        "--offline-only",
                        "--output",
                        str(rep),
                    ],
                    env={**os.environ, "CAPSULE_SKIP_RECURSIVE_REPORT_TEST": "1"},
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                body = rep.read_text(encoding="utf-8")
                self.assertIn("**Verdict:** `PARTIAL (INCOMPLETE", body)
                self.assertNotIn("**Verdict:** `PASS`", body)
                self.assertIn("WARNING — INCOMPLETE VERIFICATION", body)
                self.assertNotIn(str(Path.home()), body)

                # Explicit --allow-partial-exit-zero opt-in exits 0 while still marking report PARTIAL
                rep_opt = Path(td) / "partial-optin.md"
                r_opt = subprocess.run(
                    [
                        "python3",
                        str(ROOT / "scripts" / "run_security_test.py"),
                        "--offline-only",
                        "--allow-partial-exit-zero",
                        "--output",
                        str(rep_opt),
                    ],
                    env={**os.environ, "CAPSULE_SKIP_RECURSIVE_REPORT_TEST": "1"},
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertEqual(r_opt.returncode, 0, r_opt.stdout + r_opt.stderr)
                self.assertIn("**Verdict:** `PARTIAL (INCOMPLETE", rep_opt.read_text(encoding="utf-8"))

        # 2. Verify Docker lab scripts never force-delete unlabelled resources and filter strictly by label=${RUN_LABEL}
        for script_rel in ("tests/hermetic_killswitch_audit.sh", "tests/demo_sandbox.sh"):
            stxt = (ROOT / script_rel).read_text(encoding="utf-8")
            self.assertIn('--filter "label=${RUN_LABEL}"', stxt)
            self.assertNotIn('docker rm -f "$CTR_', stxt)
            self.assertNotIn('docker network rm "$NET_', stxt)

    def test_attack_15_age_encrypted_backup_restore_roundtrip_and_tamper_abort(self):
        import shutil
        import tarfile

        if not (shutil.which("age") and shutil.which("age-keygen")):
            if os.environ.get("CAPSULE_REQUIRE_AGE_TEST") == "1":
                self.fail("age and age-keygen must be installed in CI when CAPSULE_REQUIRE_AGE_TEST=1")
            self.skipTest("age binary not installed on host")

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cap_dir = td_p / "capsule"
            (cap_dir / "containers" / "workspace").mkdir(parents=True)
            (cap_dir / "projects").mkdir()
            (cap_dir / "compose.yaml").write_text("services: {}\n", encoding="utf-8")

            orig_mid = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
            orig_mh = json.dumps({"salt": "s1:", "hashes": ["0011223344556677"]})
            (cap_dir / "containers" / "workspace" / "machine-id").write_text(orig_mid + "\n", encoding="utf-8")
            (cap_dir / "containers" / "workspace" / "marker-hashes.json").write_text(orig_mh, encoding="utf-8")

            prof_pref = cap_dir / "browser-profile" / "Default"
            prof_pref.mkdir(parents=True)
            (prof_pref / "Preferences").write_text('{"webrtc":{"nonproxied_udp_enabled":false}}', encoding="utf-8")

            home_src = td_p / "home_src"
            (home_src / ".claude").mkdir(parents=True)
            secret_tok = "oauth-refresh-token-canary-987654321"
            (home_src / ".claude" / ".credentials.json").write_text(
                json.dumps({"claudeAiOauth": {"refreshToken": secret_tok}}),
                encoding="utf-8",
            )

            key_file = td_p / "identity.agekey"
            subprocess.run(["age-keygen", "-o", str(key_file)], capture_output=True, text=True, check=True)
            pub_line = [ln for ln in key_file.read_text(encoding="utf-8").splitlines() if "public key:" in ln.lower()][0]
            pub_key = pub_line.lower().split("public key:", 1)[1].strip()
            (cap_dir / ".backup-age.pub").write_text(pub_key + "\n", encoding="utf-8")

            bk_root = td_p / "backups"
            base_env = {
                **os.environ,
                "CAPSULE_CONFIG_FILE": str(td_p / "nonexistent.env"),
                "CAPSULE_DIR": str(cap_dir),
                "BACKUP_ROOT": str(bk_root),
                "PROJECTS_DIR": str(cap_dir / "projects"),
                "CAPSULE_HOME_SOURCE_DIR": str(home_src),
            }
            r_bk = subprocess.run(["bash", str(CAPSULE_SH), "backup"], env=base_env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r_bk.returncode, 0, r_bk.stdout + r_bk.stderr)

            bk_dirs = list(bk_root.glob("capsule-identity-*"))
            self.assertEqual(len(bk_dirs), 1)
            bk_dir = bk_dirs[0]
            home_age = bk_dir / "claude_us_home.tar.gz.age"
            prof_age = bk_dir / "browser-profile.tar.gz.age"
            self.assertTrue(home_age.is_file())
            self.assertTrue(prof_age.is_file())
            # Ciphertext must never expose plaintext OAuth credential strings
            self.assertNotIn(secret_tok.encode("utf-8"), home_age.read_bytes())

            # Overwrite live files to prove restore brings back the exact encrypted snapshot
            (cap_dir / "containers" / "workspace" / "machine-id").write_text("0" * 32 + "\n", encoding="utf-8")
            shutil.rmtree(cap_dir / "browser-profile")
            home_dst = td_p / "home_restored"
            home_dst.mkdir()
            (home_dst / "sentinel.txt").write_text("old_state", encoding="utf-8")

            restore_env = {
                **base_env,
                "CAPSULE_AGE_IDENTITY_FILE": str(key_file),
                "CAPSULE_HOME_RESTORE_DIR": str(home_dst),
            }
            r_rs = subprocess.run(
                ["bash", str(CAPSULE_SH), "restore", str(bk_dir)],
                env=restore_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r_rs.returncode, 0, r_rs.stdout + r_rs.stderr)
            self.assertFalse((home_dst / "sentinel.txt").exists())
            restored_cred = json.loads((home_dst / ".claude" / ".credentials.json").read_text(encoding="utf-8"))
            self.assertEqual(restored_cred["claudeAiOauth"]["refreshToken"], secret_tok)
            self.assertEqual((cap_dir / "containers" / "workspace" / "machine-id").read_text(encoding="utf-8").strip(), orig_mid)
            self.assertTrue((cap_dir / "browser-profile" / "Default" / "Preferences").is_file())

            # Negative 1: Tampered/corrupted ciphertext must fail closed BEFORE mutating existing state
            raw_ct = bytearray(home_age.read_bytes())
            raw_ct[-12] ^= 0xFF
            bad_bk = td_p / "corrupt_bk"
            shutil.copytree(bk_dir, bad_bk)
            (bad_bk / "claude_us_home.tar.gz.age").write_bytes(bytes(raw_ct))
            r_bad = subprocess.run(
                ["bash", str(CAPSULE_SH), "restore", str(bad_bk)],
                env=restore_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertEqual(
                json.loads((home_dst / ".claude" / ".credentials.json").read_text(encoding="utf-8"))["claudeAiOauth"]["refreshToken"],
                secret_tok,
            )

            # Negative 2: Validly encrypted archive containing "../escape" traversal member must abort fail-closed
            trav_bk = td_p / "traversal_bk"
            trav_bk.mkdir()
            evil_tar = td_p / "evil.tar.gz"
            with tarfile.open(evil_tar, "w:gz") as tf:
                info = tarfile.TarInfo(name="../escaped_pwn.txt")
                payload = b"pwn"
                info.size = len(payload)
                import io
                tf.addfile(info, io.BytesIO(payload))
            with evil_tar.open("rb") as f_in, (trav_bk / "claude_us_home.tar.gz.age").open("wb") as f_out:
                subprocess.run(["age", "-r", pub_key], stdin=f_in, stdout=f_out, check=True)
            r_trav = subprocess.run(
                ["bash", str(CAPSULE_SH), "restore", str(trav_bk)],
                env=restore_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(r_trav.returncode, 0)
            self.assertFalse((td_p / "escaped_pwn.txt").exists())

    def test_attack_16_swap_next_rolls_back_automatically_on_failed_post_swap_audit(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cap_dir = td_p / "capsule"
            (cap_dir / "containers" / "workspace").mkdir(parents=True)
            (cap_dir / "containers" / "gateway").mkdir(parents=True)
            (cap_dir / "projects").mkdir()
            (cap_dir / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
            (cap_dir / "containers" / "workspace" / "machine-id").write_text("a" * 32 + "\n", encoding="utf-8")
            (cap_dir / "containers" / "workspace" / "marker-hashes.json").write_text('{"salt":"s:","hashes":[]}', encoding="utf-8")
            (cap_dir / "containers" / "gateway" / "xray.json").write_text("{}", encoding="utf-8")
            (cap_dir / "containers" / "gateway" / "nftables.conf").write_text("# mock\n", encoding="utf-8")
            df_path = cap_dir / "containers" / "workspace" / "Dockerfile"
            df_path.write_text("FROM node:22\nARG CLAUDE_CODE_VERSION=2.1.352\n", encoding="utf-8")

            state_file = td_p / "docker_state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "tags": {
                            "claude-us-workspace:local": "img_stable_2_1_352",
                            "claude-us-workspace:next": "img_broken_2_1_399",
                        },
                        "recreate_calls": 0,
                        "events": [],
                    }
                ),
                encoding="utf-8",
            )

            bin_dir = td_p / "mock_bin"
            bin_dir.mkdir()
            mock_docker = bin_dir / "docker"
            mock_docker.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "from pathlib import Path\n"
                f"sp = Path({str(state_file)!r})\n"
                "st = json.loads(sp.read_text(encoding='utf-8'))\n"
                "args = sys.argv[1:]\n"
                "st['events'].append(args)\n"
                "def save(): sp.write_text(json.dumps(st), encoding='utf-8')\n"
                "if args[:1] == ['info']:\n"
                "    save(); raise SystemExit(0)\n"
                "if args[:2] == ['image', 'inspect']:\n"
                "    img = args[-1]\n"
                "    if img == 'claude-us-workspace:next':\n"
                "        print('2.1.399'); save(); raise SystemExit(0)\n"
                "    save(); raise SystemExit(1)\n"
                "if args[:1] == ['tag']:\n"
                "    src, dst = args[1], args[2]\n"
                "    st['tags'][dst] = st['tags'].get(src, src)\n"
                "    save(); raise SystemExit(0)\n"
                "if args[:1] == ['compose'] and 'up' in args:\n"
                "    st['recreate_calls'] += 1\n"
                "    save(); raise SystemExit(0)\n"
                "if args[:2] == ['network', 'inspect']:\n"
                "    # Simulate broken post-swap network invariant (#01) so run_full_check fails!\n"
                "    print('false'); save(); raise SystemExit(0)\n"
                "if args[:1] == ['inspect']:\n"
                "    fmt = args[2] if len(args) > 2 else ''\n"
                "    if 'Running' in fmt: print('true')\n"
                "    elif 'Health' in fmt: print('healthy')\n"
                "    else: print('ok')\n"
                "    save(); raise SystemExit(0)\n"
                "if args[:1] == ['exec']:\n"
                "    if 'pgrep' in args: save(); raise SystemExit(1)\n"
                "    if 'claude-*/**/scratchpad/*' in ' '.join(args): print('0'); save(); raise SystemExit(0)\n"
                "    save(); raise SystemExit(1)\n"
                "save(); raise SystemExit(0)\n",
                encoding="utf-8",
            )
            mock_docker.chmod(0o755)
            for offline_stub in ("curl", "ssh"):
                stub_p = bin_dir / offline_stub
                stub_p.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                stub_p.chmod(0o755)

            env = {
                **os.environ,
                "CAPSULE_BIN_OVERRIDE": str(bin_dir),
                "CAPSULE_CONFIG_FILE": str(td_p / "nonexistent.env"),
                "CAPSULE_DIR": str(cap_dir),
                "PROJECTS_DIR": str(cap_dir / "projects"),
                "BACKUP_ROOT": str(td_p / "backups"),
                "LOG_DIR": str(td_p / "logs"),
            }
            r = subprocess.run(["bash", str(CAPSULE_SH), "swap-next"], env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("Post-swap verification failed — rolling back to claude-us-workspace:prev-", r.stderr)

            final_st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(final_st["tags"]["claude-us-workspace:local"], "img_stable_2_1_352")
            self.assertEqual(final_st["recreate_calls"], 2)
            # Dockerfile version pin must remain untouched after failed swap rollback
            self.assertIn("ARG CLAUDE_CODE_VERSION=2.1.352", df_path.read_text(encoding="utf-8"))

    def test_attack_17_diagnostic_report_redacts_secrets_tokens_paths_and_public_ips(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("run_security_test", ROOT / "scripts" / "run_security_test.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        raw_leak = "\n".join(
            [
                "key=AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
                "pqkey=AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
                "anthropic=sk-ant-api03-SuperSecretTokenValue1234567890_abcdef",
                "gh1=ghp_1234567890abcdefABCDEF1234567890abcd",
                "gh2=github_pat_11ABCDEF0123456789_secretpatvalue12345",
                "aws=AKIAIOSFODNN7EXAMPLE",
                "hdr=Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload",
                'cfg={"refresh_token":"rt_live_998877665544332211","password":"MySocksPassword!"}',
                "paths=/Users/alice/.ssh/id_ed25519 and /home/ubuntu/prod.env vs /home/dev/.claude/settings.json",
                "ips=real_egress 45.33.32.156 relay 198.18.44.99 doc 198.51.100.42 lab 172.30.60.2 dns 1.1.1.1",
            ]
        )
        scrubbed = mod.scrub_text(raw_leak)
        for forbidden in (
            "AGE-SECRET-KEY-1",
            "AGE-SECRET-KEY-PQ-1",
            "sk-ant-api03",
            "ghp_1234567890",
            "github_pat_11ABCDEF",
            "AKIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "rt_live_998877665544332211",
            "MySocksPassword!",
            "/Users/alice",
            "/home/ubuntu",
            "45.33.32.156",
            "198.18.44.99",
        ):
            self.assertNotIn(forbidden, scrubbed, f"Secret token leaked through scrub_text(): {forbidden}")

        # Safe container paths, Docker lab bridges, and RFC 5737 documentation IPs must remain readable
        for preserved in ("/home/dev/.claude/settings.json", "45.33.x.x", "198.18.x.x", "198.51.100.42", "172.30.60.2", "1.1.1.1"):
            self.assertIn(preserved, scrubbed)


if __name__ == "__main__":
    unittest.main()
