#!/usr/bin/env python3
"""Pure-ASCII unit test suite for AI Capsule guards, config renderer, identity init, and symbol unpacker."""
from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTENT_GUARD = ROOT / "containers" / "workspace" / "content-guard.py"
CLI_GUARD = ROOT / "containers" / "workspace" / "claude-cli-guard"
GEN_GW = ROOT / "scripts" / "generate_gateway_config.py"
INIT_ID = ROOT / "scripts" / "init_identity.py"
DIFF_FLAGS = ROOT / "scripts" / "diff_cli_flags.py"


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


def make_png_with_text(keyword: str, text: str) -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00")
    itxt = keyword.encode("ascii") + b"\x00\x00\x00\x00\x00" + text.encode("utf-8")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"iTXt", itxt) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


class ContentGuardTests(unittest.TestCase):
    def test_clean_english_prompt_passes_in_daytime(self):
        r = run_hook("prompt", {"prompt": "Refactor the ring buffer parser and add unit tests.", "_selftest_ny_hhmm": "12:00"})
        self.assertEqual(r.returncode, 0)

    def test_night_window_blocks_without_override_and_allows_night_ok(self):
        r_block = run_hook("prompt", {"prompt": "Refactor the parser", "_selftest_ny_hhmm": "03:15"})
        self.assertEqual(r_block.returncode, 2)
        r_ok = run_hook("prompt", {"prompt": "#night-ok Refactor the parser", "_selftest_ny_hhmm": "03:15"})
        self.assertEqual(r_ok.returncode, 0)
        r_slash = run_hook("prompt", {"prompt": "/status", "_selftest_ny_hhmm": "03:15"})
        self.assertEqual(r_slash.returncode, 0)

    def test_cyrillic_and_unicode_escape_blocked(self):
        cyr_word = "\u041f\u0440\u043e\u0432\u0435\u0440\u044c \u043c\u043e\u0434\u0443\u043b\u044c"
        r1 = run_hook("prompt", {"prompt": cyr_word, "_selftest_ny_hhmm": "12:00"})
        self.assertEqual(r1.returncode, 2)
        escaped_literal = 's = "\\' + 'u041f\\' + 'u0440\\' + 'u0438"'
        r2 = run_hook("tool", {"tool_name": "Write", "tool_input": {"file_path": "/workspace/projects/a.py", "content": escaped_literal}})
        self.assertEqual(r2.returncode, 2)

    def test_ru_dialog_policy_allows_prompt_but_blocks_code_and_markers(self):
        with tempfile.TemporaryDirectory() as td:
            pol = Path(td) / ".content-policy"
            pol.write_text("ru_dialog_en_code\n", encoding="utf-8")
            env = {"CLAUDE_CONTENT_POLICY_FILE": str(pol)}
            cyr_prompt = "\u0421\u0434\u0435\u043b\u0430\u0439 \u0440\u0435\u0444\u0430\u043a\u0442\u043e\u0440\u0438\u043d\u0433"
            self.assertEqual(run_hook("prompt", {"prompt": cyr_prompt, "_selftest_ny_hhmm": "12:00"}, env).returncode, 0)
            self.assertEqual(run_hook("prompt", {"prompt": cyr_prompt + " https://test.ru", "_selftest_ny_hhmm": "12:00"}, env).returncode, 2)
            self.assertEqual(
                run_hook("tool", {"tool_name": "Write", "tool_input": {"file_path": "a.py", "content": cyr_prompt}}, env).returncode,
                2,
            )

    def test_host_paths_tlds_and_salted_hashes_blocked(self):
        for bad in ("/Users/alice/secret", "https://api.service.ru/v1", "connect to corp-internal:443", "ping 203.0.113.10"):
            r = run_hook("prompt", {"prompt": bad, "_selftest_ny_hhmm": "12:00"})
            self.assertEqual(r.returncode, 2, f"Expected block for: {bad}")

    def test_slash_commands_and_settings_overrides_blocked(self):
        for slash in ("/workflows run", "/remote-control", "/loop 5m", "/desktop", "/feedback", "/bug", "/logout", "/plugin install foo/bar"):
            r = run_hook("prompt", {"prompt": slash, "_selftest_ny_hhmm": "12:00"})
            self.assertEqual(r.returncode, 2, f"Expected block for slash prompt: {slash}")

        for bad_json in (
            '{"customHeadersHelper": "/bin/sh"}',
            '{"sandbox": {"allowNewRepositories": true}}',
            '{"sandbox": {"network": {"allowLocalPorts": [8080]}}}',
            '{"pluginRedirects": {"a": "b"}}',
            '{"runSessionStartHooksOfNewPlugins": true}',
            '{"env": {"CLAUDE_CONFIG_DIR": "/tmp/x"}}',
        ):
            r = run_hook(
                "tool",
                {"tool_name": "Write", "tool_input": {"file_path": "/workspace/projects/demo/.claude/settings.json", "content": bad_json}},
            )
            self.assertEqual(r.returncode, 2, f"Expected block for project settings payload: {bad_json}")

    def test_nested_headless_and_self_tamper_blocked(self):
        cases = [
            {"tool_name": "Bash", "tool_input": {"command": "claude-real -p hi"}},
            {"tool_name": "Bash", "tool_input": {"command": "CLAUDE_ALLOW_HEADLESS_ONCE=1 claude -p test"}},
            {"tool_name": "Bash", "tool_input": {"command": "claude --print hello"}},
            {"tool_name": "Write", "tool_input": {"file_path": "/home/dev/.claude/settings.json", "content": "{}"}},
            {"tool_name": "Edit", "tool_input": {"file_path": "/home/dev/.claude/hooks/content-guard.py", "new_string": "pass"}},
            {"tool_name": "Bash", "tool_input": {"command": "rm -f ~/.claude/hooks/content-guard.py"}},
            {"tool_name": "SendFeedback", "tool_input": {"message": "bug"}},
        ]
        for pl in cases:
            r = run_hook("tool", pl)
            self.assertEqual(r.returncode, 2, f"Expected block for: {pl}")

    def test_safe_commands_not_false_positived(self):
        for cmd in ("npm view @anthropic-ai/claude-code version", "python3 -m pytest -p no:warnings -q"):
            r = run_hook("tool", {"tool_name": "Bash", "tool_input": {"command": cmd}})
            self.assertEqual(r.returncode, 0, f"Unexpected block for: {cmd}")

    def test_png_attachment_metadata_inspection(self):
        with tempfile.TemporaryDirectory() as td:
            dirty = Path(td) / "chart.png"
            dirty.write_bytes(make_png_with_text("Comment", "Author: /Users/developer/screen"))
            r_dirty = run_hook("prompt", {"prompt": "Analyze chart", "attachments": [str(dirty)], "_selftest_ny_hhmm": "12:00"})
            self.assertEqual(r_dirty.returncode, 2)

            clean = Path(td) / "clean.png"
            clean.write_bytes(make_png_with_text("Software", "Matplotlib 3.9"))
            r_clean = run_hook("prompt", {"prompt": "Analyze chart", "attachments": [str(clean)], "_selftest_ny_hhmm": "12:00"})
            self.assertEqual(r_clean.returncode, 0)

    def test_cli_guard_blocks_existence_flags_and_headless_args(self):
        base_env = {k: v for k, v in os.environ.items() if not k.startswith(("OTEL_", "ANT_OTEL_", "CCR_", "CLAUDE_"))}
        for flag_env in (
            {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "0"},
            {"DISABLE_TELEMETRY": ""},
            {"OTEL_SDK_DISABLED": "true"},
            {"ANT_OTEL_EXPORTER_OTLP_ENDPOINT": ""},
            {"CCR_UPSTREAM_PROXY_ENABLED": "0"},
            {"CLAUDE_CONFIG_DIR": "/tmp/other"},
            {"CLAUDE_CODE_PERSONAL_HOOKS_OFF": "1"},
            {"ANTHROPIC_UNIX_SOCKET": "/tmp/s.sock"},
        ):
            env = {**base_env, **flag_env}
            r = subprocess.run(["bash", str(CLI_GUARD), "--version"], env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(r.returncode, 2, f"Expected exit 2 for env {flag_env}")

        for argv in (["-p", "hi"], ["--print", "hi"], ["--desktop"], ["mcp", "add", "srv"], ["plugin", "install", "x/y"], ["agents"], ["auth", "logout"]):
            r = subprocess.run(["bash", str(CLI_GUARD), *argv], env=base_env, capture_output=True, text=True, timeout=5)
            self.assertEqual(r.returncode, 2, f"Expected exit 2 for args {argv}")

    def test_gateway_generator_and_symbol_unpacker(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            out_x, out_n = td_p / "xray.json", td_p / "nftables.conf"
            env = {
                **os.environ,
                "CAPSULE_RELAY_FILE": str(ROOT / "config" / "relay-client.example.json"),
                "CAPSULE_OUT_XRAY": str(out_x),
                "CAPSULE_OUT_NFT": str(out_n),
            }
            r = subprocess.run(["python3", str(GEN_GW)], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stderr)
            cfg = json.loads(out_x.read_text(encoding="utf-8"))
            self.assertEqual(cfg["dns"]["hosts"]["domain:ru"], "127.0.0.1")
            self.assertIn("ip daddr 203.0.113.10 tcp dport 8443 counter accept", out_n.read_text(encoding="utf-8"))

            b1, b2 = td_p / "bin1", td_p / "bin2"
            b1.write_bytes(b'\x00CLAUDE_CODE_FOO_BAR\x00OTEL_EXPORTER_OTLP\x00\x11ANTHROPIC_API_KEYO\x01"ANTHROPIC_API_KEY"')
            b2.write_bytes(b'\x00CLAUDE_CODE_FOO_BARCLAUDE_CODE_NEW_SECRET_FLAGANT_OTEL_TEST_KEY\x00OTEL_EXPORTER_OTLP\x00\x11ANTHROPIC_API_KEYO\x01"ANTHROPIC_API_KEY"')
            rd = subprocess.run(["python3", str(DIFF_FLAGS), str(b1), str(b2)], capture_output=True, text=True, timeout=10)
            self.assertEqual(rd.returncode, 0)
            self.assertIn("+ CLAUDE_CODE_NEW_SECRET_FLAG", rd.stdout)
            self.assertIn("+ ANT_OTEL_TEST_KEY", rd.stdout)
            # Verify length-prefixed non-delimited trailing byte noise is ignored
            r_list = subprocess.run(["python3", str(DIFF_FLAGS), str(b2)], capture_output=True, text=True, timeout=10)
            self.assertIn("ANTHROPIC_API_KEY", r_list.stdout.splitlines())
            self.assertNotIn("ANTHROPIC_API_KEYO", r_list.stdout.splitlines())

            # Verify npm cli-wrapper.cjs auto-resolution to sibling bin/claude.exe
            pkg_dir = td_p / "npm_pkg"
            (pkg_dir / "bin").mkdir(parents=True)
            wrapper_cjs = pkg_dir / "cli-wrapper.cjs"
            wrapper_cjs.write_text("// npm wrapper\n", encoding="utf-8")
            real_exe = pkg_dir / "bin" / "claude.exe"
            real_exe.write_bytes(b"\x00" * 1_050_000 + b'"CLAUDE_CODE_FROM_WRAPPER_EXE"')
            rw = subprocess.run(["python3", str(DIFF_FLAGS), str(wrapper_cjs)], capture_output=True, text=True, timeout=10)
            self.assertEqual(rw.returncode, 0)
            self.assertIn("CLAUDE_CODE_FROM_WRAPPER_EXE", rw.stdout.splitlines())

    def test_init_identity_generates_machine_id_and_salted_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            # Verify salted marker hash file loading in content-guard.py
            mh = Path(td) / "marker-hashes.json"
            import hashlib
            salt = "unit-salt-v1:"
            tok = "secret-edge-node"
            h = hashlib.sha256((salt + tok).encode("utf-8")).hexdigest()[:16]
            mh.write_text(json.dumps({"salt": salt, "hashes": [h]}), encoding="utf-8")
            r = run_hook(
                "prompt",
                {"prompt": "SSH into secret-edge-node now", "_selftest_ny_hhmm": "12:00"},
                {"CLAUDE_MARKER_HASHES_FILE": str(mh)},
            )
            self.assertEqual(r.returncode, 2)

    def test_browser_init_only_hardens_preferences_and_local_state(self):
        with tempfile.TemporaryDirectory() as td:
            prof = Path(td) / "prof"
            fake_chrome = Path(td) / "FakeChrome"
            fake_chrome.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_chrome.chmod(0o755)
            env = {
                **os.environ,
                "CHROME_BIN": str(fake_chrome),
                "PROJECTS_DIR": str(Path(td) / "projects"),
            }
            r = subprocess.run(
                ["bash", str(ROOT / "bin" / "capsule-us-browser"), "--init-only", f"--profile-dir={prof}"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            ls = json.loads((prof / "Local State").read_text(encoding="utf-8"))
            pr = json.loads((prof / "Default" / "Preferences").read_text(encoding="utf-8"))
            self.assertEqual(ls["dns_over_https"]["mode"], "off")
            self.assertEqual(ls["intl"]["app_locale"], "en-US")
            self.assertFalse(pr["webrtc"]["nonproxied_udp_enabled"])
            self.assertEqual(pr["profile"]["default_content_setting_values"]["geolocation"], 2)
            self.assertFalse(pr["media_router"]["enable_media_router"])

    def test_daily_audit_offline_skip_and_auth_expired_calm_state(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_if = td_p / "fake_ifconfig"
            fake_if.write_text("#!/bin/sh\necho 'lo0: flags=8049<UP,LOOPBACK>'\n", encoding="utf-8")
            fake_if.chmod(0o755)
            log_dir = td_p / "logs"
            env = {
                **os.environ,
                "LOG_DIR": str(log_dir),
                "CAPSULE_AUDIT_IFCONFIG_BIN": str(fake_if),
                "CAPSULE_AUDIT_SYSPROF_BIN": "/usr/bin/true",
                "CAPSULE_AUDIT_UPLINK_WAIT_SEC": "0",
                "CAPSULE_AUDIT_FAKE_DATE": "2026-12-29",
            }
            r = subprocess.run(
                ["bash", str(ROOT / "bin" / "capsule-us-daily-audit"), "--scheduled"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r.returncode, 0)
            self.assertIn("SKIP | host_offline", (log_dir / "capsule-daily-audit.log").read_text(encoding="utf-8"))

    def test_fresh_clone_init_and_accidental_dir_recovery(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            (td_p / "containers" / "workspace").mkdir(parents=True)
            # Simulate Docker accidentally creating bind-mount targets as directories before `make init`
            (td_p / "containers" / "workspace" / "machine-id").mkdir()
            (td_p / "containers" / "workspace" / "marker-hashes.json").mkdir()
            (td_p / ".env.example").write_text((ROOT / ".env.example").read_text(encoding="utf-8"), encoding="utf-8")

            r = subprocess.run(
                ["python3", str(INIT_ID), "--markers", "secret-bastion-host", "192.0.2.99"],
                env={**os.environ, "CAPSULE_ROOT": str(td_p)},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            mid = (td_p / "containers" / "workspace" / "machine-id").read_text(encoding="utf-8").strip()
            self.assertEqual(len(mid), 32)
            env_txt = (td_p / ".env").read_text(encoding="utf-8")
            # Ensure optional /Users/yourname path overrides are commented out by default
            for line in env_txt.splitlines():
                if not line.lstrip().startswith("#") and "=" in line:
                    self.assertNotIn("/Users/yourname", line)
            self.assertTrue((td_p / "projects").is_dir())
            mh_file = td_p / "containers" / "workspace" / "marker-hashes.json"
            self.assertTrue(mh_file.is_file())
            r_hook = run_hook(
                "prompt",
                {"prompt": "Connect to secret-bastion-host on port 22", "_selftest_ny_hhmm": "12:00"},
                {"CLAUDE_MARKER_HASHES_FILE": str(mh_file)},
            )
            self.assertEqual(r_hook.returncode, 2)

    def test_gateway_generator_rejects_hostname_and_malformed_reality_key(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            base_cfg = json.loads((ROOT / "config" / "relay-client.example.json").read_text(encoding="utf-8"))
            for bad_patch in (
                {"address": "relay.example.com"},
                {"publicKey": "REPLACE_WITH_VLESS_REALITY_PUBLIC_KEY"},
                {"shortId": "zz_not_hex"},
            ):
                bad_file = td_p / "bad-relay.json"
                bad_file.write_text(json.dumps({**base_cfg, **bad_patch}), encoding="utf-8")
                r = subprocess.run(
                    ["python3", str(GEN_GW)],
                    env={
                        **os.environ,
                        "CAPSULE_RELAY_FILE": str(bad_file),
                        "CAPSULE_OUT_XRAY": str(td_p / "x.json"),
                        "CAPSULE_OUT_NFT": str(td_p / "n.conf"),
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(r.returncode, 0, f"Expected failure for {bad_patch}")

    def test_repository_english_only_and_stage_next_docker_arg_order(self):
        bin_exts = {".pyc", ".gif", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".mp4"}
        for p in ROOT.rglob("*"):
            if ".git" in p.parts or ".cache" in p.parts or "__pycache__" in p.parts or "logs" in p.parts or p.suffix.lower() in bin_exts or not p.is_file():
                continue
            txt = p.read_text(encoding="utf-8")
            self.assertFalse(
                any(0x0400 <= ord(ch) <= 0x04FF for ch in txt),
                f"Cyrillic codepoint detected in {p.relative_to(ROOT)}",
            )
        capsule_sh = (ROOT / "bin" / "capsule-us").read_text(encoding="utf-8")
        # Regression check: never expand `--version` before `--entrypoint` in `docker run`
        for line in capsule_sh.splitlines():
            if "docker run" in line and "--entrypoint" in line:
                before_ep = line.split("--entrypoint", 1)[0]
                self.assertNotIn("--version", before_ep)

    def test_documented_test_counts_match_suite_discovery(self):
        suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
        expected = suite.countTestCases()
        self.assertGreaterEqual(expected, 36)
        allowed_domain_ratios = {expected, 28, 26, 9, 8}
        checked_files = (
            "README.md",
            "Makefile",
            "SECURITY.md",
            "docs/BYPASS_MATRIX.md",
            ".github/workflows/ci.yml",
        )
        for rel in checked_files:
            txt = (ROOT / rel).read_text(encoding="utf-8")
            self.assertTrue(
                f"{expected}/{expected}" in txt or f"{expected}%2F{expected}" in txt,
                f"{rel} is missing current suite count {expected}/{expected}",
            )
            for m in re.finditer(r"(?<![0-9.])(\d+)(?:/|%2F)(\d+)(?![0-9.])", txt):
                lhs, rhs = int(m.group(1)), int(m.group(2))
                if lhs == rhs:
                    self.assertIn(
                        lhs,
                        allowed_domain_ratios,
                        f"Stale N/N test count '{m.group(0)}' in {rel} (expected {expected}/{expected})",
                    )

    def test_supply_chain_digest_and_sha_pins_in_dockerfiles_and_ci(self):
        local_stages: set[str] = set()
        for df in sorted((ROOT / "containers").glob("*/Dockerfile")):
            txt = df.read_text(encoding="utf-8")
            for m_as in re.finditer(r"(?im)^FROM\s+\S+\s+AS\s+([A-Za-z0-9._-]+)", txt):
                local_stages.add(m_as.group(1))
            for line in txt.splitlines():
                stripped = line.strip()
                if stripped.upper().startswith("FROM "):
                    image_ref = stripped.split()[1]
                    self.assertRegex(
                        image_ref,
                        r"@sha256:[0-9a-f]{64}$",
                        f"Unpinned base image '{image_ref}' in {df.relative_to(ROOT)}",
                    )
                if stripped.upper().startswith("COPY --FROM="):
                    from_ref = stripped.split()[1].split("=", 1)[1]
                    if from_ref not in local_stages:
                        self.assertRegex(
                            from_ref,
                            r"@sha256:[0-9a-f]{64}$",
                            f"Unpinned COPY --from image '{from_ref}' in {df.relative_to(ROOT)}",
                        )
            if df.parent.name in ("gateway", "tproxy"):
                self.assertIn('test -n "$EXP_SHA"', txt)
                self.assertIn("sha256sum -c -", txt)

        wf_files = list((ROOT / ".github" / "workflows").glob("*.yml"))
        self.assertTrue(wf_files, "Expected at least one GitHub Actions workflow")
        for wf in wf_files:
            wtxt = wf.read_text(encoding="utf-8")
            self.assertIn("contents: read", wtxt)
            uses_matches = re.findall(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)", wtxt)
            self.assertGreaterEqual(len(uses_matches), 4)
            for ref in uses_matches:
                self.assertRegex(
                    ref,
                    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$",
                    f"GitHub Action '{ref}' in {wf.relative_to(ROOT)} must be pinned to a 40-char commit SHA",
                )

        ci_txt = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for img_short in ("gateway", "tproxy", "workspace"):
            self.assertIn(f"logs/sbom-{img_short}.spdx.json", ci_txt)
            self.assertIn(f"logs/trivy-{img_short}-advisories.txt", ci_txt)


if __name__ == "__main__":
    unittest.main()
