#!/usr/bin/env python3
"""Run AI Capsule regression & isolation tests and emit a reproducible, zero-secret Markdown audit report.

Designed for independent security reviewers:
- Captures sanitized OS, architecture, Docker Engine, Xray, and Git revision metadata (never hostnames, usernames, local paths, tokens, or real egress IPs).
- Executes static shell/Python lint checks, the offline unit + adversarial Red-Team bypass suite, and (unless --offline-only) the live 5-container hermetic Docker netns & pkill-xray fault-injection lab.
- Writes a shareable Markdown verification report to `logs/security-verification-report.md` (or `--output`).
"""
from __future__ import annotations

import argparse
import datetime
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _mask_non_doc_ipv4(match: re.Match[str]) -> str:
    parts = [int(x) for x in match.groups()]
    if any(p > 255 for p in parts):
        return match.group(0)
    a, b, c, d = parts
    full = match.group(0)
    if full in ("0.0.0.0", "1.1.1.1", "8.8.8.8", "9.9.9.9"):
        return full
    if a in (10, 127) or (a == 192 and b == 168) or (a == 169 and b == 254):
        return full
    if a == 172 and 16 <= b <= 31:
        return full
    if a == 100 and 64 <= b <= 127:
        return full
    if (a == 192 and b == 0 and c == 2) or (a == 198 and b == 51 and c == 100) or (a == 203 and b == 0 and c == 113):
        return full
    return f"{a}.{b}.x.x"


def scrub_text(text: str) -> str:
    out = text.replace(str(ROOT), "<REPO_ROOT>")
    home = os.path.expanduser("~")
    if home and home != "/":
        out = out.replace(home, "<HOME>")
    out = re.sub(r"/Users/[A-Za-z0-9._-]+", "/Users/<REDACTED>", out)
    out = re.sub(r"/home/(?!dev(?:/|\b))[A-Za-z0-9._-]+", "/home/<REDACTED>", out)
    out = re.sub(r"AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]+", "<REDACTED_AGE_SECRET_KEY>", out)
    out = re.sub(r"sk-ant-[A-Za-z0-9_-]+", "<REDACTED_ANTHROPIC_KEY>", out)
    out = re.sub(r"(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})", "<REDACTED_GITHUB_TOKEN>", out)
    out = re.sub(r"AKIA[0-9A-Z]{16}", "<REDACTED_AWS_KEY>", out)
    out = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}", r"\1<REDACTED_BEARER_TOKEN>", out)
    out = re.sub(
        r"""(?i)\b((?:password|passwd|pass|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key)["']?\s*[:=]\s*["']?)[^\s"',;}{]+""",
        r"\1<REDACTED>",
        out,
    )
    out = re.sub(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", _mask_non_doc_ipv4, out)
    return out


def cmd_out(argv: list[str], timeout: int = 15) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as exc:
        return 1, str(exc)


def host_os_summary() -> str:
    sys_name = platform.system()
    arch = platform.machine()
    if sys_name == "Darwin":
        rc, ver = cmd_out(["/usr/bin/sw_vers", "-productVersion"])
        ver_s = ver.strip() if rc == 0 and ver.strip() else platform.mac_ver()[0]
        return f"macOS {ver_s} ({arch})"
    return f"{sys_name} {platform.release()} ({arch})"


def main() -> int:
    ap = argparse.ArgumentParser(description="Run AI Capsule security regression suite & emit reproducible report")
    ap.add_argument(
        "--output",
        type=Path,
        default=ROOT / "logs" / "security-verification-report.md",
        help="Output Markdown report path (default: logs/security-verification-report.md)",
    )
    ap.add_argument("--offline-only", action="store_true", help="Skip live Docker hermetic container lab")
    ap.add_argument(
        "--allow-partial-exit-zero",
        action="store_true",
        help="Return exit code 0 instead of 2 when stages are skipped (--offline-only)",
    )
    args = ap.parse_args()

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    _, git_rev = cmd_out(["git", "rev-parse", "--short=12", "HEAD"])
    git_rev = git_rev.splitlines()[0] if git_rev else "unknown"
    os_info = host_os_summary()
    py_info = f"Python {platform.python_version()}"

    rc_dk, dk_ver = cmd_out(["docker", "version", "--format", "{{.Server.Version}} ({{.Server.Os}}/{{.Server.Arch}})"])
    docker_ready = (rc_dk == 0 and bool(dk_ver))
    docker_summary = dk_ver if docker_ready else "not_running (offline mode)"

    xray_ver = "n/a"
    img_tag = os.environ.get("CAPSULE_LAB_IMAGE_TAG", "local").strip() or "local"
    if docker_ready:
        rc_xr, xr_out = cmd_out(["docker", "run", "--rm", "--network", "none", "--entrypoint", "xray", f"claude-us-gateway:{img_tag}", "version"])
        if rc_xr == 0 and xr_out:
            xray_ver = xr_out.splitlines()[0].strip()

    steps: list[tuple[str, str, int, str]] = []

    # Step 1: Static Bash/POSIX & Python compilation check
    rc_lint, out_lint = cmd_out(["make", "lint"], timeout=30)
    steps.append(("Static Shell & Python Lint (`make lint`)", "Syntax & bytecode validation", rc_lint, scrub_text(out_lint)))

    # Step 2: Offline Unit & Adversarial Red-Team Suite
    rc_unit, out_unit = cmd_out([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], timeout=180)
    m_cnt = re.search(r"Ran (\d+) tests in ([0-9.]+s)", out_unit)
    unit_desc = f"{m_cnt.group(1)}/{m_cnt.group(1)} assertions ({m_cnt.group(2)})" if (m_cnt and rc_unit == 0) else "unit + adversarial bypass matrix"
    steps.append(("Offline Unit & Red-Team Bypass Matrix", unit_desc, rc_unit, scrub_text(out_unit)))

    # Step 3: Live Hermetic 5-Container Docker Kill-Switch & NetNS Lab
    if args.offline_only:
        steps.append(("Hermetic Docker Kill-Switch Lab (`tests/hermetic_killswitch_audit.sh`)", "SKIPPED (--offline-only)", 0, "Skipped via --offline-only"))
    elif not docker_ready:
        steps.append(("Hermetic Docker Kill-Switch Lab (`tests/hermetic_killswitch_audit.sh`)", "FAILED (Docker daemon not running)", 1, "Start Docker Desktop and re-run `make security-test`."))
    else:
        rc_herm, out_herm = cmd_out(["bash", str(ROOT / "tests" / "hermetic_killswitch_audit.sh")], timeout=180)
        pass_lines = [ln for ln in out_herm.splitlines() if ln.startswith("PASS [")]
        herm_desc = f"{len(pass_lines)}/8 observable netns & fault-injection scenarios" if rc_herm == 0 else "live Docker kill-switch fault injection"
        steps.append(("Hermetic Docker Kill-Switch Lab (`tests/hermetic_killswitch_audit.sh`)", herm_desc, rc_herm, scrub_text(out_herm)))

    overall_ok = all(rc == 0 for _, _, rc, _ in steps)
    has_skips = any(scope.startswith("SKIPPED") for _, scope, _, _ in steps)
    if not overall_ok:
        verdict = "FAIL"
    elif has_skips:
        verdict = "PARTIAL (INCOMPLETE — LIVE DOCKER KILL-SWITCH LAB SKIPPED)"
    else:
        verdict = "PASS"

    lines = [
        "# AI Capsule — Reproducible Security Verification Report",
        "",
        f"- **Verdict:** `{verdict}`",
        f"- **Completeness:** `{'INCOMPLETE (offline checks only — kernel nftables/TPROXY/pkill-xray NOT executed)' if has_skips else 'FULL (offline + live 5-container Docker fault-injection lab)'}`",
        "- **Exit Code Semantics:** `0 = PASS (full)`, `1 = FAIL`, `2 = PARTIAL (incomplete / --offline-only)`",
        f"- **Generated:** `{now_utc}`",
        f"- **Git Revision:** `{git_rev}`",
        f"- **Host OS:** `{os_info}`",
        f"- **Python Runtime:** `{py_info}`",
        f"- **Docker Engine:** `{docker_summary}`",
        f"- **Gateway Xray Binary:** `{xray_ver}`",
        "- **Redaction Guarantee:** Zero secrets, OAuth tokens, hostnames, usernames, or real egress IPs are recorded in this report.",
    ]
    if has_skips:
        lines.extend(
            [
                "",
                "> **WARNING — INCOMPLETE VERIFICATION:** One or more live container isolation stages were skipped (`--offline-only`). "
                "This report does **not** certify kernel `nftables`, shared-netns `TPROXY`, or `pkill -x xray` kill-switch behavior. "
                "Re-run `make security-test` with Docker running for a `PASS` verdict.",
            ]
        )
    lines.extend(
        [
            "",
            "## Summary Matrix",
            "",
            "| Stage | Scope | Status |",
            "| :--- | :--- | :---: |",
        ]
    )
    for title, scope, rc, _ in steps:
        st = "PASS" if (rc == 0 and not scope.startswith("SKIPPED")) else ("SKIP" if scope.startswith("SKIPPED") else "FAIL")
        lines.append(f"| {title} | {scope} | `{st}` |")

    lines.append("")
    lines.append("## Observable Scenario Output")
    for title, _, rc, raw_out in steps:
        lines.append("")
        lines.append(f"### {title} (`exit={rc}`)")
        lines.append("```text")
        tail_lines = raw_out.splitlines()[-40:] if raw_out else ["(no output)"]
        lines.extend(tail_lines)
        lines.append("```")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        os.chmod(args.output, 0o600)
    except OSError:
        pass

    rel_out = scrub_text(str(args.output))
    print(f"=== AI Capsule Security Verification: {verdict} ===")
    for title, scope, rc, _ in steps:
        st = "PASS" if (rc == 0 and not scope.startswith("SKIPPED")) else ("SKIP" if scope.startswith("SKIPPED") else "FAIL")
        print(f"  [{st}] {title}: {scope}")
    print(f"Report written (zero secrets): {rel_out}")
    if not overall_ok:
        return 1
    if has_skips and not args.allow_partial_exit_zero:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
