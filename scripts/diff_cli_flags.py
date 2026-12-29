#!/usr/bin/env python3
"""Offline Bun symbol-table environment-flag extractor & diff auditor for Claude Code binaries.

Splits packed symbol-table runs inside the compiled Bun executable (`claude.exe`) across 11 target prefixes
so newly introduced telemetry, gateway, runner, cowork, OAuth, or sandbox override flags are caught BEFORE upgrading.
"""
import argparse
import pathlib
import re
import sys

SPLIT_RE = re.compile(
    r"(?=(?:CLAUDE_CODE_|CLAUDE_REMOTE_|CLAUDE_COWORK_|CLAUDE_RUNNER_|CLAUDE_GATEWAY_|"
    r"CLAUDE_LOCAL_|CLAUDE_INTERNAL_|CLAUDE_TRUSTED_|CLAUDE_CHROME_|CLAUDE_AGENT_|"
    r"CLAUDE_PTY_|CLAUDE_DEBUG|ANT_OTEL_|(?<!ANT_)OTEL_|(?<!CLAUDE_CODE_)CCR_|ANTHROPIC_|"
    r"DISABLE_|NODE_|BUN_|GIT_|AWS_|GOOGLE_|VERTEX_|BASH_|REPL_|TMUX_|XDG_|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY))"
)
KEEP_PREFIXES = (
    "CLAUDE_CODE_",
    "CLAUDE_REMOTE_",
    "CLAUDE_COWORK_",
    "CLAUDE_RUNNER_",
    "CLAUDE_GATEWAY_",
    "CLAUDE_LOCAL_",
    "CLAUDE_PTY_",
    "ANT_OTEL_",
    "OTEL_",
    "CCR_",
    "ANTHROPIC_",
)
SCAN_RE = re.compile(
    rb"(?:CLAUDE_(?:CODE|REMOTE|COWORK|RUNNER|GATEWAY|LOCAL|PTY)_|ANT_OTEL_|OTEL_|CCR_|ANTHROPIC_)[A-Z0-9_]{2,160}"
)


def extract_flags(binary_path: pathlib.Path) -> set[str]:
    raw = binary_path.read_bytes()
    found: set[str] = set()
    for m in SCAN_RE.finditer(raw):
        s = m.group(0).decode("ascii", errors="ignore")
        for part in SPLIT_RE.split(s):
            part = part.strip("_")
            if part.startswith(KEEP_PREFIXES) and 6 <= len(part) <= 72:
                found.add(part)
    return found


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract or diff hidden env flags from Claude Code Bun binaries")
    ap.add_argument("current", type=pathlib.Path, help="Path to current claude.exe (or extracted flag list)")
    ap.add_argument("next_bin", nargs="?", type=pathlib.Path, help="Optional path to candidate claude.exe to diff against")
    args = ap.parse_args()

    cur = extract_flags(args.current)
    if not args.next_bin:
        for tok in sorted(cur):
            print(tok)
        return 0

    nxt = extract_flags(args.next_bin)
    added = sorted(nxt - cur)
    removed = sorted(cur - nxt)
    print(f"# Current flags: {len(cur)} | Candidate flags: {len(nxt)} | Added: {len(added)} | Removed: {len(removed)}")
    for tok in added:
        print(f"+ {tok}")
    for tok in removed:
        print(f"- {tok}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
