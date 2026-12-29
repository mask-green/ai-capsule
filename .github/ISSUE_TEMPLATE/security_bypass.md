---
name: Guard / Isolation Edge Case
about: Report a non-sensitive CLI flag drift or hook edge case (for security bypasses see SECURITY.md)
title: "[GUARD] "
labels: security, hardening
---

> **Important:** For active kill-switch or credential-isolation bypasses, follow private disclosure in `SECURITY.md` instead of opening a public issue.

## Component
- [ ] `containers/workspace/claude-cli-guard`
- [ ] `containers/workspace/content-guard.py`
- [ ] `scripts/diff_cli_flags.py`
- [ ] `bin/capsule-us` (`28/28` audit)
- [ ] `bin/capsule-us-browser`

## Description & Reproduction
