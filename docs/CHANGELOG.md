# Changelog

All notable architectural and hardening milestones of **AI Capsule** are documented in this file.

## [v1.5.3] — 2026-12-31
### Added
- **Physical Apple Silicon `macOS (arm64)` + `Docker Desktop` Full Verification Report (`docs/VERIFIED_MACOS_ARM64_REPORT.md`):** Executed the complete `make security-test` suite (`36/36` offline unit/Red-Team + `8/8` live 5-container `nftables`/`TPROXY`/`SOCK_DGRAM`/`pkill -x xray` fault-injection lab) against freshly built container images (`CAPSULE_LAB_IMAGE_TAG`) on physical Apple Silicon `macOS (arm64)` with `Docker Desktop` (`linux/arm64`) and committed the zero-secret `Verdict: PASS` baseline report.
- **Fail-Closed `exit 2` on `PARTIAL` (`--offline-only`) Runs (`scripts/run_security_test.py`, `.github/workflows/ci.yml`):** Incomplete verification runs (`--offline-only`) now exit with status code `2` by default (`0 = PASS`, `1 = FAIL`, `2 = PARTIAL`) so automated pipelines never mistake a skipped live Docker lab for full certification (with explicit `--allow-partial-exit-zero` opt-in when needed).
- **Full 3-Image OS + Library Trivy Scans & Automated GitHub Releases (`.github/workflows/ci.yml`, `tests/test_guards.py`):** Expanded Trivy `vuln-type: os,library` (`HIGH,CRITICAL`) advisory reports to cover all three images (`trivy-{gateway,tproxy,workspace}-advisories.txt`, enforced by unit test) and added a least-privilege `publish-release` job (`github-actions[bot]`) that publishes official GitHub Releases on `v*` tags attaching `SHA256SUMS.txt`, all 3 SPDX SBOMs, all 3 Trivy reports, and both Linux + macOS verification reports once all CI jobs succeed.
- **Linear `O(N)` Underscore Marker Guard, Instant `zTXt` Bomb Short-Circuit & `Sift` Browser Guidance (`containers/workspace/content-guard.py`, `docs/ARCHITECTURE.md`):** Hardened `has_forbidden_token_hash()` to split underscore-delimited identifiers in a single `O(N)` pass without regex backtracking on multi-MiB blobs, short-circuited oversized PNG `zTXt` chunks immediately before scanning the first `1 MiB` prefix, and documented active `Sift` (`s-122.js`) companion-browser isolation rules.

## [v1.5.2] — 2026-12-30
### Added
- **Native `macos-latest` (`arm64`) CI Job & Explicit Platform Verification Matrix (`.github/workflows/ci.yml`, `SECURITY.md`):** Added native Apple Silicon macOS runner verification covering stock `/bin/bash 3.2.57`, `plutil -lint`, `capsule-us-browser --init-only`, `capsule-us doctor`, live `age` round-trip restore, and `PARTIAL` report honesty, alongside a transparent scope table distinguishing cloud CI guarantees from local `macOS + Docker Desktop` certification.
- **Supply-Chain Hardening (40-Char Action SHAs, SPDX SBOMs & Trivy CVE Gates):** Pinned all GitHub Actions to immutable 40-character commit SHAs, enforced mandatory `sha256sum -c -` on Xray archives and OS security patch upgrades during image builds, generated SPDX JSON SBOMs (`sbom-{gateway,tproxy,workspace}.spdx.json`), gated on `CRITICAL` unpatched OS CVEs via `aquasecurity/trivy-action`, and added automated supply-chain pin assertions.
- **Fail-Closed `age` Restore, `swap-next` Rollback & Expanded Secret Redaction (`bin/capsule-us restore`, `scripts/run_security_test.py`):** Added two-phase staged `capsule-us restore` (validating `age` decryption and tar path-traversal safety before mutating `/home/dev` or `browser-profile`), automated `swap-next` rollback tests, expanded `scrub_text()` redaction (`AGE-SECRET-KEY-1*`, `sk-ant-*`, `ghp_*`/`github_pat_*`, `AKIA*`, `Bearer` tokens, host paths, and non-RFC5737 public IPv4s), and automated `36/36` doc-to-test count parity enforcement (fixing a stale `30/30` caption in `README.md` and `assets/live-demo.gif`).

## [v1.5.1] — 2026-12-29
### Added
- **Zero-Token Hermetic Docker NetNS & Kill-Switch Lab (`tests/hermetic_killswitch_audit.sh`, `make audit-hermetic`, CI Job 2):** Spins up an isolated 5-container lab (`172.30.60.0/24` `--internal` + `172.30.61.0/24` simulated WAN with a `rogue-target` listener) requiring zero external servers or tokens. Verifies live `TPROXY`, `CapEff=0000000000000000`, `NoNewPrivileges=1`, `SOCK_RAW` denial, `/var/run/docker.sock` absence, SSRF (`169.254.169.254`) blocks, restricted TLD sinkhole (`127.0.0.1`), and dual `pkill -x xray` fault injection in both `gateway` and `tproxy` (`8/8 PASS`).
- **Operational Diagnostic & Core-Only Audit (`capsule-us doctor` & `capsule-us check --core`):** Separates mandatory container/kernel/guard invariants from optional host Chrome/Private-Relay contours and prints human-readable failure causes with 1-line remediation commands.
- **Expanded 30/30 Bypass & Escape Matrix (`docs/BYPASS_MATRIX.md` & `tests/test_redteam_adversarial.py`):** Added static `compose.yaml` privilege/socket invariants, Unicode Cyrillic homoglyph + zero-width bypass tests, subshell/backtick nested headless blocks, non-TTY piped `stdin` blocks, `ANTHROPIC_UNIX_SOCKET` / `NODE_EXTRA_CA_CERTS` / `NODE_TLS_REJECT_UNAUTHORIZED` leak matrix, and `.git` worktree pointer (`gitdir:`) + historical commit author audits.

## [v1.5.0] — 2026-12-29
### Added
- **Dual-Mode Upstream Renderer (`SOCKS5` Quickstart + `VLESS + REALITY`):** `scripts/generate_gateway_config.py` and `config/relay-socks5.example.json` now support direct `SOCKS5` upstreams (including local `ssh -D` tunnels and residential SOCKS5 endpoints) alongside `VLESS + REALITY`, preserving the exact single-`IPv4:port` `nftables` `policy drop` kill switch and `tcp://1.1.1.1:53` tunnel DNS.
- **Adversarial Red-Team Test Suite (`tests/test_redteam_adversarial.py`):** Added 8 active bypass tests (`25/25` offline suite total) covering symlink aliasing to `.credentials.json`/`.mcp.json`/`settings.local.json`, shell wildcard globs (`~/.claude/.cred*`), `/etc/devbox` reads, compressed PNG `zTXt` smuggling & `4 MiB` `zTXt` decompression-bomb resistance, JPEG `APP1` vs. entropy-pixel UTF-8 isolation, `.git/config` RCE directives (`fsmonitor`, `sshCommand`, `credential.helper=!`), and `CLAUDE_CODE_ARGS_FROM_ENV` injection.
- **Symlink `realpath` & `zTXt` Bomb Hardening (`content-guard.py`):** Enforced `os.path.realpath()` across all protected state/settings/MCP file checks, blocked `/etc/devbox` and `~/.config/anthropic` access, and bounded PNG `zTXt` zlib decompression to `1 MiB` (failing closed on oversized metadata chunks).
- **Formal Threat Model & Stock macOS Compatibility (`SECURITY.md`):** Documented explicit In-Scope Guarantees vs. Out-of-Scope Non-Goals, agent-agnostic sandbox usage (`Claude Code`, `Codex CLI`, `Gemini CLI`, `Aider`, `OpenCode`), boundary-filtered Bun symbol unpacking (`scripts/diff_cli_flags.py`), and out-of-the-box support for stock macOS Xcode Python `3.9+` and Bash `3.2+`.

## [v1.4.8] — 2026-12-28
### Added
- **Host Native Desktop Guard (`#13`):** Pre-flight and audit detection for native macOS `Claude.app` (`com.anthropic.claudefordesktop` / Umber Finch device-check module) across `/Applications`, `~/Applications`, `Library`, and running processes.
- **5-Slot Daytime Catch-Up Scheduler:** `config/launchd/local.capsule.daily-audit.plist.example` and `capsule-us-daily-audit --scheduled` deduplicate daily runs via `.done-date` / `.skip-date` state files so sleeping laptops still complete one audit upon waking.
- **Calm `AUTH_EXPIRED` Lifecycle (`#23`):** Distinguishes normal 30-day `refreshTokenExpiresAt` expiration (`27/28 PASS`) from infrastructure failures, preserving encrypted weekly backups when the home volume is sterile.

## [v1.4.6] — 2026-12-23
### Added
- **Claude Code `2.1.352–2.1.357` Symbol-Table Guards:** Blocked `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_PERSONAL_HOOKS_OFF`, `ANTHROPIC_UNIX_SOCKET`, `CLAUDE_CODE_USE_GATEWAY_AUTH`, `CLAUDE_CODE_OVERRIDE_DATE`, and `CLAUDE_CODE_RUNNER_*` by variable existence (`${!var+x}`).
- **Settings & Sandbox Hardening (`#11`, `#25`):** Blocked `pluginRedirects`, `sandbox.network.allowLocalPorts`, `runSessionStartHooksOfNewPlugins`, and `allowModsToWriteUserSettings`.
- **Offline Staged Upgrade Suite:** Expanded `stage-next` `--network none` verification to `26/26` negative wrapper assertions plus automated Bun symbol-table flag diffing (`scripts/diff_cli_flags.py`).

## [v1.4.3] — 2026-12-18
### Added
- **Nested Headless & Self-Tamper Protection (`content-guard.py`):** Blocked `claude-real -p`, `CLAUDE_ALLOW_*_ONCE`, and `Write`/`Edit`/`Bash` modifications to `/home/dev/.claude/hooks/*` and user-level `settings*.json`.
- **Per-Prompt Daytime Window Guard:** Enforced `08:30–22:00 America/New_York` on `UserPromptSubmit` with `#night-ok` single-prompt override and live `9/9` `guard_selftest` inside `#28`.
- **Host Tunnel Loop Guard:** Hard-stops `preflight_check` if `RELAY_ENTRY_IP` routes through a `utun*` virtual interface on macOS.

## [v1.4.1] — 2026-12-17
### Added
- **Structural Image Metadata Attachment Parser:** Inspects `PNG` (`tEXt`/`zTXt`/`iTXt`/`eXIf`), `JPEG` (`APP1`/`COM`), and `WebP` (`EXIF`/`XMP `) metadata chunks in `UserPromptSubmit` `attachments` without scanning compressed pixel data.
- **Salted SHA-256 Infrastructure Token Hashing:** Eliminated plaintext infrastructure markers inside `/home/dev` via one-way salted 16-hex SHA-256 prefixes (`scripts/init_identity.py --markers`).
- **OAuth Logout/Reset Shield:** Prevents accidental `claude auth logout` / `login` while a valid `refreshToken` is active.

## [v1.3.6] — 2026-12-09
### Added
- **Zero-Mutation `SendFeedback` Lock:** Enforced `"feedbackDrafts": "off"` in `settings.json` + `PreToolUse` `SendFeedback` denial + `/feedback` & `/bug` prompt blocks, plus `age`-encrypted `/tmp` scratchpad archiving on `recreate`.
- **Single-Instance & Working-Hours CLI Guards:** Prevented concurrent interactive `claude-real` sessions and accidental night launches.

## [v1.3.0] — 2026-12-03
### Added
- **Content-Flow Audit (`#28`) & `age` Keychain Backups:** Added `\u04xx` escape scanning, `content-guard.py` hooks, and streaming `age` backups backed by macOS Keychain (`capsule-backup-age`).
- **Release-Channel Parity (`#26`) & Session-Safe `recreate`:** Added `show_active_session` protection (`exit 3` when live) and `npm stable` parity tracking.

## [v1.1.0] — 2026-11-27
### Added
- **Existence-Checked Telemetry Guards & 4-DB `vet-ip`:** Transitioned `claude-cli-guard` to `${!env_var+x}` checks, added `ipquery.io` + `proxycheck.io` + `ip-api.com` + `scamalytics.com` (`>= 3/4` consensus), `TCP MSS = 1360` clamping (`#18`), `DoH=off` browser lock (`#21`), iCloud Private Relay guard (`#24`), and MCP/plugin minimalism (`#25`).

## [v1.0.0] — 2026-11-14
### Added
- Initial 3-container architecture (`gateway`, `workspace`, `tproxy`), dual `nftables` IPv4/IPv6 `policy drop` kill switches, tunnel-routed TCP DNS (`us-tunnel-dns`), sterile isolated Chrome launcher (`SingletonSocket` 2-phase cold start), Zero-Trust Airlock scanner, and 60s server-side `ip-pin-watchdog.sh`.
