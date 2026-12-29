# Security Policy & Operational Invariants

## Scope

**AI Capsule** is a local macOS container sandbox and workspace hygiene suite built to isolate AI CLI agents (`Claude Code`, etc.) and their companion browser session behind a deterministic, fail-closed network and filesystem boundary.

## Core Security Guarantees

1. **Dual Independent `nftables` Kill Switches (`IPv4` + `IPv6` `policy drop`)**
   - `capsule-tproxy` shares the `workspace` network namespace (`internal: true` bridge with zero host ports) and enforces kernel `TPROXY` (`:12345`) with `TCP MSS = 1360`, dropping all raw UDP/QUIC and IPv6 packets.
   - `capsule-gateway` enforces a second `nftables` `output` `policy drop` chain permitting egress **exclusively** to the single configured relay `IPv4:port`. If the `xray` process terminates, zero packets can leave the container.
2. **Zero `*_PROXY` Environment Leakage & Natural Telemetry Parity**
   - `workspace` runs with zero `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` environment variables and blocks 80+ hidden `OTEL_*`, `ANT_OTEL_*`, `CCR_*`, `DISABLE_TELEMETRY`, and `CLAUDE_CODE_*` environment overrides **by key existence** (`in process.env`).
3. **Zero-Trust Airlock & Salted SHA-256 Content Guard**
   - Both the pre-launch scanner (`capsule-us check` `#11`) and the in-session hook (`content-guard.py` on `UserPromptSubmit` + `PreToolUse`) block non-policy scripts, strip `PNG`/`JPEG`/`WebP` EXIF/XMP chunks, audit `git` history/remotes (`wcRemoteHashByRoot`), and verify prompts against one-way salted SHA-256 token hashes so zero sensitive infrastructure strings reside inside `/home/dev`.
4. **Encrypted Offline Identity Backups (`age` + macOS Keychain)**
   - `capsule-us backup` streams `/home/dev` and `browser-profile` directly through `age` using a public recipient key on disk while keeping the private identity strictly inside macOS Keychain (`capsule-backup-age`). Plaintext identity archives are refused (`fail-closed`).

## Reporting a Vulnerability

If you discover a bypass in:
- `nftables` kill-switch isolation (`gateway` or `tproxy`),
- `claude-cli-guard` argument or environment existence checks,
- `content-guard.py` prompt/attachment/tool hooks or self-tamper protection,
- `capsule-us-browser` WebRTC / DNS / DoH isolation,

please report it privately via **maskgrllc@gmail.com** (or open a GitHub Security Advisory on `mask-green/ai-capsule`) before public disclosure. Include minimal reproduction steps and the output of `capsule-us check`.
