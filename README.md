<p align="center">
  <img src="assets/hero-banner.svg" alt="AI Capsule — 7-Layer Fail-Closed Container Sandbox for macOS & Linux" width="100%"/>
</p>

<p align="center">
  <a href="https://github.com/mask-green/ai-capsule/actions/workflows/ci.yml"><img src="https://github.com/mask-green/ai-capsule/actions/workflows/ci.yml/badge.svg" alt="Security & Isolation CI"/></a>
  <a href="docs/BYPASS_MATRIX.md"><img src="https://img.shields.io/badge/unit%20%26%20red--team%20tests-36%2F36%20passing-10b981" alt="Unit and Red-Team Tests 36/36 Passing"/></a>
  <a href="tests/hermetic_killswitch_audit.sh"><img src="https://img.shields.io/badge/hermetic%20kill--switch%20lab-8%2F8%20passing-10b981" alt="Hermetic Kill-Switch Lab 8/8 Passing"/></a>
  <a href="docs/AUDIT_28_CHECKS.md"><img src="https://img.shields.io/badge/security%20audit-28%2F28%20invariants-10b981" alt="28/28 Invariants"/></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/threat%20model-documented-6366f1" alt="Threat Model Documented"/></a>
  <a href="#quickstart"><img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20(arm64%20%2F%20x86__64)-0f172a" alt="macOS and Linux"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-3b82f6.svg" alt="MIT License"/></a>
</p>

**AI Capsule** is a 7-layer, fail-closed container sandbox, kernel network boundary, and workspace hygiene suite for **macOS** and **Linux**. It runs interactive AI CLI agents (such as `Claude Code`) and an optional isolated Chrome/Chromium contour with **dual `nftables` kill switches**, **shared-netns kernel `TPROXY` (`zero *_PROXY` env vars)**, **tunnel-aligned TCP DNS**, **existence-checked CLI binary wrappers**, and **structural EXIF/git airlock guards**.

> **Cross-Platform Parity (`macOS` + `Linux`):** The entire 3-container core (`gateway`, `workspace`, `tproxy`), kernel `TPROXY` + dual `nftables` `policy drop` kill switches, pre-launch `.git`/EXIF Airlock, CLI & hook guards, `age`-encrypted backup/restore (`CAPSULE_AGE_IDENTITY_FILE` on Linux / Keychain on macOS), `./bin/capsule-us doctor`, `./bin/capsule-us check --core` (25 core invariants), `make demo`, and `make security-test` run natively on both **Linux (`Docker Engine`)** and **macOS (`Docker Desktop`)**. On **macOS**, `capsule-us check` adds 3 host-specific checks (`28/28` total: macOS Keychain integration, iCloud Private Relay detection, and `/Applications` native desktop guard).

---

## 20-Second Live Walkthrough (`diff_cli_flags.py` -> `pkill xray` Kill Switch -> `36/36` Red-Team)

<p align="center">
  <img src="assets/live-demo.gif" alt="AI Capsule 20-second live terminal demo: unpacking 273 hidden Bun flags, live pkill xray kill switch, and 36/36 Red-Team suite" width="100%"/>
</p>

---

## Try the Standalone Audit Tools in 10 Seconds (Zero Docker Setup)

Even before deploying the full 3-container stack, you can run AI Capsule's standalone inspection tools directly on any macOS or Linux machine:

```bash
git clone https://github.com/mask-green/ai-capsule.git
cd ai-capsule

# 1. Unpack & list all hidden CLAUDE_*, ANT_OTEL_*, CCR_* & OTEL_* flags compiled inside a Claude Code binary
python3 scripts/diff_cli_flags.py "$(command -v claude)"

# 2. Diff two CLI releases offline to spot newly introduced telemetry/sandbox flags before upgrading
python3 scripts/diff_cli_flags.py /path/to/old/claude.exe /path/to/new/claude.exe

# 3. Vet any candidate IPv4 across 4 independent fraud/ASN databases (>= 3/4 fail-closed consensus)
./bin/capsule-us vet-ip 198.51.100.42 --local

# 4. Run the 36/36 offline unit, operational & adversarial Red-Team bypass suite (0 network calls)
make test

# 5. Evaluate the live container UX, TPROXY & kill switch with ZERO external relay and ZERO tokens
make demo

# 6. Diagnose setup (zero-secret output) & generate a shareable security verification report
./bin/capsule-us doctor
make security-test
```

---

## Live `28/28` Invariant Audit

<p align="center">
  <img src="assets/audit-terminal.svg" alt="capsule-us check 28/28 PASS terminal output" width="100%"/>
</p>

---

## 5 Non-Obvious Discoveries That Shaped AI Capsule

Full write-up: **[`docs/RESEARCH_FINDINGS.md`](docs/RESEARCH_FINDINGS.md)**

1. **The `key in process.env` Telemetry Paradox:** Compiled Bun CLI bundles test variable *existence* (`"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" in process.env`). Setting `=0` or `=""` still triggers override branches and mutates GrowthBook feature gates. AI Capsule enforces `unset` across 80+ variables and 14 prefix wildcards, blocking defined keys via `${!var+x}`.
2. **Concatenated Bun Symbol-Table Flag Drift:** Minor CLI releases introduce undocumented flags (`CLAUDE_CODE_PERSONAL_HOOKS_OFF`, `CLAUDE_CONFIG_DIR`, `ANTHROPIC_UNIX_SOCKET`, `CLAUDE_CODE_ARGS_FROM_ENV`, `ANT_OTEL_*`, `CCR_*`) packed into contiguous byte runs without null delimiters. [`scripts/diff_cli_flags.py`](scripts/diff_cli_flags.py) unpacks and diffs them offline (`--network none`) during `stage-next`.
3. **The Anycast EDNS Continent Split:** Sending `ATYP=0x03` domain names to multi-region ISP gateways resolves DNS at the nearest ingress POP (e.g., Europe) while TCP exits in North America. AI Capsule routes DNS over TCP (`tcp://1.1.1.1:53`) through the pinned egress IP itself (`IPOnDemand` + `UseIPv4`).
4. **UTF-8 Hallucinations in Compressed Image Pixels:** Running UTF-8 script regexes over raw PNG/JPEG files produces ~15–30% false positives on random compressed `IDAT`/DCT bytes (`0xD0 0x90..`). AI Capsule parses structural chunks (`tEXt`/`zTXt`/`iTXt`/`eXIf`/`APP1`/`COM`/`EXIF`/`XMP `) without touching pixel streams.
5. **The PMTUD `1360` MSS Cliff:** Short `curl` checks pass while 100 KB multi-file prompts stall silently over `VLESS + REALITY` tunnels when ICMP Fragmentation Needed packets drop. Both `tproxy` and `gateway` clamp `tcp option maxseg size set 1360` in kernel `nftables`.

---

## How AI Capsule Compares

| Capability | Shell `HTTP_PROXY` | Generic Docker Devbox | Antidetect Browsers | Cloud Remote Desktop | **AI Capsule (`v1.5.3`)** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Zero `*_PROXY` Env Leakage (Kernel `TPROXY`)** | No | No | N/A | Yes | **Yes** |
| **Dual Independent `nftables` Kill Switches (v4+v6)** | No | No | No | No | **Yes (`tproxy` + `gateway`)** |
| **Anycast EDNS <-> TCP Egress Geography Parity** | No | No | Partial | Yes | **Yes (`tcp://1.1.1.1:53`)** |
| **80+ Existence-Checked CLI Env & Headless Guards** | No | No | N/A | No | **Yes (`claude-cli-guard`)** |
| **Git `remoteHash` / Log / Structural EXIF Airlock** | No | No | No | No | **Yes (`#11` + `#28` Hook)** |
| **Local Custody of Code & OAuth Credentials** | Yes | Yes | Yes | **No (Cloud Risk)** | **Yes (`age` + Keychain)** |
| **Companion Isolated Browser Sharing Exact Egress** | No | No | CLI Blind | Latency Heavy | **Yes (`SingletonSocket`)** |

---

## Architecture Overview

```mermaid
flowchart LR
  subgraph Host["macOS / Linux Host"]
    Airlock["Airlock Directory (Pre-Flight Hygiene Scan)"]
    Browser["Sterile Chrome/Chromium (DoH=off, WebRTC UDP=off, Geo=blocked)"]
    Keychain["macOS Keychain or 0600 age Identity"]
  end

  subgraph Docker["Isolated Docker Networks (IPv6 Disabled)"]
    subgraph NetNS["Shared Network Namespace (172.30.50.10)"]
      WS["claude-us-workspace (UID 501, Zero *_PROXY, Guards & Hooks)"]
      TP["claude-us-tproxy (Kernel TPROXY :12345, MSS 1360, nftables Drop)"]
    end

    GW["claude-us-gateway (DNS Sinkhole 127.0.0.1, Single-IP nftables Drop)"]
  end

  subgraph Remote["Dedicated Relay & Egress"]
    Relay["VLESS + REALITY Relay (Tunnel TCP DNS 1.1.1.1:53, 60s Watchdog)"]
    ISP["Pinned Residential ISP Egress (4-DB Vetted, Risk <= 15)"]
  end

  Airlock -->|":rw /workspace/projects"| WS
  WS -->|"Raw TCP"| TP
  TP -->|"SOCKS5 172.30.50.2:1080"| GW
  Browser -->|"SOCKS5h 127.0.0.1:18085"| GW
  GW -->|"VLESS + REALITY :8443"| Relay
  Relay -->|"UseIPv4"| ISP
  Keychain -.->|"Encrypted Stream"| WS
```

---

## The 7 Defense Layers

| Layer | Component | What It Enforces |
| :--- | :--- | :--- |
| **L1. Dual Kernel Kill Switch** | `containers/tproxy` & `containers/gateway` | `claude_us_internal` (`internal: true`) has no external route. Both `tproxy` and `gateway` enforce `nftables` IPv4 + IPv6 `policy drop` with `TCP MSS = 1360`. `gateway` permits outbound TCP exclusively to one literal relay `IPv4:port`. |
| **L2. Tunnel-Aligned TCP DNS** | `scripts/generate_gateway_config.py` & `relay/` | Restricted TLDs and external probe domains sinkhole locally to `127.0.0.1` (zero external DNS packets). Legitimate DNS queries travel over TCP (`tcp://1.1.1.1:53`) through the pinned egress IP (`IPOnDemand` + `UseIPv4`), aligning TCP and EDNS geography. |
| **L3. Hardware & Telemetry Parity** | `compose.yaml` & `containers/workspace` | Persistent `:ro` `/etc/machine-id` & `/var/lib/dbus/machine-id`, pinned unicast MAC, pinned hostname, `America/New_York` TZ, `en_US.UTF-8` locale, zero `*_PROXY` variables, and natural default telemetry (`autoUpdatesChannel: "stable"`). |
| **L4. CLI Binary Wrapper** | `containers/workspace/claude-cli-guard` | Wraps `claude-real` to block 80+ hidden telemetry/gateway/runner/cowork env overrides **by key existence** (`${!var+x}`), blocks headless flags (`-p`, `--print`, `--sdk-url`, non-TTY `stdin`), enforces MCP/plugin minimalism, shields active OAuth tokens from accidental logout, and guards single-instance concurrency & daytime NY hours. |
| **L5. In-Session Content Hook** | `containers/workspace/content-guard.py` | Hooks `UserPromptSubmit` and `PreToolUse` (`Read\|Write\|Edit\|MultiEdit\|NotebookEdit\|Bash\|SendFeedback`). Blocks non-policy scripts, `\u04xx` escapes, host paths, salted SHA-256 infrastructure hashes (zero plaintext markers in `/home/dev`), PNG/JPEG/WebP metadata chunks, nested `claude-real -p` bypasses, and self-tampering. |
| **L6. Sterile Browser Contour** | `bin/capsule-us-browser` | Pre-verifies `127.0.0.1:18085` egress IP before opening a window. Launches isolated Chrome via clean `env -i` and 2-phase `SingletonSocket` startup with `--host-resolver-rules=MAP * ~NOTFOUND`, `DoH=off`, `--disable-quic`, `disable_non_proxied_udp`, `geolocation=2`, `MediaRouter=off`, and zero CDP flags (`navigator.webdriver === false`). |
| **L7. Continuous 28/28 Audit & `age` Vault** | `bin/capsule-us` & `bin/capsule-us-daily-audit` | 28-point invariant audit (`--core` for Linux/headless), remote 4-DB IP reputation vetting (`ipquery.io`, `proxycheck.io`, `ip-api.com`, `scamalytics.com` with `>= 3/4` fail-closed consensus), offline staged upgrades (`stage-next` with 26 `--network none` assertions + Bun symbol-table diffing), and `age`-encrypted identity backups backed by macOS Keychain or a `0600` keyfile on Linux. |

---

## Agent-Agnostic Core + Pluggable `Claude Code` Profile

AI Capsule separates universal kernel/filesystem isolation from agent-specific runtime instrumentation:

- **Universal Agent Sandbox (Layers L1–L3 & L6–L7):** Kernel `TPROXY` (`zero *_PROXY`), dual `nftables` IPv4/IPv6 `policy drop` kill switches, tunnel-routed TCP DNS (`tcp://1.1.1.1:53`), pre-launch `.git` / EXIF Airlock (`#11`), sterile companion Chrome (`:18085`), and `age` + macOS Keychain backups work identically for **any** CLI agent installed inside `/workspace` (`Claude Code`, `Codex CLI`, `Gemini CLI`, `Aider`, `OpenCode`, or custom Python/Node/Rust agents).
- **Deep `Claude Code` Profile (Layers L4–L5):** `claude-cli-guard`, `content-guard.py`, and `scripts/diff_cli_flags.py` add binary-level existence checks across 80+ hidden `in process.env` gates, offline Bun symbol-table diffing (`stage-next`), and `UserPromptSubmit` / `PreToolUse` hooks.
- **Explicit Threat Model & Non-Goals:** See [**`SECURITY.md`**](SECURITY.md) for the formal boundary matrix (including what AI Capsule guarantees deterministically vs. out-of-scope Linux VM hypervisor / browser renderer 0-days) and [**`tests/test_redteam_adversarial.py`**](tests/test_redteam_adversarial.py) for the active bypass test suite.

---

## Repository Structure

```text
ai-capsule/
├── Makefile                             # Developer workflows (init, config, build, up, check, test, e2e)
├── compose.yaml                         # 3-container topology (gateway, workspace, tproxy)
├── .env.example                         # Parameterized host & container configuration template
├── assets/                              # Pure-vector SVG architecture banner & audit showcase
├── bin/
│   ├── capsule-us                       # Primary CLI controller, pre-flight gate & 28/28 auditor
│   ├── capsule-us-browser               # Isolated Chrome launcher with WebRTC/DNS/DoH/Geo locks
│   └── capsule-us-daily-audit           # Zero-token scheduled LaunchAgent auditor & backup runner
├── config/
│   ├── relay-client.example.json        # Production VLESS+REALITY upstream template
│   ├── relay-socks5.example.json        # 60-second direct SOCKS5 / ssh -D upstream template
│   └── launchd/
│       └── local.capsule.daily-audit.plist.example
├── containers/
│   ├── gateway/                         # Egress router, DNS sinkhole & single-IP nftables kill switch
│   ├── tproxy/                          # Shared-netns kernel TPROXY (:12345) & MSS=1360 clamping
│   └── workspace/                       # Devbox image, claude-cli-guard & content-guard.py hook
├── relay/                               # Server-side VLESS+REALITY template & 60s IP-pin watchdog
├── scripts/
│   ├── init_identity.py                 # Generates machine-id, unicast MAC & salted SHA-256 marker hashes
│   ├── generate_gateway_config.py       # Renders chmod 0600 gateway/xray.json & nftables.conf
│   └── diff_cli_flags.py                # Offline Bun symbol-table unpacker & env-flag diff auditor
├── docs/
│   ├── ARCHITECTURE.md                  # Deep-dive engineering whitepaper
│   ├── BYPASS_MATRIX.md                 # Formal 22-vector bypass & fault-injection test matrix
│   ├── RESEARCH_FINDINGS.md             # 5 empirical discoveries from CLI & network red-teaming
│   ├── AUDIT_28_CHECKS.md               # Complete 28/28 invariant matrix & remediation guide
│   ├── IOS_COMPANION_SETUP.md           # Pairing iOS/iPadOS to the identical VLESS+REALITY egress
│   └── CHANGELOG.md                     # Engineering release history
└── tests/
    ├── test_guards.py                   # Offline unit & fresh-clone test suite
    ├── test_redteam_adversarial.py      # Adversarial Red-Team symlink/socket/zTXt-bomb/git-RCE suite
    ├── hermetic_killswitch_audit.sh     # Zero-token 5-container Docker netns & pkill-xray lab
    └── e2e_and_killswitch.sh            # Live upstream E2E & active `pkill xray` kill-switch test
```

---

## Quickstart

### Prerequisites
- **Host OS & Container Runtime (either platform):**
  - **Linux (`Ubuntu 22.04+ / Debian 12+ / Fedora`, `x86_64` or `arm64`, kernel `5.10+`):** **Docker Engine** + `docker compose` plugin (`nftables` & `TPROXY` kernel modules enabled). Install tools: `sudo apt-get install -y python3 jq curl age`
  - **macOS `14+` (`Apple Silicon arm64` or `Intel x86_64`):** **Docker Desktop** (LinuxKit VM provides `nftables` & `TPROXY`). Works with stock Xcode `/usr/bin/python3` (`3.9+`) and `/bin/bash` (`3.2`). Install tools: `brew install jq age`
- **Optional Companion Browser:** Google Chrome (`/Applications/Google Chrome.app` on macOS, or `google-chrome` / `chromium` on desktop Linux; headless/SSH Linux servers work cleanly without a browser via `./bin/capsule-us check --core`)
- **Upstream Egress (choose either mode):**
  - **60-Second Direct `SOCKS5` Mode:** Any dedicated `SOCKS5` proxy IPv4:port or host `ssh -D` tunnel ([`config/relay-socks5.example.json`](config/relay-socks5.example.json)) — zero relay server setup required.
  - **Production `VLESS + REALITY` Mode:** Dedicated upstream relay bound 1:1 to a clean residential ISP IPv4 address ([`config/relay-client.example.json`](config/relay-client.example.json) & [`relay/`](relay/)).

### 1. Initialize Hardware Identity & Upstream Mode
```bash
git clone https://github.com/mask-green/ai-capsule.git
cd ai-capsule

# Generate persistent machine-id, unique locally-administered MAC, and .env (chmod 0600)
make init

# Option A (60-second setup): use any existing SOCKS5 proxy IPv4:port
cp config/relay-socks5.example.json config/.relay-client.json

# Option B (production): use a dedicated VLESS + REALITY relay
# cp config/relay-client.example.json config/.relay-client.json

chmod 600 config/.relay-client.json
```

Edit `.env` (`EXPECTED_IP`, `RELAY_ENTRY_IP`, `DEVBOX_GIT_NAME`, `DEVBOX_GIT_EMAIL`) and `config/.relay-client.json`. Optionally compile sensitive host/domain tokens into one-way salted SHA-256 hashes:

```bash
python3 scripts/init_identity.py --markers my-corp-domain internal-bastion 203.0.113.10
```

### 2. Vet Candidate Egress IP Across 4 Independent Databases
```bash
./bin/capsule-us vet-ip 198.51.100.42
```

### 3. Render Firewall Rules, Build & Launch
```bash
make build
make up

# Full 28/28 audit (macOS with companion Chrome) or 25-point core container/kernel audit (Linux / headless)
./bin/capsule-us check          # macOS full contour
./bin/capsule-us check --core   # Linux or headless core-only audit
```

### 4. Interactive Usage & Safe 1-Click OAuth Flow
```bash
# Enter an interactive login shell inside /workspace
./bin/capsule-us

# Launch the isolated Chrome profile (pre-checks SOCKS5 egress IP before opening window)
./bin/capsule-us-browser

# Open an OAuth authorization URL strictly inside the isolated browser (NEVER Cmd+Click in terminal)
./bin/capsule-us open 'https://claude.ai/oauth/authorize?...'
```

> **Companion Browser Hygiene (`Sift`):** `claude.ai` runs active client-side fraud telemetry (`Sift`, e.g. `s-122.js`) that fingerprints screen geometry, timezone, and WebGL/audio rendering. Keep a single native, extension-free (`ext=0`) browser profile per account—do not block anti-fraud scripts, do not force `SwiftShader`/WebGL spoofing, and never mix multiple accounts in the same profile (see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#6-companion-browser-contour--active-web-anti-fraud-sift)).

### 5. Configure `age` Encrypted Identity Backups (`macOS Keychain` or `Linux 0600 Keyfile`)
```bash
# macOS: store private age key inside macOS login Keychain
age-keygen 2>/dev/null | awk '
  /^# public key:/ { print $4 > ".backup-age.pub" }
  /^AGE-SECRET-KEY-/ { system("security add-generic-password -U -a \"$USER\" -s capsule-backup-age -w \"" $0 "\"") }
'

# Linux: store private age key in a 0600 file outside the repository
mkdir -p ~/.config/ai-capsule && chmod 700 ~/.config/ai-capsule
age-keygen -o ~/.config/ai-capsule/age.key 2>/dev/null
chmod 600 ~/.config/ai-capsule/age.key
awk '/^# public key:/ { print $4 }' ~/.config/ai-capsule/age.key > .backup-age.pub
export CAPSULE_AGE_IDENTITY_FILE="$HOME/.config/ai-capsule/age.key"

# Create an encrypted offline backup & verify fail-closed restore round-trip
./bin/capsule-us backup
./bin/capsule-us restore backups/capsule-identity-<timestamp>
```

---

## CLI Reference (`./bin/capsule-us`)

| Command | Description |
| :--- | :--- |
| `capsule-us` | Run pre-flight checks and open an interactive `/bin/bash -l` shell inside `workspace` |
| `capsule-us demo` | Launch a disposable zero-relay, zero-token evaluation sandbox & interactive walkthrough (`make demo`) |
| `capsule-us doctor` | Zero-secret operational diagnostic separating core requirements from optional contours with 1-line fix hints |
| `capsule-us check [--core]` | Run all **28/28** checks (or `--core` to audit mandatory container/kernel/guard invariants only) |
| `capsule-us up` / `down` / `restart` | Manage container lifecycle (`down`/`restart` refuse if an interactive session is live) |
| `capsule-us session` | Detect active `claude-real` PIDs inside `workspace` (exit `1` if active, `0` if idle) |
| `capsule-us recreate` | Archive `/tmp` scratchpads via `age` and recreate `workspace` + `tproxy` together |
| `capsule-us vet-ip <IPv4>` | Vet an IPv4 address across 4 independent fraud/ASN databases (`>= 3/4` consensus) |
| `capsule-us stage-next [ver]` | Build `claude-us-workspace:next` and run 26 `--network none` wrapper assertions |
| `capsule-us swap-next` | Atomically promote `next` image with automatic rollback if `28/28` check fails |
| `capsule-us content-mode [mode]` | Inspect or switch content policy (`en-strict` default vs `ru-dialog` with EN code) |
| `capsule-us open '<url>'` | Open a URL strictly inside the isolated Chrome instance (`SingletonSocket` tab forwarding) |
| `capsule-us-browser --self-test` | Run headless CDP verification of `navigator.webdriver===false`, `Accept-Language`, `Intl` TZ & WebRTC ICE |
| `capsule-us clean-host-chrome` | Back up and purge `claude.ai` / `anthropic.com` traces from regular host Chrome |
| `capsule-us backup [--auto]` | Stream `age`-encrypted offline backup of `/home/dev` and `browser-profile` |
| `capsule-us restore <backup-dir>` | Fail-closed `age` backup restore (pre-validates ciphertext & tar path safety before mutating state) |

---

## Documentation

- [**Architecture Whitepaper (`docs/ARCHITECTURE.md`)**](docs/ARCHITECTURE.md) — Packet flow, `TPROXY` + `MSS 1360` mechanics, EDNS alignment, GrowthBook `in process.env` analysis, PNG/JPEG/WebP chunk parsing, and 30-day OAuth refresh ceiling.
- [**Formal Bypass & Fault-Injection Matrix (`docs/BYPASS_MATRIX.md`)**](docs/BYPASS_MATRIX.md) — Control-to-test mapping across `nftables` fault injection, capability/socket boundaries, CLI env overrides, and content/git evasions.
- [**5 Field Discoveries (`docs/RESEARCH_FINDINGS.md`)**](docs/RESEARCH_FINDINGS.md) — Empirical findings from auditing compiled Bun CLI agents and multi-hop residential tunnels.
- [**28/28 Audit Reference (`docs/AUDIT_28_CHECKS.md`)**](docs/AUDIT_28_CHECKS.md) — Complete specification and troubleshooting guide for every audit invariant.
- [**iOS / iPadOS Companion Guide (`docs/IOS_COMPANION_SETUP.md`)**](docs/IOS_COMPANION_SETUP.md) — Pairing a mobile App Store contour (`Global` packet tunnel, Private Relay & CoreLocation locks, Keychain persistence).
- [**Physical Apple Silicon macOS Verification Report (`docs/VERIFIED_MACOS_ARM64_REPORT.md`)**](docs/VERIFIED_MACOS_ARM64_REPORT.md) — Reproducible `Verdict: PASS` (`36/36` + `8/8`) from a physical `macOS (arm64)` host running `Docker Desktop`.
- [**Changelog (`docs/CHANGELOG.md`)**](docs/CHANGELOG.md) — Hardening milestones from `v1.0.0` through `v1.5.3`.
- [**Security Policy & Threat Model (`SECURITY.md`)**](SECURITY.md) — Formal In-Scope Guarantees vs. Explicit Out-of-Scope Non-Goals and vulnerability disclosure.

---

## License

Released under the [MIT License](LICENSE) by **[Mask Green](https://github.com/mask-green)** · Engineering Lab: **[t.me/maskgr_lab](https://t.me/maskgr_lab)**.
