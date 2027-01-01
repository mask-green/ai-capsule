# Security Policy, Threat Model & Explicit Non-Goals

## 1. Threat Model & Scope Matrix

**AI Capsule** (`v1.5.3`) is a fail-closed local container boundary, kernel network router, and workspace hygiene suite for running interactive AI CLI agents and an optional companion isolated browser on **macOS** and **Linux**.

For the complete 22-vector control-to-test mapping across network fault injection, capability/socket boundaries, CLI env existence checks, and content/git evasions, see **[`docs/BYPASS_MATRIX.md`](docs/BYPASS_MATRIX.md)**.

In accordance with defense-in-depth engineering practice, AI Capsule distinguishes strictly between **deterministic in-scope guarantees** (enforced by kernel netfilter rules, mount topology, and binary/hook guards) and **explicit non-goals / out-of-scope assumptions**.

### In-Scope Deterministic Guarantees

| Threat Vector | Enforcement Mechanism | Verification |
| :--- | :--- | :--- |
| **Tunnel Crash or Proxy Fallback Leak** | Dual independent `nftables` IPv4 + IPv6 `output` `policy drop` chains in `tproxy` and `gateway`; `claude_us_internal` bridge has `internal: true` (zero Docker NAT). Outbound packets from `gateway` are permitted to **one literal IPv4:port**. | `capsule-us check` (`#01`, `#02`) + live `pkill -x xray` test (`tests/e2e_and_killswitch.sh`) |
| **`*_PROXY` Env & Subprocess Bypass** | Shared network namespace (`network_mode: "service:workspace"`) with kernel `TPROXY` (`:12345`) and `CAP_NET_ADMIN` isolated in the `tproxy` sidecar; `workspace` drops all capabilities (`cap_drop: ALL`, `UID 501`) and runs with zero `*_PROXY` variables. | `capsule-us check` (`#03`, `#10`) |
| **DNS / Anycast EDNS Continent Split & IPv6/QUIC Leaks** | `disable_ipv6=1` sysctls, raw UDP/QUIC dropped in `nftables`, restricted TLDs sinkholed locally to `127.0.0.1`, and legitimate DNS routed over TCP (`tcp://1.1.1.1:53`) through the pinned egress IP itself. | `capsule-us check` (`#05`–`#09`, `#15`) |
| **CLI Telemetry Mutation & Undocumented Flag Drift** | `claude-cli-guard` blocks 80+ telemetry/gateway/runner/cowork variables **by key existence** (`${!var+x}` for `in process.env` gates); `scripts/diff_cli_flags.py` diffs Bun symbol tables offline (`--network none`) before upgrades. | `capsule-us stage-next` (`26/26` assertions) + `#12`, `#23`, `#26` |
| **Host Path, `.git` Remote (`remoteHash`), EXIF & Symlink Exfiltration** | Pre-launch Airlock (`#11`) strips `PNG`/`JPEG`/`WebP` metadata chunks, blocks `.git/config` RCE directives (`fsmonitor`, `sshCommand`, `hooksPath`, `credential.helper=!`) and unapproved remotes. Runtime `content-guard.py` (`#28`) resolves `os.path.realpath()` against symlink aliasing, caps `zTXt` decompression (`1 MiB` bomb guard), and hashes sensitive markers with salted SHA-256 (`0` plaintext markers in `/home/dev`). | `tests/test_redteam_adversarial.py` + `capsule-us check` (`#11`, `#28`) |
| **Companion Browser WebRTC, DoH, Extension & Locale Drift** | `capsule-us-browser` pre-verifies SOCKS5 egress before opening a window, launches with clean `env -i`, `MAP * ~NOTFOUND`, `DoH=off`, `disable_non_proxied_udp`, `geolocation=2`, zero third-party extensions, and zero CDP automation flags in GUI mode. | `capsule-us check` (`#04`, `#06`, `#21`) + `capsule-us-browser --self-test` |
| **Plaintext Credential Backup & Corrupt Restore Exposure** | `capsule-us backup` streams `/home/dev` and `browser-profile` through `age` while keeping the private identity strictly inside macOS Keychain (`capsule-backup-age`). `capsule-us restore` pre-decrypts and validates tar integrity + path-traversal safety in a `0700` staging directory before mutating live state. | `test_attack_15` (`age` round-trip & tamper abort) + `capsule-us backup` / `restore` |

### Trust Assumptions Across the 3 System Boundaries

| Boundary | What AI Capsule Trusts | What AI Capsule Enforces & Limits |
| :--- | :--- | :--- |
| **1. Host OS (`macOS` or `Linux`)** | Host kernel integrity, user account & secret storage (macOS Keychain `capsule-backup-age` or Linux `0600` `CAPSULE_AGE_IDENTITY_FILE`), host Chrome/Chromium binary (if used), and operator curation of `PROJECTS_DIR`. | Pre-launch Airlock (`#11`) blocks host paths, localized filenames, EXIF/XMP metadata, `.git` RCE directives, and unapproved git remotes before mount; `capsule-us-browser` runs in an isolated `--user-data-dir` with clean `env -i` and `DoH=off` / `WebRTC UDP=off`. |
| **2. Container Kernel (`Linux Docker Engine` or `macOS Docker Desktop VM`)** | Native Linux kernel `netfilter`/namespaces (on Linux) or LinuxKit VM hypervisor (`Virtualization.framework` on macOS). | `workspace` drops all Linux capabilities (`CapEff=0000000000000000`, `NoNewPrivs=1`, `UID 501`), mounts zero Docker/host UNIX sockets, has zero host ports, and attaches solely to `claude_us_internal` (`internal: true`). `CAP_NET_ADMIN` is isolated in `tproxy` and `gateway` (`read_only: true`). |
| **3. External Relay / Upstream Proxy** | Availability of the configured upstream endpoint and standard end-to-end TLS (`HTTPS`) certificate verification to destination APIs. | Upstream relay **cannot** read `/workspace` files, `/home/dev` OAuth vaults, or decrypt end-to-end `HTTPS` payloads (it observes only destination IPs/SNI and ciphertext sizes). If upstream egress IP drifts or drops, `ip-pin-watchdog.sh` (60s) and pre-flight IP pinning abort fail-closed; local `gateway` `nftables` prevents any direct-ISP fallback. |

### Explicit Non-Goals (Out of Scope)

AI Capsule is **not** a substitute for hardware virtualization against untrusted kernel-exploit payloads. The following threats are outside its boundary:

1. **Linux Kernel / Docker Desktop VM Hypervisor 0-Days:** `workspace` drops all Linux capabilities (`cap_drop: ALL`, `no-new-privileges:true`, non-root `UID 501`), but shares the Docker Desktop Linux VM kernel. Workloads executing actively hostile untrusted binaries should run inside dedicated microVMs (e.g., Firecracker / Apple Virtualization.framework).
2. **Compromised macOS Host Root / Unlocked Keychain Malware:** Malware already running as the host macOS user can access `PROJECTS_DIR` or invoke Keychain prompts. AI Capsule protects the *containerized agent and remote endpoints* from accidental host leakage, not the macOS host from pre-existing host rootkits.
3. **Browser Renderer 0-Days & Manual User Paste:** `capsule-us-browser` locks network, WebRTC, DNS, DoH, geolocation, and extension surfaces of Google Chrome, but cannot prevent a user from manually typing sensitive host information into a web form or mitigate an unpatched Chromium V8 0-day.
4. **Authorized Project Write Scope (`/workspace/projects`):** Files explicitly placed inside `PROJECTS_DIR` are mounted `:rw` into `/workspace/projects` so the coding agent can edit them. Never mount `$HOME`, `~/.ssh`, or unrelated repositories into `PROJECTS_DIR`.

---

## 2. Continuous Drift Management

### AI CLI Binary Drift (`stage-next` -> `diff_cli_flags.py` -> `swap-next`)
AI CLI agents ship frequent releases with new internal environment variables. Never upgrade `claude-code` blindly in place:
1. `capsule-us-daily-audit` checks npm `dist-tags` from the host (`0` capsule traffic) and detects when `stable` advances.
2. `./bin/capsule-us stage-next` builds `claude-us-workspace:next`, runs `26/26` `--network none` negative wrapper tests (`rc=2`), and executes `scripts/diff_cli_flags.py` offline against both binaries, writing newly added environment identifiers to `logs/stage-next-diff-<ver>.txt`.
3. `./bin/capsule-us swap-next` promotes the staged image only when no interactive session is active and automatically rolls back to `prev-<timestamp>` if `./bin/capsule-us check` (`28/28`) fails.

### Browser Surface Verification (`--self-test`)
After macOS or Google Chrome updates, run:
```bash
./bin/capsule-us-browser --self-test
```
This launches a disposable headless profile over `127.0.0.1:18085` to assert `navigator.webdriver === false` (in non-CDP mode), live egress IP match, `Accept-Language: en-US`, `Intl` timezone `America/New_York`, and zero private/non-pinned IP candidates in live `RTCPeerConnection` STUN ICE gathering.

---

## 3. Verification Boundaries, Supply Chain & Independent Audit Charter

### Supply-Chain Integrity Controls
- **Digest-Pinned Container Base Images:** Every `FROM` and `COPY --from` image across `containers/*/Dockerfile` is pinned to an immutable `@sha256` manifest digest, and Xray release archives enforce mandatory `sha256sum -c -` verification.
- **SHA-Pinned CI Workflows:** Every GitHub Action in `.github/workflows/ci.yml` is pinned to a 40-character immutable commit SHA (`contents: read` least-privilege token), enforced automatically on every run by `test_supply_chain_digest_and_sha_pins_in_dockerfiles_and_ci`.
- **SPDX SBOMs, Full 3-Image Trivy Reports & Verified GitHub Releases:** Every CI build generates SPDX JSON SBOMs (`sbom-{gateway,tproxy,workspace}.spdx.json`), gates on unpatched `CRITICAL` OS CVEs, and emits full `os,library` vulnerability scan tables across **all three** container images (`trivy-{gateway,tproxy,workspace}-advisories.txt`). Tagged releases (`v*`) automatically publish an official GitHub Release via `github-actions[bot]` attaching `SHA256SUMS.txt`, all three SPDX SBOMs, all three Trivy reports, and both Linux + macOS verification reports only after all CI jobs pass.

### Platform Verification Matrix (What Cloud CI Proves vs. Local `macOS + Docker Desktop`)

Because GitHub-hosted macOS cloud VMs (`macos-26-intel` / `macos-latest`) do not run Docker Desktop (`Virtualization.framework`), AI Capsule splits continuous verification across three explicit environments and never claims `FULL` container certification from an offline-only run:

| Environment | What Is Automatically Verified | Explicit Boundary / Limitation |
| :--- | :--- | :--- |
| **GitHub CI: Native `macOS 26`** | Native macOS host scripts under stock `/bin/bash 3.2.57`, `plutil -lint` LaunchAgent validation, `capsule-us-browser --init-only` hardened Chrome profile generation, live `age` (`X25519` + `v1.4 PQ`) encrypt/restore & tamper-abort tests, `swap-next` automatic rollback, secret redaction, doc-to-test count parity (`36/36`), `capsule-us doctor`, and fail-closed `exit 2` on `PARTIAL` (`--offline-only`) reports. | Does **not** boot Linux containers inside the cloud macOS runner (no nested Docker Desktop VM). |
| **GitHub CI: `ubuntu-latest` (`x86_64`)** | Full 3-image Docker build, `make demo`, `36/36` unit/Red-Team/operational regressions, live 5-container shared-netns `TPROXY`, `CapEff=0`, `NoNewPrivs=1`, `SOCK_DGRAM` UDP canary (`0` leaked datagrams), dual `pkill -x xray` `nftables` fault injection (`8/8 PASS`), SPDX SBOMs, and full `os,library` Trivy scans for all 3 images. | Runs against native Linux kernel `netfilter` rather than Docker Desktop's macOS LinuxKit VM hypervisor. |
| **Local `macOS + Docker Desktop` (`make security-test` / `make e2e`)** | Certifies the combined macOS host + Docker Desktop LinuxKit VM (`arm64`/`x86_64`) + live `:18085` companion Chrome `SingletonSocket` contour + configured upstream `SOCKS5` / `VLESS + REALITY` egress (`28/28` + `36/36` + `8/8`). Baseline physical `macOS (arm64)` + `Docker Desktop` report committed at [`docs/VERIFIED_MACOS_ARM64_REPORT.md`](docs/VERIFIED_MACOS_ARM64_REPORT.md). | Requires operator or reviewer execution on a physical or dedicated macOS machine with Docker Desktop running. |

### Independent Reviewer Reproduction Protocol (Zero Relay, Zero Tokens)

AI Capsule has undergone iterative internal red-teaming (all discovered defects and fixes — including `/proc/self/status` `NoNewPrivs` field naming, single-quoted subshell CLI hooks, `1 MiB` PNG `zTXt` bomb caps, symlink `realpath` aliasing, and label-scoped Docker cleanup — are published in [`docs/CHANGELOG.md`](docs/CHANGELOG.md)), and **has not yet undergone a paid third-party security audit**. We actively invite independent security researchers to verify and challenge every boundary without configuring a relay or supplying OAuth tokens:

```bash
# 1. Interactive evaluation walkthrough (zero relay, zero tokens; leaves production profile untouched)
make demo

# 2. Offline syntax, supply-chain pin check, doc-count parity & Red-Team suite (36/36, 0 network calls)
make test

# 3. Operational diagnostic with redacted IPs & 1-line remediation hints (0 tokens)
./bin/capsule-us doctor

# 4. Full regression suite (lint + 36/36 unit/Red-Team + 8/8 live Docker kill-switch & UDP canary lab)
#    Emits a zero-secret, shareable report to logs/security-verification-report.md (exits 2 on incomplete --offline-only runs)
make security-test

# 5. Live upstream E2E + active `pkill -x xray` verification (once upstream relay/SOCKS5 is configured)
make e2e
```

---

## 4. Reporting a Vulnerability

If you discover a bypass in:
- `nftables` kill-switch isolation (`gateway` or `tproxy`),
- `claude-cli-guard` argument or environment existence checks,
- `content-guard.py` symlink/realpath checks, `zTXt`/EXIF parsers, prompt/tool hooks, or self-tamper protection,
- `capsule-us-browser` WebRTC / DNS / DoH isolation,

please report it privately via **maskgrllc@gmail.com** (or open a GitHub Security Advisory on `mask-green/ai-capsule`) before public disclosure. Include minimal reproduction steps and the output of `make test` and `capsule-us check`.
