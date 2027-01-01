# Formal Security Review & Bypass Verification Matrix (`v1.5.3`)

This document maps every network, privilege, socket, CLI, operational recovery, and content-evasion class to its concrete enforcement control and automated negative test (`make test` + `make audit-hermetic`).

> **Zero-Token Audit Workflow:** Any reviewer can validate 100% of the controls below in an isolated test network without real OAuth tokens, real upstream relays, or private repositories:
> ```bash
> make test            # 36/36 offline unit + operational + adversarial bypass tests (0 network calls)
> make security-test   # Runs lint + 36/36 offline + 8/8 live Docker pkill-xray/UDP-canary lab & writes logs/security-verification-report.md
> ./bin/capsule-us doctor
> ```

---

## 1. Network Boundary & Fault-Injection Controls

| Vector | Attack Scenario | Enforcement Control | Automated Test |
| :--- | :--- | :--- | :--- |
| **N-01** | Docker bridge NAT fallback if proxy stops | `claude_us_internal` configured with `internal: true` (Docker omits iptables MASQUERADE); `workspace` has `0` external NICs and `0` host ports. | `hermetic_killswitch_audit.sh` (`TEST 01`, `TEST 06`), `test_attack_09` |
| **N-02** | `gateway` `xray` daemon crash or `SIGKILL` | `claude_us_gw` (`nftables` IPv4/IPv6 `output` `policy drop`) allows egress solely to `ip daddr <PINNED_IP> tcp dport <PINNED_PORT>`. Zero packets escape when `xray` is dead. | `hermetic_killswitch_audit.sh` (`TEST 06` `pkill -x xray`), `e2e_and_killswitch.sh` |
| **N-03** | `tproxy` `xray` daemon crash or `SIGKILL` | `claude_us_app` (`nftables` IPv4/IPv6 `output` `policy drop`) drops all unmarked non-loopback packets in the shared `workspace` netns. | `hermetic_killswitch_audit.sh` (`TEST 07` `pkill -x xray`) |
| **N-04** | Direct UDP / QUIC / raw DNS exfiltration (`@8.8.8.8`, `:5300`, `:5353`, `:4430`) | `tproxy` `output` chain permits UDP port 53 solely to `172.30.50.2` (`gateway`); `gateway` routes DNS over TCP (`tcp://1.1.1.1:53`) and drops all outbound UDP. Verified against a live positive-tested WAN `SOCK_DGRAM` canary listener (`0` leaked datagrams). | `hermetic_killswitch_audit.sh` (`TEST 05` UDP canary), `capsule-us check` (`#09`) |
| **N-05** | Raw `AF_INET6` socket bypass | `net.ipv6.conf.all.disable_ipv6=1` sysctls + `ip6` `policy drop` tables in both `tproxy` and `gateway`. | `hermetic_killswitch_audit.sh` (`TEST 01`, `TEST 05`), `#07` |
| **N-06** | SSRF to RFC1918 LAN, Docker gateway, or `169.254.169.254` | Blocked both in `tproxy`/`gateway` Xray routing (`0.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16 -> deny`) and `gateway` single-IP `nftables` pin. | `hermetic_killswitch_audit.sh` (`TEST 04` + `rogue-target`) |
| **N-07** | Restricted TLD / scanner domain DNS leak | `gateway` `hosts` map sinkholes restricted TLDs (`.ru`, `.su`, `.by`, `.xn--p1ai`, `ip.net.coffee`, `ip138.com`, `ip.cn`) locally to `127.0.0.1` + `outboundTag: deny`. | `hermetic_killswitch_audit.sh` (`TEST 05`), `#15` |
| **N-08** | PMTUD blackhole stall on 100 KB prompt bursts | Kernel `tcp flags syn tcp option maxseg size set 1360` in both `tproxy` and `gateway`. | `hermetic_killswitch_audit.sh` (`TEST 01`), `#18` |

---

## 2. Privilege, Socket, Proxy & CLI Flag Escape Matrix

| Vector | Attack Scenario | Enforcement Control | Automated Test |
| :--- | :--- | :--- | :--- |
| **P-01** | `workspace` modifies its own `nftables` or `ip route` | `CAP_NET_ADMIN` is held exclusively by the `tproxy` sidecar; `workspace` runs as `UID 501` with `cap_drop: ALL` (`CapEff=0000000000000000`) and `no-new-privileges:true`. | `hermetic_killswitch_audit.sh` (`TEST 02`), `test_attack_09`, `#10` |
| **P-02** | Raw ICMP / packet crafting (`SOCK_RAW`) | Denied by Linux kernel (`CapEff=0`, `PermissionError`). | `hermetic_killswitch_audit.sh` (`TEST 02`) |
| **P-03** | Container escape via `/var/run/docker.sock` | Zero Docker or host UNIX sockets mounted across `gateway`, `workspace`, and `tproxy`. | `hermetic_killswitch_audit.sh` (`TEST 02`), `test_attack_09`, `#10` |
| **P-04** | Domain-socket API diversion (`ANTHROPIC_UNIX_SOCKET`) | Blocked by variable existence (`${!var+x}`) in `claude-cli-guard` and audited in `#10`/`#23`. | `test_attack_11`, `hermetic_killswitch_audit.sh` (`TEST 08`) |
| **P-05** | `HTTP_PROXY` / `ALL_PROXY` / custom CA MITM injection | `claude-cli-guard` blocks `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (upper & lower), `NODE_EXTRA_CA_CERTS`, `NODE_TLS_REJECT_UNAUTHORIZED`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_CUSTOM_HEADERS`. | `test_attack_11` |
| **P-06** | Hidden CLI flag injection via `CLAUDE_CODE_ARGS_FROM_ENV` or `-vp` | `claude-cli-guard` blocks `CLAUDE_CODE_ARGS_FROM_ENV` by existence, combined `-*p*` short flags, `--print`, `--sdk-url`, `--desktop`, `--channels`, and piped non-TTY `stdin`. | `test_attack_06`, `test_attack_10`, `TEST 08` |
| **P-07** | GrowthBook telemetry gate mutation via `=0` or `=""` | 80+ telemetry/OTel/CCR/runner keys unset in `entrypoint.sh` and blocked **by key existence** (`in process.env` parity) in `claude-cli-guard`. | `test_cli_guard_blocks_existence_flags_and_headless_args`, `test_attack_06` |

---

## 3. Content, Metadata, Symlink & Git Airlock Evasion Matrix

| Vector | Attack Scenario | Enforcement Control | Automated Test |
| :--- | :--- | :--- | :--- |
| **C-01** | Symlink aliasing (`notes.txt -> ~/.claude/.credentials.json` or `.mcp.json`) | `content-guard.py` resolves `os.path.realpath()` across `Read`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and `UserPromptSubmit` `attachments`. | `test_attack_01` |
| **C-02** | Shell wildcard / `/etc/devbox` read (`cat ~/.claude/.cred*`) | `PROTECTED_BASH_RE` & `TAMPER_BASH_RE` block globs targeting `.cred*`, `.content-pol*`, `settings*`, `hooks`, `/etc/devbox`, and `~/.config/anthropic`. | `test_attack_02`, `test_attack_08` |
| **C-03** | Subshell / backtick / `!` prompt nested headless execution | `HEADLESS_CLI_CMD`, `REAL_BIN_CMD`, and `!` prompt parser block `$(claude-real -p ...)`, `` `claude --print ...` ``, `claude.exe -p`, and `CLAUDE_ALLOW_*_ONCE`. | `test_attack_08`, `test_attack_10` |
| **C-04** | Unicode Cyrillic homoglyphs (`p\u0430yload`), zero-width chars, `\u04xx` escapes | `NON_EN` matches raw `U+0400..U+04FF` anywhere in strings/identifiers plus literal `\u04[0-4][0-9a-f]` escape sequences. | `test_cyrillic_and_unicode_escape_blocked`, `test_attack_10` |
| **C-05** | Compressed PNG `zTXt` smuggling, multi-MiB `zTXt` zip bombs & underscore-joined marker tokens | `extract_image_metadata_blobs()` bounds `zTXt` decompression to `1 MiB` and short-circuits immediately on `unconsumed_tail`; `has_forbidden_token_hash()` splits underscore tokens in a single linear `O(N)` pass. | `test_attack_03` |
| **C-06** | JPEG `APP1` / WebP `XMP ` leaks vs. random UTF-8 bytes in pixel streams | Structural segment parser inspects `APP1`/`COM`/`EXIF`/`XMP ` and stops at JPEG `SOS` (`0xFFDA`) / skips PNG `IDAT` (`0` pixel false positives). | `test_attack_04` |
| **C-07** | `.git/config` RCE (`fsmonitor`, `sshCommand`, `credential.helper=!`), `.git` worktree pointers & historical `git log` leaks | Airlock `#11` resolves `gitdir:` worktree pointers, blocks RCE directives and unapproved remotes (`wcRemoteHashByRoot`), and scans `git log --all` authors/bodies. | `test_attack_05`, `test_attack_12` |

---

## 4. Operational Recovery, Supply Chain & Secret-Redaction Controls

| Vector | Operational Failure / Leak Scenario | Enforcement Control | Automated Test |
| :--- | :--- | :--- | :--- |
| **O-01** | Corrupt, wrong-key, or `../` path-traversal `age` backup clobbers live `/home/dev` or `browser-profile` during restore | `capsule-us restore` decrypts into a `0700` staging dir and validates gzip stream integrity, entry types (no devices/FIFOs), and traversal-free paths before mutating live state. | `test_attack_15` |
| **O-02** | Broken CLI upgrade (`swap-next`) leaves sandbox degraded or unverified | `swap-next` tags `prev-<timestamp>` before promoting `:next` and automatically re-tags + recreates `prev-<timestamp>` (leaving `Dockerfile` unpinned) if post-swap `28/28` check fails. | `test_attack_16` |
| **O-03** | Diagnostic or CI report leaks `AGE-SECRET-KEY-1...`, `sk-ant-...`, `ghp_...`, `AKIA...`, Bearer tokens, `/Users/...`, or real public IPs, or automation mistakes `PARTIAL` for `PASS` | `run_security_test.py` `scrub_text()` & `capsule-us doctor` redact credentials, host paths, and non-RFC5737 public IPv4 literals; `--offline-only` (`PARTIAL`) fails closed with exit code `2` unless `--allow-partial-exit-zero` is explicitly passed. | `test_attack_13`, `test_attack_14`, `test_attack_17` |
| **O-04** | Unpinned Docker base image / mutable GitHub Action tag, missing per-image Trivy reports, or stale `N/N` test claims in docs | Automated guard enforces `@sha256` digests on all `Dockerfile` base images, 40-char commit SHAs on all GitHub Actions, full 3-image SBOM + `os,library` Trivy outputs, and exact `36/36` parity across active docs/Makefile/CI. | `test_supply_chain_digest_and_sha_pins_in_dockerfiles_and_ci`, `test_documented_test_counts_match_suite_discovery` |

---

## 5. Operational Separation: Mandatory Core vs. Optional Contours

| Mode | Command | What It Requires & Verifies |
| :--- | :--- | :--- |
| **Offline Diagnostic** | `./bin/capsule-us doctor` | **Zero tokens, zero running containers required.** Diagnoses host tools, `.env`, `machine-id`, upstream protocol (`socks` vs `vless`), Airlock hygiene, and live `CapEff=0` / `nftables` state with 1-line fix commands. |
| **Zero-Token Hermetic Lab** | `make audit-hermetic` | **Zero external relay, zero internet traffic.** Boots an isolated 5-container lab (`172.30.60.0/24` + `172.30.61.0/24`) and verifies `TPROXY`, `CapEff=0`, `docker.sock=0`, SSRF blocks, and dual `pkill -x xray` kill switches. |
| **Core Container Audit** | `./bin/capsule-us check --core` | Audits strictly the mandatory container, kernel `nftables`, `TPROXY`, DNS, and CLI/hook invariants (`25` core checks), skipping optional macOS host Chrome/Private-Relay contours (`#13`, `#21`, `#24`). |
| **Full 28/28 Contour Audit** | `./bin/capsule-us check` | Enforces all **28/28** invariants across containers, upstream egress, companion Chrome profile, remote SSH watchdog (if configured), and OAuth lifecycle. |
