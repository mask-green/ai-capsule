# AI Capsule Architecture Whitepaper

This document details the internal mechanics behind **AI Capsule** (`v1.5.0`) and explains why each boundary is implemented at the kernel, binary, or hook layer rather than through conventional user-space settings.

---

## 1. Two-Tier Container Network & Shared-NetNS `TPROXY`

### Why `HTTP_PROXY` Is Harmful for Modern AI CLIs
Passing `HTTP_PROXY` or `HTTPS_PROXY` into an AI CLI container exposes proxy topology directly to the Node/Bun runtime:
- Runtimes switch HTTP agents (`ProxyAgent` / `EnvHttpProxyAgent`), altering TLS socket pooling and request headers.
- Subprocesses that ignore `*_PROXY` either fail or leak directly if the container has a default route to the host bridge.

### How AI Capsule Solves It
1. **`claude_us_internal` (`172.30.50.0/24`, `internal: true`, IPv6 disabled):** Docker's bridge driver omits default NAT masquerading on `internal: true` networks. `claude-us-workspace` (`172.30.50.10`) is attached **only** to this internal bridge and exposes **zero** ports.
2. **Sidecar `claude-us-tproxy` (`network_mode: "service:workspace"`):** Runs with `CAP_NET_ADMIN` inside the exact network namespace of `workspace`, while `workspace` itself drops all Linux capabilities (`cap_drop: ALL`, `no-new-privileges:true`, `UID 501`).
   - Outbound TCP packets from `UID 501` are marked (`meta mark set 1`) in `output_mangle`, looped via policy routing (`fwmark 0x1 lookup 100` → `local default dev lo`), captured by `nftables` `tproxy to :12345`, and forwarded over `gateway-socks` (`172.30.50.2:1080`) with `mark 255`.
   - Any non-TCP traffic (raw UDP, QUIC, ICMPv6, IPv6) hits `policy drop` in `claude_us_app` / `claude_us_app_v6`.
3. **Second Independent Kill Switch in `claude-us-gateway` (`172.30.50.2` / `172.30.51.2`):**
   - `scripts/generate_gateway_config.py` validates that the configured relay address is a literal IPv4 address and renders `containers/gateway/nftables.conf` with **one** permitted outbound destination (`ip daddr <RELAY_IP> tcp dport <RELAY_PORT> accept`; everything else `policy drop`).
   - Even if `xray` crashes or is killed (`pkill -x xray`), zero fallback route exists.
4. **Dual `TCP MSS = 1360` Clamping:**
   - Large multi-file LLM prompts routinely saturate MTU boundaries inside `VLESS + REALITY` tunnels where intermediate routers drop ICMP Fragmentation Needed packets (PMTUD blackhole). Both `tproxy` and `gateway` clamp `tcp flags syn tcp option maxseg size set 1360`.

---

## 2. Eliminating the Anycast EDNS Geography Split

When a client sends a SOCKS5 request with a domain name (`ATYP=0x03`) to a multi-region residential ISP proxy gateway, the provider's nearest anycast ingress POP frequently resolves DNS locally (for example, in Frankfurt or Amsterdam) before forwarding the TCP stream to the pinned North American residential exit IP. Services inspecting EDNS client subnet / resolver geography immediately observe a continent mismatch between the TCP socket and the DNS resolver.

AI Capsule eliminates this at two levels:
1. **Local DNS Sinkhole (`127.0.0.1`) & Domain Blackhole:** Restricted country TLDs (`.ru`, `.su`, `.by`, `.xn--p1ai`) and noisy third-party scanner domains (`ip.net.coffee`, `ip138.com`, `ip.cn`) resolve locally to `127.0.0.1` inside `gateway` and map to `outboundTag: "deny"` on both `gateway` and `relay`. Zero DNS queries for those domains ever traverse the residential egress IP.
2. **Tunnel-Routed TCP DNS (`tcp://1.1.1.1:53`):** On the remote relay (`relay/xray.relay.example.json`), the built-in `us-tunnel-dns` resolver routes TCP port 53 queries through `dedicated-isp-exit` itself (using `localhost` DNS solely to bootstrap the upstream ISP hostname), combined with `domainStrategy: "IPOnDemand"` and `targetStrategy: "UseIPv4"`. Both `workspace` (`#05`) and the browser SOCKS5 port (`#06`) resolve DNS exclusively inside North America.

---

## 3. Natural Telemetry Parity & the `in process.env` Trap

Static analysis of compiled `Claude Code` Bun binaries (`v2.1.323` through `v2.1.358`) reveals two critical behaviors:

1. **Key-Existence Checks (`in process.env`):** Several internal feature gates check whether an environment variable key *exists* in `process.env`, regardless of value. Setting `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=0`, `DISABLE_TELEMETRY=false`, or `OTEL_EXPORTER_OTLP_ENDPOINT=""` still triggers the override branch, breaking GrowthBook feature evaluation and creating an anomalous telemetry signature compared to standard consumer installations.
2. **Rapid Flag Proliferation Across Releases:** Minor releases routinely introduce dozens of undocumented environment flags (`ANT_OTEL_*`, `CCR_*`, `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_PERSONAL_HOOKS_OFF`, `CLAUDE_CODE_ATTRIBUTION_HEADER`, `CLAUDE_CODE_ARGS_FROM_ENV`, `ANTHROPIC_UNIX_SOCKET`, `CLAUDE_CODE_USE_GATEWAY_AUTH`, `CLAUDE_CODE_OVERRIDE_DATE`, `CLAUDE_CODE_RUNNER_*`).

AI Capsule enforces **natural default telemetry** (`telemetry=natural_default`, `"autoUpdatesChannel": "stable"`, `"feedbackDrafts": "off"` in `settings.json`):
- `containers/workspace/entrypoint.sh` unsets 80+ explicit variables and 14 prefix wildcards (`unset ${!OTEL_@}`, etc.) on shell initialization.
- `containers/workspace/claude-cli-guard` checks `${!env_var+x}` (Bash parameter existence) before `exec /usr/local/bin/claude-real` and aborts with exit code `2` if any forbidden variable is defined—even as an empty string.
- `scripts/diff_cli_flags.py` (and `capsule-us stage-next`) unpacks concatenated symbol runs inside new `claude.exe` Bun binaries completely offline (`--network none`) so new flags are audited before `swap-next`.

---

## 4. Zero-Trust Airlock & In-Session `content-guard.py`

### Pre-Launch Host Airlock (`bin/capsule-us` `#11`)
Before starting or attaching to `workspace`, `verify_workspace_projects_hygiene()` scans `PROJECTS_DIR`:
- Purges macOS `.DS_Store` and `._*` AppleDouble files.
- Automatically renames localized screenshot filenames into neutral UTC timestamps (`screen_YYYYMMDD_HHMMSS.png`) and binary-strips metadata chunks from **PNG** (`tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`), **JPEG** (`APP1` EXIF/XMP, `APP13` IPTC, `COM`), and **WebP** (`EXIF`, `XMP `, clearing `VP8X` metadata bits) plus `xattr -c`.
- Audits `.git/config` (blocking unapproved remotes to prevent `wcRemoteHashByRoot` cross-account repository hash linkage, plus RCE directives `fsmonitor`, `sshCommand`, `hooksPath`, `askPass`), full `git log --all` commit subjects/bodies/author emails, tags, and branches.
- Rejects project `.mcp.json` files and dangerous `.claude/settings*.json` overrides (`apiKeyHelper`, `customHeadersHelper`, `pluginRedirects`, `sandbox.allowNewRepositories`, `sandbox.network.allowLocalPorts`).

### Runtime Hook (`containers/workspace/content-guard.py` `#28`)
Registered on both `UserPromptSubmit` and `PreToolUse`:
- **Salted SHA-256 Token Matching:** Sensitive host/domain/IP identifiers compiled via `scripts/init_identity.py --markers` are stored only as salted 16-hex SHA-256 prefixes (`marker-hashes.json`), ensuring zero plaintext infrastructure strings exist inside `/home/dev`.
- **Structural Image Attachment Inspection:** When an image is attached to a prompt (`attachments` payload in `v2.1.348+`), `extract_image_metadata_blobs()` parses only structural metadata chunks (`tEXt`/`zTXt`/`iTXt`/`eXIf`/`APP1`/`COM`/`EXIF`/`XMP `) without scanning compressed pixel streams (`IDAT`/entropy data), preventing false-positive UTF-8 multibyte matches on random pixel bytes.
- **Self-Tamper & Nested Headless Protection:** Denies `Write`/`Edit`/`Bash` attempts targeting `/home/dev/.claude/hooks/*`, user-level `settings*.json`, `.credentials.json`, direct `claude-real` invocations, or `CLAUDE_ALLOW_*_ONCE` environment overrides.

---

## 5. OAuth 30-Day Refresh Ceiling & Zero-SMS Renewal

While interactive CLI turns refresh short-lived `accessToken` (`expiresAt`, ~8h TTL), `refreshTokenExpiresAt` enforces a fixed **30-day absolute ceiling** from initial login.
- **Accidental Reset Shield:** While `refreshToken` is valid, `claude-cli-guard` and `content-guard.py` block `claude logout` and `claude auth login` so an accidental command never invalidates a live token or triggers unnecessary 2FA challenges.
- **Proactive 72h Advisory & Calm `AUTH_EXPIRED` State:** Check `#23` tracks `token_ttl` in hours. Once the 30-day ceiling passes while the capsule is idle, `capsule-us-daily-audit` logs `AUTH_EXPIRED` (`27/28 PASS`) instead of firing false-alarm `CRITICAL` infrastructure alerts.
- **1-Click Browser Renewal:** Once `refreshTokenExpiresAt <= now`, `claude-cli-guard` automatically unlocks `claude auth login`. Opening the resulting URL via `./bin/capsule-us open '<url>'` inside the authenticated isolated Chrome session renews a fresh 30-day token in one click (`Authorize`) without password re-entry or SMS 2FA.

---

## 6. Companion Browser Contour & Active Web Anti-Fraud (`Sift`)

Unlike ephemeral headless browsers or antidetect wrappers, `bin/capsule-us-browser` runs the host's native Google Chrome binary inside a dedicated isolated user-data directory (`browser-profile`) routed over `127.0.0.1:18085` with `DoH=off`, `WebRTC UDP=off`, `MediaRouter=off`, `geolocation=2`, `ext=0`, and zero CDP automation flags (`navigator.webdriver === false`).

This design is intentional because `claude.ai` actively ships third-party fraud-detection telemetry (**`Sift`**, e.g. `s-122.js`) alongside session checks, collecting screen dimensions, timezone, and audio/WebGL rendering signatures to recognize returning hardware and browsers:

1. **Do not strip or block `Sift` scripts:** Keep zero third-party extensions (`ext=0`, verified by check `#21`); blocking or mutating anti-fraud scripts raises anomaly scores rather than lowering them.
2. **Do not spoof WebGL/canvas or force software rendering (`SwiftShader`):** Preserve a consistent, genuine hardware rendering profile with matching `en-US` locale and `America/New_York` timezone across sessions.
3. **Strict 1-Profile = 1-Account Isolation:** Never sign unrelated or previously suspended accounts into the same `browser-profile` (or into the host's regular Chrome), as persistent `Sift` device/rendering fingerprints can link accounts across sessions.
