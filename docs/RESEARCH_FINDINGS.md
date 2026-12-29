# 5 Field Discoveries From Hardening Containerized AI CLIs

During 15 iterative red-team cycles (`v1.0.0` → `v1.5.0`) auditing modern compiled AI CLI agents (`Claude Code` `v2.1.323` through `v2.1.358`) inside containerized macOS workflows, five non-obvious failure modes surfaced that conventional `HTTP_PROXY` setups and Docker sandboxes miss.

---

## Discovery 1: The `key in process.env` Telemetry Paradox

### Symptom
Operators attempting to keep client behavior predictable frequently set explicit "default-looking" environment variables in `compose.yaml` or `.env`:
```bash
CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=0
DISABLE_TELEMETRY=0
OTEL_SDK_DISABLED=""
```
Counterintuitively, setting these variables to `0` or `""` **breaks** GrowthBook client feature gates and alters startup behavior identically to setting them to `1`.

### Root Cause
Inside compiled Bun bundles, multiple gate evaluators check **property existence** (`"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" in process.env`) rather than truthy boolean parsing. Any defined key—even `"0"` or `""`—enters the override code path.

### Mitigation in AI Capsule
- `containers/workspace/entrypoint.sh` explicitly executes `unset` across 80+ individual keys and 14 prefix wildcards (`unset ${!OTEL_@} ${!ANT_OTEL_@} ${!CCR_@} ...`).
- `containers/workspace/claude-cli-guard` tests Bash parameter existence (`[[ -n "${!env_var+x}" ]]`) and aborts with exit code `2` before `exec` if any forbidden key exists in the environment.

---

## Discovery 2: Concatenated Symbol-Table Flag Drift in Bun Binaries

### Symptom
Minor CLI releases ship multiple times per week and routinely introduce internal environment hooks that do not appear in public release notes (`CLAUDE_CODE_PERSONAL_HOOKS_OFF` bypassing `~/.claude/hooks`, `CLAUDE_CONFIG_DIR` redirecting settings away from managed policies, `ANTHROPIC_UNIX_SOCKET`, `CLAUDE_CODE_ARGS_FROM_ENV` injecting CLI flags without `argv`, `ANT_OTEL_*`, `CCR_*`).

Running standard `strings` on a 385 MB Bun-compiled binary misses many of these identifiers because the bundler packs adjacent string literals into contiguous ASCII runs without null bytes (for example, `...CLAUDE_CODE_FOO_BARANT_OTEL_EXPORTER...`).

### Mitigation in AI Capsule
- [`scripts/diff_cli_flags.py`](../scripts/diff_cli_flags.py) scans raw binary bytes and splits packed runs on positive/negative lookbehind boundaries across 11 target prefixes (`CLAUDE_CODE_`, `ANT_OTEL_`, `(?<!ANT_)OTEL_`, `(?<!CLAUDE_CODE_)CCR_`, etc.).
- `./bin/capsule-us stage-next` runs this diff completely offline (`--network none`) against candidate releases before `swap-next` ever touches the live container.

---

## Discovery 3: The Anycast EDNS Continent Split

### Symptom
A container routes TCP traffic through a residential ISP upstream gateway and confirms `ipinfo.io` returns a North American residential IPv4 address (`colo=IAD`), yet `edns.ip-api.com/json` reports **`Germany - Google LLC`** as the active DNS resolver.

### Root Cause
When SOCKS5 requests carry domain names (`ATYP=0x03`), multi-region ISP proxy gateways terminate the initial SOCKS5 greeting at the nearest regional anycast POP (e.g., Frankfurt) and resolve DNS locally at that ingress POP *before* backhauling the TCP stream to the North American exit IP.

### Mitigation in AI Capsule
- On the relay (`relay/xray.relay.example.json`), `us-tunnel-dns` sends DNS queries over **TCP** (`tcp://1.1.1.1:53`) routed explicitly through `dedicated-isp-exit` itself, paired with `domainStrategy: "IPOnDemand"` and `targetStrategy: "UseIPv4"`.
- Checks `#05` (workspace TPROXY) and `#06` (host browser SOCKS5) continuously verify resolver geography parity.

---

## Discovery 4: UTF-8 Hallucinations in Compressed Image Pixels

### Symptom
Scanning attached PNG, JPEG, or WebP screenshots with a naive UTF-8 regex (`[\u0400-\u04FF]`) to block non-English metadata produces ~15–30% false-positive rejections on purely English charts and UI screenshots.

### Root Cause
Compressed DEFLATE (`IDAT`), DCT, and VP8 entropy streams contain uniform pseudo-random byte distributions. Random two-byte sequences matching `0xD0 0x80..0xBF` or `0xD1 0x80..0xBF` decode as valid UTF-8 Cyrillic code points when `decode("utf-8", errors="ignore")` is run across an entire image file.

### Mitigation in AI Capsule
- Both the pre-launch Airlock sanitizer (`bin/capsule-us`) and the runtime `UserPromptSubmit` attachment inspector (`extract_image_metadata_blobs()` in `containers/workspace/content-guard.py`) parse binary container framing directly:
  - **PNG:** `tEXt`, `zTXt` (with bounded zlib decompression), `iTXt`, `eXIf`, `tIME` — skipping `IDAT`.
  - **JPEG:** `APP1` (`0xFFE1` EXIF/XMP), `APP13` (`0xFFED` IPTC), `COM` (`0xFFFE`) — stopping at `SOS` (`0xFFDA`).
  - **WebP:** RIFF `EXIF` and `XMP ` chunks + clearing `VP8X` flag bits `0x08 | 0x04`.

---

## Discovery 5: The PMTUD `1360` MSS Cliff on Large Context Prompts

### Symptom
Short interactive commands, OAuth handshakes, and `curl https://1.1.1.1/cdn-cgi/trace` succeed in `< 1s`, but submitting a large multi-file refactor prompt (`60–150 KB` TLS record burst) hangs indefinitely until TCP timeout.

### Root Cause
Nested encapsulation (`Docker bridge` → `VLESS + REALITY` TLS records → carrier PPPoE/tunnel MTU) reduces effective path MTU below `1500` bytes. When an intermediate transit hop drops ICMP `Fragmentation Needed` packets (PMTUD blackhole), full-sized `1460`-byte TCP segments stall silently.

### Mitigation in AI Capsule
- Both `containers/tproxy/nftables.conf` and `containers/gateway/nftables.conf.template` clamp SYN MSS at the kernel netfilter hook (`tcp flags syn tcp option maxseg size set 1360`), verified on every run by check `#18`.
