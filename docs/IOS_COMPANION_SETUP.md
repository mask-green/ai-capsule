# iOS / iPadOS Companion Contour Guide

When an account's subscription lifecycle or mobile verification runs through **iOS / iPadOS App Store (`Apple Media & Purchases`)**, network or device drift between the mobile device and the macOS container capsule creates an immediate cross-region telemetry split.

This guide documents how to pair a dedicated iOS/iPadOS device to the **exact same `VLESS + REALITY` relay and pinned residential ISP egress IPv4** used by `AI Capsule` on macOS.

---

## 1. Server-Side Relay Protection (`relay/xray.relay.example.json`)

Because an iOS/iPadOS client connects directly to the remote `VLESS + REALITY` relay (`:8443`) without passing through the local macOS `gateway` container, the remote relay itself enforces:
- **`us-tunnel-dns` (`tcp://1.1.1.1:53` via `dedicated-isp-exit`):** Ensures DNS queries from iOS resolve in North America (`colo=IAD` / US) rather than at an intermediate transit POP.
- **Server-Side `sniffing` + `blackhole`:** Blocks accidental background requests to restricted TLDs (`.ru`, `.su`, `.by`, `.xn--p1ai`) and noisy third-party scanner domains (`ip.net.coffee`, `ip138.com`, `ip.cn`).
- **60-Second Fail-Closed `ip-pin-watchdog.sh`:** Stops the relay container immediately if upstream egress drifts away from `EXPECTED_IP`.

---

## 2. Critical iOS / iPadOS Configuration Invariants

1. **Full System Tunnel Mode (`Global`) — Never Manual Wi-Fi HTTP Proxy:**
   - Configure a system-wide `NEPacketTunnelProvider` client (`v2RayTun`, `Shadowrocket`, or `Happ`) in **Global / All Traffic** routing mode with **zero regional bypass rules**.
   - *Why:* Native Apple `StoreKit`, `apsd`, and QUIC background daemons ignore manual Wi-Fi HTTP proxy settings and will leak directly over the local ISP interface.
2. **Radio & Sensor Hygiene:**
   - Enable **Airplane Mode**, then re-enable **Wi-Fi only** (physically remove any non-matching regional SIM card; eSIM profiles from other regions must remain disabled).
   - Disable **Location Services** (`Settings -> Privacy & Security -> Location Services -> Off`) to prevent CoreLocation Wi-Fi BSSID triangulation.
   - Disable **iCloud Private Relay** (`Settings -> Apple Account -> iCloud -> Private Relay -> Off`) so Safari/system traffic does not hop onto shared Cloudflare egress pools.
3. **Locale & Timezone Parity:**
   - Set **Language & Region** to `English (US)` / `United States`.
   - Set **Date & Time** manually (`Set Automatically -> Off`) to `New York` (`America/New_York`, matching `CAPSULE_TZ`).
4. **Apple Keychain Persistence Rule (`1 Clean Device Profile = 1 Account`):**
   - iOS applications store persistent device identifiers inside the iOS Keychain that **survive app deletion and reinstallation**. Never sign previously suspended or unrelated accounts into the same iOS user keychain.

---

## 3. Pre-Flight Verification Before Opening the App

Before launching the target iOS app or redeeming an App Store subscription:
1. Open Safari on the iPad/iPhone and visit **`https://1.1.1.1/cdn-cgi/trace`**.
2. Confirm three exact fields match your macOS `./bin/capsule-us check` (`#14`):
   - `ip=<EXPECTED_IP>` (identical to the macOS capsule egress IPv4)
   - `loc=US`
   - `colo=IAD` (or your expected North American Cloudflare POP)
3. After completing an App Store renewal or plan change, wait until the updated tier (`Pro`, etc.) is visible inside the macOS isolated browser (`./bin/capsule-us-browser`)—using *Restore Purchases* on iOS if needed—before re-authenticating the CLI via `claude auth login` + `./bin/capsule-us open '<url>'`.
