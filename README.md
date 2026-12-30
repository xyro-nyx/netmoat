<p align="center">
  <img src="branding/netmoat-icon.png" alt="NetMoat app icon" width="96" />
</p>

<h1 align="center">NetMoat</h1>

<p align="center"><b>The no-root Android firewall — your phone, your rules.</b></p>

<p align="center">
  Block any app from the internet, tame your data plan, and run a DNS lab —
  all on-device. A local VPN tunnel does the filtering; your traffic never
  reaches a remote server.
</p>

<p align="center">
  <a href="https://github.com/xyro-nyx/netmoat/releases/latest"><img src="https://img.shields.io/github/v/release/xyro-nyx/netmoat?logo=github&amp;style=flat-square" alt="Latest release"></a>
  <a href="https://github.com/xyro-nyx/netmoat/releases"><img src="https://img.shields.io/github/downloads/xyro-nyx/netmoat/total?style=flat-square" alt="Downloads"></a>
  <img src="https://img.shields.io/badge/Android-6.0%2B-3DDC84?logo=android&amp;logoColor=white&amp;style=flat-square" alt="Android 6.0+">
  <img src="https://img.shields.io/badge/root-not%20required-13AB95?style=flat-square" alt="No root required">
  <img src="https://img.shields.io/badge/license-GPL--3.0-blue?style=flat-square" alt="GPL-3.0">
  <img src="https://img.shields.io/badge/tracking-none-brightgreen?style=flat-square" alt="No tracking">
  <a href="https://ko-fi.com/xyronyx/shop"><img src="https://img.shields.io/badge/Ko--fi-support-FF5F5F?logo=ko-fi&amp;logoColor=white&amp;style=flat-square" alt="Support on Ko-fi"></a>
</p>

<p align="center">
  <a href="#why-netmoat">Why NetMoat</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#features">Features</a> ·
  <a href="#install">Install</a> ·
  <a href="#plans--support">Plans</a> ·
  <a href="#privacy">Privacy</a> ·
  <a href="#build-from-source">Build</a>
</p>

<p align="center">
  <img src="branding/netmoat-banner.png" alt="NetMoat — the no-root Android firewall" width="760" />
</p>

---

## Why NetMoat

Most firewalls either need root or phone home. NetMoat does neither. It is a
fork of [NetGuard](https://github.com/M66B/NetGuard) rebuilt as an independent
project for people who want **real control without giving up privacy**:

- **No root, no account, no server.** Filtering happens locally through
  Android's VPN API — nothing is uploaded, stored, or sold.
- **Free core, forever.** Firewall, per-app blocking, always-on VPN, boot
  survival, DNS filtering, and usage stats stay free and fully open source.
- **Built for real life.** Foreground-only lockdown keeps just the app you are
  using online; data plans, caps, and network profiles stop surprise bills.
- **One APK for every phone.** arm64-v8a, armeabi-v7a, x86 and x86_64 in a
  single universal build.

## Screenshots

| | | |
|:--:|:--:|:--:|
| <img src="branding/netmoat-main-store.png" alt="Main screen" width="240"> | <img src="branding/netmoat-plans-store.png" alt="Plans" width="240"> | <img src="branding/netmoat-dns-store.png" alt="DNS lab" width="240"> |
| Per-app control | Supporter plans | DNS provider lab |

## Features

**Privacy & control**

- Per-app Wi-Fi / mobile blocking, no root required
- Built-in tracker/ad blocklist (toggle in Settings) that blocks known analytics,
  ad-network, and SDK domains, including subdomains
- Foreground-only lockdown: only the app on screen stays online, with a grace
  period for media, calls, and downloads
- Always-on VPN and Android "Block connections without VPN" compatible — full
  tunnel with per-UID filtering, no app exclusions
- Survives reboots, app swipes, and network handovers; vendor autostart
  guidance for MIUI / HyperOS

**Data & network**

- Data-plan engine: daily / weekly / monthly limits, cycle day, 80 / 95 / 100%
  alerts, throttle or fallback actions
- Metered saver, 5G unlimited, capped 5G with fair-use allowance (GB/TB),
  hotspot policy, and manual override
- Per-app daily caps and smart saving on metered connections

**Insight & DNS**

- Per-app usage graphs, CSV export, and anomaly reports that explain *why* an
  app looks suspicious
- Local DNS filtering with Cloudflare, AdGuard, Control D, CleanBrowsing,
  OpenDNS, Quad9, Google, and NextDNS — plus custom resolvers, TTL caching,
  a one-tap latency benchmark, and failover

## Install

| Source | Status | Link |
|:--|:--|:--|
| GitHub Releases | **Live** — universal APK, all 4 ABIs | [Download latest](https://github.com/xyro-nyx/netmoat/releases/latest) |
| Ko-fi shop | **Live** — supporter licenses | [Get a plan](https://ko-fi.com/xyronyx/shop) |
| F-Droid | In preparation — metadata in `fastlane/` | [F-Droid](https://f-droid.org/) |
| IzzyOnDroid | In preparation | repo metadata ready |
| PhonePe Appstore | Ready to submit — accepts our APK, no Play listing needed | [Developer console](https://developer.phonepeappstore.com/) |
| Samsung Galaxy Store | Planned — Seller Portal | [Developer portal](https://developer.samsung.com/galaxy-store) |
| Xiaomi GetApps (global) | Planned — VPN permission review | GetApps developer portal |
| OPPO / realme / OnePlus / iQOO | Planned — global HeyTap stores | [OPPO developer](https://developer.oppo.com/) |
| Vivo App Store | Planned | [Vivo developer](https://developer.vivo.com/) |
| Transsion (Infinix / Tecno / itel) | Planned | developer.transsion.com |
| APKMirror | In preparation | [APKMirror](https://www.apkmirror.com/) |
| Uptodown | In preparation | [Uptodown](https://www.uptodown.com/android) |
| Xiaomi / OPPO / Vivo China stores | Not planned — local entity and VPN regulations | — |
| Google Play | Not planned (no developer fee for now) | — |

Requires Android 6.0 (API 23) or later. After install, open the app and flip
the switch — Android will ask once to allow a VPN connection.

## Plans & support

NetMoat is GPLv3 and the core app is free. Optional supporter plans fund
development; they are **not DRM** and never gate security features. Keys are
RSA-signed, verified entirely offline, and need no account or payment SDK.

| Plan | Price | Buy | What it unlocks |
|:--|:--|:--|:--|
| Lite | $2.99 | [Ko-fi](https://ko-fi.com/s/a893225a62) | Supporter tier + extra profiles |
| Budget | $5.99 | [Ko-fi](https://ko-fi.com/s/ec23099822) | Everything in Lite + advanced data rules |
| Pro | $9.99 | [Ko-fi](https://ko-fi.com/s/e1678d759a) | Everything in Budget + full DNS lab and anomaly reports |

**Getting your key:** buy on Ko-fi with PayPal or card, then open the
[claim page](https://netmoat-key-delivery.shashikantkashyap900.workers.dev/claim)
and enter the email you used at checkout. Your key is generated and signed
automatically. In NetMoat go to **About → Enter license key** and paste it —
activation works offline.

## Privacy

NetMoat collects nothing. There is no server, no analytics, no tracking, and
no account. All filtering and license verification happen on your device.
See [PRIVACY.md](PRIVACY.md).

## Build from source

Requirements: JDK 17, Android SDK (compile SDK 36), NDK 28.2.13676358 and
CMake for the native packet filter.

```bash
./gradlew :app:assembleDebug    # io.github.xyronyx.netmoat
./gradlew :app:assembleRelease  # minified, signed with keystore.properties
```

Signing: create `keystore.properties` in the project root with `storeFile`,
`storePassword`, `keyAlias`, and `keyPassword`. The keystore and this file are
git-ignored and must never be committed.

Offline license keys are issued with the included tool:

```bash
javac -d tools/build tools/LicenseTool.java
java -cp tools/build LicenseTool keygen ~/netmoat-keys
java -cp tools/build LicenseTool sign ~/netmoat-keys/private.b64 pro buyer@example.com
```

The private key stays outside the repository; only the public key embedded in
`License.java` ships with the app.

## License & credits

NetMoat is free software under the GNU General Public License v3 or later.
It is a fork of NetGuard by M. Bokhorst (M66B), Copyright 2015–2026;
NetMoat modifications Copyright 2026 NetMoat contributors. See
[LICENSE](LICENSE) for the full text. NetMoat is an independent project and is
not affiliated with or endorsed by NetGuard or its author.

Support: xyro-nyx@proton.me · Bugs and ideas: [GitHub issues](https://github.com/xyro-nyx/netmoat/issues) · Coffee: [Ko-fi](https://ko-fi.com/xyronyx)

## Related repositories

In order:

1. [xyro-nyx](https://github.com/xyro-nyx) — profile and project index
2. [thesentientproject.github.io](https://github.com/xyro-nyx/thesentientproject.github.io) — project website
3. [sentient-inference](https://github.com/thesentientproject/sentient-inference) — AI inference gateway
4. [sentient-override](https://github.com/thesentientproject/sentient-override) — browser extension for AI agents
5. **This repository** — no-root Android firewall
