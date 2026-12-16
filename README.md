# NetMoat

[![Ko-fi](https://img.shields.io/badge/Ko-fi-support-ff5f5?logo=ko-fi&logoColor=white)](https://ko-fi.com/xyronyx)
[![GitHub release](https://img.shields.io/github/v/release/xyro-nyx/netmoat)](https://github.com/xyro-nyx/netmoat/releases)

*NetMoat* is a free and open source no-root firewall for Android. It gives you
simple and advanced ways to block access to the internet: applications and
addresses can individually be allowed or denied access to your Wi-Fi and/or
mobile connection. A local VPN tunnel on the device does the filtering, so
your traffic is never sent to a remote VPN server.

NetMoat is a fork of [NetGuard](https://github.com/M66B/NetGuard) by
M. Bokhorst (M66B), extended with foreground-app lockdown, data-plan and
network-profile management, per-app usage graphs, anomaly detection, a DNS
provider lab, and aggressive background persistence (boot restart, always-on
VPN / lockdown support and a watchdog).

## Highlights

* No root required
* 100% open source (GPLv3)
* No ads, no tracking, no analytics, no account
* Foreground-only lockdown: only the app on screen stays online, with a
  grace period for media, calls and downloads
* Smart data saving on metered connections, per-app daily caps and a
  data-plan engine (daily/weekly/monthly limits, cycle day, 80/95/100%
  alerts, throttle or fallback actions)
* Network-aware profiles: metered saver, 5G unlimited, capped 5G with a
  fair-use allowance (GB/TB), hotspot policy and manual override
* Per-app usage graphs, CSV export and anomaly reports that explain *why*
  an app looks suspicious
* Local DNS filtering with built-in providers (Cloudflare, AdGuard,
  Control D, CleanBrowsing, OpenDNS, Quad9, Google, NextDNS), custom
  resolvers, TTL caching and a one-tap latency benchmark with failover
* Always-on VPN and Android lockdown ("Block connections without VPN")
  compatible: full tunnel with per-UID filtering, no app exclusions
* Survives reboots, app swipes and network handovers; vendor autostart
  (MIUI/HyperOS) guidance included

## Install

* **APK**: the latest signed build is on
  [GitHub Releases](https://github.com/xyro-nyx/netmoat/releases)
* **F-Droid**: listing in preparation
* **Supporter plans**: buy Lite / Budget / Pro on
  [Ko-fi](https://ko-fi.com/xyronyx/shop) — PayPal or card, license key
  emailed within a day, activated offline in the app

## Privacy

NetMoat collects nothing. There is no server, no analytics and no tracking.
All filtering happens on your device. See [PRIVACY.md](PRIVACY.md).

## Plans

While in beta, **every feature is free and unlocked for everyone**. The app
also ships an offline supporter-license system (Lite / Budget / Pro): keys
are signed with an RSA key held by the project, verified on-device, and
require no account, server or payment SDK. Supporter plans are a fair way
to fund development, not DRM: this is GPLv3 software and the source is
public. Security features (firewall, lockdown, always-on, boot restart) are
never gated. See **Plans & support** in the app menu. Plans can also be
purchased on [Ko-fi](https://ko-fi.com/xyronyx/shop).

## Building

Requirements: JDK 17, Android SDK (compile SDK 36), NDK 28.2.13676358
/CMake for the native packet filter.

```bash
./gradlew :app:assembleDebug   # io.github.xyronyx.netmoat, version 1.0.0-beta1
./gradlew :app:assembleRelease # minified, signed with keystore.properties
```

Signing: copy `keystore.properties.example` logic — create
`keystore.properties` in the project root with `storeFile`, `storePassword`,
`keyAlias` and `keyPassword`. The keystore and this file are git-ignored and
must never be committed.

Offline license keys are issued with the included tool:

```bash
javac -d tools/build tools/LicenseTool.java
java -cp tools/build LicenseTool keygen ~/netmoat-keys
java -cp tools/build LicenseTool sign ~/netmoat-keys/private.b64 pro buyer@example.com
```

The private key stays outside the repository; only the public key (in
`License.java`) is shipped in the app.

## License and credits

NetMoat is free software under the GNU General Public License v3 or later.
It is a fork of NetGuard by M. Bokhorst (M66B), Copyright 2015-2026;
NetMoat modifications Copyright 2026 NetMoat contributors. See
[LICENSE](LICENSE) for the full text.

Support: xyro-nyx@proton.me · Issues on GitHub.
