# NetMoat privacy policy

Last updated: 14 December 2026

NetMoat is a local firewall. It is designed to collect nothing.

## What NetMoat does not collect

- No accounts, no sign-up, no identifiers
- No analytics, crash reporting, advertising or tracking SDKs
- No server: rule decisions, DNS filtering and usage statistics happen
  entirely on your device
- Your traffic is never sent to us or to any remote VPN server. The VPN
  tunnel is local to your phone.

## Data stored on your device

NetMoat stores the following locally, in the app's private storage:

- Your firewall rules, settings and DNS preferences
- Per-app network usage counters (from Android's UsageStats/NetworkStats)
- Connection log entries, if you enable logging
- An optional supporter license key, if you activate one. Verification is
  fully offline against a public key built into the app; nothing is
  transmitted anywhere.

Android may attribute data and battery usage to NetMoat when packet
filtering is on, because it tunnels traffic locally.

## Network access

NetMoat uses the network only to:

- tunnel and filter traffic locally (as configured by your rules),
- resolve DNS through the provider you select,
- optionally download the public StevenBlack hosts list or check for app
  updates on GitHub, if you use those features.

## Permissions

NetMoat requests only the permissions it needs to operate as a local VPN
firewall (VPN, notifications, boot completion, usage access, battery
optimization exemption). It does not request contacts, location, camera,
microphone or advertising permissions.

## Third parties

The optional hosts list is provided by the StevenBlack project. DNS
resolution goes to the provider you choose in settings. License activation
makes no network calls.

## Contact

Questions: xyro-nyx@proton.me

## Changes

Material changes to this policy will be announced in the app and on this
page before they take effect.
