# HTTPS and fingerprint blocking

NetMoat does **not intercept or decrypt HTTPS**. There is no local CA to
install, and nothing is shipped or downloaded that could impersonate a
website. TLS connections pass through the VPN untouched.

## How fingerprint & telemetry domains are blocked

**DNS & ad blocking → Block fingerprint & telemetry domains** (requires
**Filter traffic** on) blocks only the 83 domains bundled in
`app/src/main/assets/fingerprint.txt` (and their subdomains) — fingerprinting
SDKs, analytics, crash/telemetry reporters, install-attribution and ad
networks. Blocked names get the configured DNS response code (default
`3` = NXDOMAIN). Connectivity-check domains such as `clients3.google.com`
and `connectivitycheck.gstatic.com` are not listed and are unaffected.

The packet filter also reads the server name (SNI) from the TLS ClientHello
and applies the same block list to it. This catches connections to a blocked
domain even when the name was resolved outside NetMoat (for example from an
app's own DNS cache). It only reads the name — it never terminates TLS, so
apps keep their normal encrypted session and do not need to trust a
certificate from NetMoat.

If a specific app stops working after turning this on, that app is gating
on one of those SDKs — turn the switch off for testing, or block the app
instead. The switch is off by default.

## Why there is no "HTTPS filtering" toggle

Decrypting HTTPS on Android requires installing a user CA, and apps
targeting Android 7 or newer do not trust user CAs by default. Any such
interception therefore breaks most apps' network connections, and it offers
no extra filtering here because domain blocking already works at the DNS
and SNI layers. NetMoat leaves that traffic alone so the firewall does not
break apps.
