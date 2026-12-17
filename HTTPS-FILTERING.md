# HTTPS filtering & the CA certificate

NetMoat can optionally intercept HTTPS connections locally so traffic can be
filtered like plain HTTP. It is **off by default** and requires Android 7+.

## Your CA certificate is generated on your phone

When HTTPS filtering is first used, the app generates its own certificate
authority on the device:

- Subject/issuer: `NetMoat HTTPS Filter CA`
- EC P-256 key, valid 10 years
- The certificate and private key stay in the app's private storage on your
  phone (`https_ca.crt` / `https_ca.pk8`). The private key never leaves the
  device.

Because every installation has a **different** CA, there is nothing useful to
download from GitHub: a certificate saved from someone else's phone will not
match your app's CA, so filtered apps still would not trust the interceptor.
For the same reason, never install a "NetMoat CA" downloaded from anywhere —
whoever holds that CA's private key can impersonate any website to you.
Always use the certificate your own app generated.

## Install or save your CA (in the app)

In NetMoat: **Settings → Install CA certificate** installs it through the
system installer. **Settings → Save CA certificate** writes the same
certificate to a file (`netmoat-ca.pem`, PEM format) that you can keep,
inspect, or install later (for example after reinstalling NetMoat, keeping
the same CA so previously installed trust keeps working):

1. Open `netmoat-ca.pem` in your Files app, or go to
   **Settings → Security & privacy → Encryption & credentials → Install a
   certificate → CA certificate** and pick the file.
2. Name it anything (e.g. `NetMoat HTTPS Filter CA`) and confirm.

## If the network "breaks" with HTTPS filtering on

Since Android 7, apps targeting newer Android versions do **not** trust
user-installed CAs by default. Those apps will fail TLS validation against
the local interceptor and appear to have no network. This is expected, not
a bug in the blocker:

- Only enable **HTTPS filtering** if the apps you filter trust user CAs, or
- Add affected apps under **Apps bypassing HTTPS filtering** so they connect
  directly, or
- Leave HTTPS filtering off (the default). Domain/IP filtering and the
  fingerprint & telemetry blocker below still work without it.

## Fingerprint & telemetry blocking

**DNS & ad blocking → Block fingerprint & telemetry domains** (requires
**Filter traffic** on) blocks only the 83 domains bundled in
`app/src/main/assets/fingerprint.txt` (and their subdomains) — fingerprinting
SDKs, analytics, crash/telemetry reporters, install-attribution and ad
networks. Blocked names get the configured DNS response code (default
`3` = NXDOMAIN). Connectivity-check domains such as
`clients3.google.com` and `connectivitycheck.gstatic.com` are not listed
and are unaffected.

If a specific app stops working after turning this on, that app is gating
on one of those SDKs — turn the switch off for testing, or block the app
instead. The switch is off by default.
