# Release playbook

One command does the mechanical part, then hands you a checklist for the
stores that still need a manual upload:

```bash
./scripts/release.sh 1.0.2          # stable
./scripts/release.sh 1.0.2-beta1    # prerelease
```

It bumps `versionName` / `versionCode`, writes the F-Droid changelog, builds
the universal 4-ABI APK, verifies it, pushes, publishes the GitHub release,
and writes `docs/release-track/v1.0.2.md` — your per-release checklist with a
tick box for every destination below.

```bash
./scripts/release.sh 1.0.2 --dry-run   # show the plan, change nothing
```

## Destinations

| # | Destination | How an update gets there | When |
|:--|:--|:--|:--|
| 1 | GitHub Releases | **automatic** — `release.sh` publishes it | same run |
| 2 | F-Droid | **automatic after first listing** — F-Droid builds from the tag; `release.sh` commits the changelog | first time only |
| 3 | IzzyOnDroid | **automatic after first listing** — same tag-based build | first time only |
| 4 | PhonePe Appstore | manual upload in [Developer Console](https://developer.phonepeappstore.com/) | every release |
| 5 | Samsung Galaxy Store | manual upload in [Seller Portal](https://developer.samsung.com/galaxy-store) | every release |
| 6 | Xiaomi GetApps (global) | manual upload in the GetApps developer portal | every release |
| 7 | OPPO / realme / OnePlus / iQOO | manual upload in [OPPO developer](https://developer.oppo.com/) | every release |
| 8 | Vivo App Store | manual upload in [Vivo developer](https://developer.vivo.com/) | every release |
| 9 | Transsion (Infinix / Tecno / itel) | manual upload in `developer.transsion.com` | every release |
| 10 | APKMirror | manual APK upload | every release |
| 11 | Uptodown | manual APK upload | every release |

Google Play and the China stores are out of scope (see the README table).

## Before you press go

1. Real purchase → claim → activate test still passes (once per launch).
2. `git status` is clean and you are on `main`.
3. Cloudflare Worker `/health` is up: `curl <worker>/health`.
4. Ko-fi shop links open and the webhook is still configured.

## After the run

1. Open `docs/release-track/v<version>.md` and tick boxes as you go.
2. Upload the same APK to PhonePe, Galaxy Store, GetApps, HeyTap, Vivo,
   Transsion, APKMirror and Uptodown.
3. F-Droid / IzzyOnDroid: nothing to do — confirm the new version appears
   within a day of the tag.
4. Update the Ko-fi shop post description with the new version, if the
   changelog is worth advertising.

## Rules that must not change

* Never commit `keystore.properties`, `*.jks`, or anything in
  `~/netmoat-keys/` — the RSA private key stays offline.
* `PAYWALL` stays `true` in shipped builds.
* One APK must always contain all four ABIs:
  `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`.
* Secret-scan the diff before every push (`release.sh` does this).
