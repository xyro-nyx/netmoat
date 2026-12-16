#!/bin/sh
# NetMoat release driver.
#   scripts/release.sh 1.0.2            stable release
#   scripts/release.sh 1.0.2-beta1      prerelease
#   scripts/release.sh 1.0.2 --dry-run  print the plan, change nothing
#
# Bumps the version, writes the F-Droid changelog, builds and verifies the
# universal 4-ABI APK, pushes, publishes the GitHub release, and drops a
# per-release checklist in docs/release-track/ for the manual stores.
set -eu
cd "$(dirname "$0")/.."

VERSION="${1:-}"
if [ -z "$VERSION" ]; then
    echo "usage: scripts/release.sh <versionName> [--dry-run]" >&2
    exit 1
fi
shift || true
DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then DRY_RUN=1; fi

GRADLE=app/build.gradle
CUR_NAME=$(grep -m1 'versionName = "' "$GRADLE" | sed 's/.*versionName = "\([^"]*\)".*/\1/')
CUR_CODE=$(grep -m1 'versionCode = ' "$GRADLE" | sed 's/.*versionCode = \([0-9][0-9]*\).*/\1/')
NEW_CODE=$((CUR_CODE + 1))
APK="app/build/outputs/apk/release/NetMoat-v${VERSION}-release.apk"
RELEASE_DIR="docs/release-track"
PRERELEASE=0
case "$VERSION" in *beta*|*alpha*|*rc*|*-*) PRERELEASE=1 ;; esac

if [ "$DRY_RUN" = 1 ]; then
    echo "plan"
    echo "  versionName : $CUR_NAME -> $VERSION"
    echo "  versionCode : $CUR_CODE -> $NEW_CODE"
    echo "  apk         : $APK"
    echo "  channel     : $([ "$PRERELEASE" = 1 ] && echo prerelease || echo stable)"
    echo "  changelog   : fastlane/metadata/android/en-US/changelogs/$NEW_CODE.txt"
    echo "  checklist   : $RELEASE_DIR/v$VERSION.md"
    exit 0
fi

[ "$(git rev-parse --abbrev-ref HEAD)" = "main" ] || { echo "not on main" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "working tree not clean:" >&2; git status --porcelain >&2; exit 1; }

echo "bumping $CUR_NAME -> $VERSION (code $NEW_CODE)"
python3 - "$GRADLE" "$VERSION" "$NEW_CODE" <<'PY'
import re, sys
path, version, code = sys.argv[1:4]
s = open(path).read()
s = re.sub(r'versionName = "[^"]*"', 'versionName = "%s"' % version, s, count=1)
s = re.sub(r'versionCode = \d+', 'versionCode = %s' % code, s, count=1)
open(path, 'w').write(s)
PY

# F-Droid / IzzyOnDroid read this file for the store changelog.
LAST_TAG=$(git describe --tags --abbrev=0 2>/dev/null || true)
RANGE="${LAST_TAG:+$LAST_TAG..HEAD}"
[ -n "$RANGE" ] || RANGE="HEAD~20..HEAD"
mkdir -p fastlane/metadata/android/en-US/changelogs
git log --pretty='- %s' "$RANGE" > "fastlane/metadata/android/en-US/changelogs/$NEW_CODE.txt"
echo "changelog written for code $NEW_CODE"

git add "$GRADLE" "fastlane/metadata/android/en-US/changelogs/$NEW_CODE.txt"
python3 - <<'PY'
import re, subprocess
s = subprocess.run(['git', 'diff', '--cached'], capture_output=True, text=True).stdout
pats = {'private key': r'BEGIN [A-Z ]*PRIVATE KEY', 'cloudflare': r'cfut_[A-Za-z0-9]+',
        'kofi token': r'bc101374-33bf-4bf4', 'dashboard': r'qbHVVlm39jc1Xhnu9D8jRrge'}
hits = {k: re.findall(v, s, re.I) for k, v in pats.items()}
hits = {k: v for k, v in hits.items() if v}
if hits:
    raise SystemExit('secret scan failed: %s' % hits)
print('secret scan clean')
PY

git commit -q -m "Release $VERSION"
git push origin main

echo "building universal APK"
if command -v adev >/dev/null 2>&1; then
    ADEV_ALL_ABIS=1 adev './gradlew assembleRelease'
else
    ./gradlew assembleRelease
fi

[ -f "$APK" ] || { echo "missing $APK" >&2; exit 1; }
ABIS=$(unzip -l "$APK" 2>/dev/null | awk '{print $4}' | grep '^lib/' | cut -d/ -f2 | sort -u | tr '\n' ' ' || true)
for abi in arm64-v8a armeabi-v7a x86 x86_64; do
    case "$ABIS" in *"$abi"*) ;; *) echo "APK is missing $abi (found: $ABIS)" >&2; exit 1 ;; esac
done
BC=$(find app/build/generated -name BuildConfig.java -path '*release*' | head -1)
grep -q 'PAYWALL = true' "$BC" || { echo "PAYWALL is not true in $BC" >&2; exit 1; }
echo "verified: 4 ABIs, PAYWALL on, $APK"

REPO=$(gh repo view --json nameWithOwner --jq .nameWithOwner)
NOTES=$(git log --pretty='- %s' "$RANGE")
if [ "$PRERELEASE" = 1 ]; then
    gh release create "v$VERSION" "$APK" --repo "$REPO" --title "NetMoat $VERSION" --notes "$NOTES" --prerelease
else
    gh release create "v$VERSION" "$APK" --repo "$REPO" --title "NetMoat $VERSION (stable, universal APK)" --notes "$NOTES" --latest
fi

mkdir -p "$RELEASE_DIR"
CHECKLIST="$RELEASE_DIR/v$VERSION.md"
sed "s/__VERSION__/$VERSION/g" > "$CHECKLIST" <<'EOF'
# Release __VERSION__ — store checklist

APK: `NetMoat-v__VERSION__-release.apk` (arm64-v8a, armeabi-v7a, x86, x86_64)
Publish the identical file to every store. Do not rebuild per store.

- [ ] 1. GitHub Releases — done by `scripts/release.sh`
- [ ] 2. F-Droid — nothing to do, confirm the tag appears
- [ ] 3. IzzyOnDroid — nothing to do, confirm the tag appears
- [ ] 4. PhonePe Appstore — https://developer.phonepeappstore.com/ (upload APK)
- [ ] 5. Samsung Galaxy Store — https://developer.samsung.com/galaxy-store (Seller Portal)
- [ ] 6. Xiaomi GetApps — GetApps developer portal (VPN permission justification)
- [ ] 7. OPPO / realme / OnePlus / iQOO — https://developer.oppo.com/
- [ ] 8. Vivo App Store — https://developer.vivo.com/
- [ ] 9. Transsion (Infinix / Tecno / itel) — developer.transsion.com
- [ ] 10. APKMirror — upload APK + changelog
- [ ] 11. Uptodown — upload APK
- [ ] Ko-fi shop post updated with the new version
- [ ] Smoke test: install, enable firewall, activate a test key

Notes for this release:

EOF
git add "$CHECKLIST"
git commit -q -m "Add release checklist for $VERSION"
git push origin main

echo
echo "done: v$VERSION published"
echo "checklist: $CHECKLIST"
echo "next: upload $APK to PhonePe, Galaxy Store, GetApps, HeyTap, Vivo, Transsion, APKMirror, Uptodown"
