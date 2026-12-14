# Google Play Console setup notes (NetMoat)

Status: developer account NOT yet created (checked 2026-12-14, in-app
browser). Account holder must complete signup personally:
1. Play Console > choose account type "Personal" > Get started.
2. Pay the one-time $25 developer registration fee.
3. Complete identity verification (may take days).
4. Create app: name "NetMoat", package io.github.xyronyx.netmoat,
   type App, category Tools/Security, free.
5. Monetize > Products (one-time):
   - netmoat_lite   (Lite, USD 2.99)
   - netmoat_budget (Budget, USD 5.99)
   - netmoat_pro    (Pro, USD 9.99)
6. Upload AAB built with ./gradlew :app:bundlePlay (same signing key).
7. New personal accounts: closed testing with 12 testers / 14 days
   before production access.

Code side is ready: BillingManager (play build only) matches these IDs.
Until products exist, the email/manual license-key flow remains the
fallback, and PAYWALL=false keeps every feature free during beta.
