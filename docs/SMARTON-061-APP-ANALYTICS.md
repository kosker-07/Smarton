# SMARTon 061 — read-only app analytics preparation (review only)
Base exact 058 3e005c24ea22e2cfc6282d5af3705ed5ae9ce9ff inspected via GitHub:
- internal/connectors/ga4_live.py blob df45bdc65a43ed758562d57724ec4716c13a6e20: actual GA4 read-only streamId/platform exact filters.
- internal/connectors/marketing_reports.py blob f3d406acc58cb116048b369f245c43f8bd9e48ff: Firebase-linked Android/iOS inventory and exact property/app/stream binding.
- internal/connectors/read_broker.py blob 5b1f54739a1973a0a083129ea0a8fedcddd1e38b: legacy Play whole-app acquisitions scope is only a local aggregate contract; do not populate it with country data.
- docs/SPECIFICATION.md blob 0e9ba0db51227f50205615eaeacf418a0e4d2117: app-only Play read/report export fallback and GA4 Viewer only.

Official Google references:
- [Play Console monthly reports](https://support.google.com/googleplay/android-developer/answer/6135870): Store Performance country report, monthly private Cloud Storage object, read-only GCS scope. App-only permission must be independently verified; if insufficient use an approved manual export instead, never broaden access.
- [Play Console permissions](https://support.google.com/googleplay/android-developer/answer/9844686): app-scoped read permission differs from global bulk reports.
- [Google Analytics Data API schema](https://developers.google.com/analytics/devguides/reporting/data/v1/api-schema): platform and streamId identify the app stream; sessions is supported.
- [Play Developer Reporting API](https://developers.google.com/play/developer/reporting/overview): does not establish Store Performance acquisition export as a Developer Reporting metric; do not substitute Android Publisher scope.

New narrow capability: one explicit adult-only app/package, country partition, completed report day, fixed GCS object GET, exact restricted credential scope/ref; no object listing, redirects, financial/report write or arbitrary selector. Reject absent row, duplicate, foreign package/month, malformed response, small positive cohorts, revoked/expired approval, rotated grant. Never sum country or date partitions or relabel as global metric. The whole downloaded approved object must be covered by the adult-only and single-app attestation; no customer source has been accessed.

Review-only role-separated PostgreSQL proposal persists typed counts, digests and observation day/time, not raw monthly CSV, OAuth tokens, search terms, or other country data. The canonical ledger is unchanged. Test-only injected transport cannot persist through production collection service. Actual hosted disposable PostgreSQL test is staged but not yet run in this environment. No production route or customer panel exposure is enabled. No Firebase SDK/admin changes needed: existing strict GA4 app-stream connector covers approved Firebase analytics; verify actual app binding during onboarding. Real customer credentials, single-app permission, mature acquisition export and adult-only proof are still prerequisites.

Local unit suite: 10/10 passed; Python compile passed. No live API, external provider calls, spend or deployment. The fixture harness uses explicit synthetic transport, and only the harness appends a synthetic normalized receipt to disposable PG. Do not label this live or finished customer onboarding.
