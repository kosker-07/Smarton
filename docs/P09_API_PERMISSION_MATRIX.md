# P09 — Connector and permission matrix
2026-12-16 | PRE-KICKOFF DESIGN / HOLD. No runtime activation, provisioning, credentials, live campaigns, paid actions or deployment. V1.6 CR-01–16, CR-10A, P04/P05 and existing commercial gates prevail. Proposed engineering defaults must be verified during authorized pilot.
Exact scopes and availability subject to authorized account and current official documentation, not claimed tested. Start existing channels read-only. Reference CR-10A and creative provider report.
| Connector | Initial authorized target (after grant) | Future conditional action | Roles |
|---|---|---|---|
| App Store Connect | app-specific aggregate analytics or approved export; avoid broader financial access | localized listing update only if separately scoped | A08/A13/A14 |
| Google Play Console | app-specific read-only listing and authorized aggregate reports | store metadata update with explicit scope | A08/A13/A14 |
| Apple Ads | campaign-group/API read-only | approved campaign changes and caps, no initial spend | A11/A13/A14 |
| Instagram/Meta | professional account insights, no DMs | eligible organic publication, exact A15-reviewed artifact | A03/A14 |
| GA4/Firebase | property Viewer/analytics.readonly, aggregates only | none for customer product/SDK | A13/A14 |
| Public research | permitted public page/store/ad-library sources, rate limits | none | A01/A02/A07–A10/A12 |
| OpenAI / Anthropic | customer-owned scoped service key, approved model allowlist and operating cap | bounded inference via gateway | GM/A01–A15 |
| fal / Higgsfield / Runway / optional HeyGen | quote/status only where supported and granted | bounded generation with rights and media cap; no billing/admin | A04/A05 |
## Logical API actions
read_public_source, read_authorized_aggregate, read_brand_facts, draft_artifact, request_media_quote, generate_media, fetch_job_result, validate_asset, review_artifact, request_publish, request_budget, read_audit. These are planned contracts, not installed tools. GM schedules and drafts; A13 verifies evidence; A15 independently reviews; neither can grant new funds. Customer owner/admin only can authorize new spending/scope. All agents denied secrets, billing, account admin, arbitrary network/shell, child data, direct customer backend/payment.
## Onboarding
Customer creates/owns organizational project and grants minimum roles; store IDs in private inventory, secrets in vault, use secure OAuth redirect if mandatory. Test exact identity, scope, allowed field schema, expiry/revocation, rate limits and connection recovery; initial API/media/LLM budget separately approved from advertising. Never share passwords or MFA codes. No live credentials collected here. Record capability flags (read/write/quote/status/webhook/idempotency) per provider. If scope unavailable use authorized aggregate export or mark BLOCKED. CR-08 zero initial advertising budget remains.
Acceptance T18/T20/T23/T27/T29/T30/T35: deny revoked and overbroad grants, scope changes, property mismatch and unknown caps; customer can rotate/revoke without seller.

Read-only access, bounded generation, and publication are distinct permissions. A generation request validates the approved input/brief, rights and operating reservation; final release requires a separate independent A15 verdict on exact output hash and action. CR-08 evidence/owner-approved budget applies to paid advertising, not a replacement for separately approved inference/media limits. No circular requirement for approval of a nonexistent output.
