# W12 scoped budget HTTP, fixture-only
GET /v1/budgets/{kind}/{YYYY-MM-01}/{currency}, no query, body, grant ID,
tenant or subject from the browser. Exact kind operating or ads; currencies
USD/EUR/TRY/GBP/AED; all integer minor units. The existing verified session
provides server-side Context with MFA. A trusted server-entitlement resolver
must independently return an exact ReportScope; mismatched account, period,
kind, currency or subject is denied. The repository rechecks active viewer,
budget read grant, recovery barrier, expiry, and aggregates in PostgreSQL.
After successful read the HTTP boundary re-verifies the same opaque session
and compares the exact context; revocation or context change suppresses output.
The allowlisted DTO is independently reconstructed; extra fields, unsafe
numeric values, inconsistent held/settled/cap, period or currency mismatches
are denied. No user/provider cost claim, credentials, IDs, or diagnostics.
Unavailable/denied output is empty JSON, never substituted zero. An authorized
configured zero budget is a valid 200 with exact projection.
The adapter requires explicit fixture mode and server-owned resolver.
Unconfigured launch remains 503; actual authorization provisioning and
production route activation are HOLD. Cookie bridge is separately composed
with same-origin and view-tag protections. No payment or model call.
