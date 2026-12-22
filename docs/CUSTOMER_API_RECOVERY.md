# W12 customer transport component

Stacked on locale PR #14. Consumer contract aligned to supported W07
HTTP routes in #11 and W08 strategy-draft admission boundary. No demo changes;
no visual UI or real customer login is supplied. The trusted browser
composition must provide an in-memory authenticated token source, approved
HTTPS origin and a new session/tenant generation when identity changes.
No URLs provided by untrusted response/input, outbound provider actions,
token persistence or automatic write retry.

Exact snapshot response is preserved but not treated as a measured report
without authenticated outcome/source/window metadata. Liveness differs from
readiness; unknown/revoked/expired and ambiguous POST outcomes do not become
successful jobs. Reused idempotency key, never regenerate on an ambiguous
response. All exposed API states translated TR/EN. Session-provider, request
and response-body deadlines, malformed Unicode and dot-segment rejection,
bounded strict duplicate-key JSON, logout/tenant switch discards old result.
Local Node suite 41/41. CI and independent review pending.

This transport is not the complete UI, production identity provider, actual
customer login, queue authority or connection to external marketing accounts.
Actual browser integration, UI skills and desktop/mobile T22/T38 evidence
remain required.
