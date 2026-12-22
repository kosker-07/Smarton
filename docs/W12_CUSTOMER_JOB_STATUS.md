# Authorized customer job status (W12 candidate)

GET /v1/jobs/status, authenticated server-generated Context only. Exact
opaque cookie session + HMAC view binding is required in the optional HTTPS
bridge; a browser cannot send bearer or identity headers. Launch with no
trusted identity provider still denies this protected route. No public
login, provider, customer data or live deployment is introduced.

A successful 200 response is exactly
`{"counts":{"planned":0,"running":0,"review_pending":0,"accepted":0,"retry_wait":0,"failed":0,"unknown_external":0}}`.
All seven integers are bounded 0–2^53−1. Authorized zero counts are not
unavailable. Missing/invalid session 401, insufficient MFA/current queue
grant 403, malformed request 400, wrong method 405, stale/missing HMAC tag
409, storage failure 503. Non-success response body is empty JSON object.
All responses no-store. No arbitrary IDs, job keys, tenant info, budgets,
model calls, or mutation endpoints.

Existing queue_runtime grants suffice; no migration, privileges or new roles.
A fresh dedicated read-only READ COMMITTED transaction explicitly binds
tenant, checks active RLS, and reads active viewer membership and explicit
unexpired queue grant in the same SQL statement snapshot as aggregate
counts, scoped to exact tenant AND subject. Grant changes before that
statement take effect even if the server's Context is older. As with other
authorities, a change after the statement's snapshot cannot retroactively
retract an already-authorized response. Query failure or invalid shape
is not reported as zero; exact projection prevents disclosure.

Dedicated disposable PostgreSQL and real local HTTPS fixture exercises
zero/positive counts, same-subject second tenant, other subject same tenant,
view-binding collision, expiry, revocation, stale verified Context, malformed
query/body/headers, read-only method and broken DB grant. Existing signed
synthetic callback and session tests remain. No production customer login,
provider activation or capacity claim.

The SQL aggregate also counts all scoped request keys independently of the
seven state buckets; mismatch returns 503 and never omits unknown state.
Synthetic drift is injected and removed only in the disposable PG fixture.
Canonical 010 has no recovery gate. When composing with canonical 011+
the direct status adapter must first acquire the mandatory
`recovery_is_open()` shared barrier lock in a READ WRITE transaction
(the row lock is not legal in READ ONLY), deny quarantine/missing gate,
and still perform only reads of business rows. No function-existence
fallback is permitted in an 011 composition. This candidate is exactly
010; future integration must prove stale Context cannot read quarantined
data even without the HTTP resolver.
