# W07 independent recovery: real HTTP read path and trustworthy result counter

Base pin PR #9 ccea0bd525ea7dfbfe2a224e8701c932ec7e3164. This branch does not
edit the Ops branch. It adds a WSGI boundary around the reviewed Service:
verified server-owned context from an injected authentication service, strict
bearer parsing, no tenant or permission headers, bounded JSON with duplicate
key rejection, origin validation, safe response and actual HTTP tests. Neither
customer credentials nor a production identity provider is provided. Queue
remains explicitly unready/denied in the real PostgreSQL test because the
durable queue is separately in progress. No deployment, campaign, live spend
or actual customer grant is implied.

During integration review, w07_service_harness.py check() was found to record
PASS for any function returning normally even when that function returned
{"pass":false}. The preceding 8/8 summary is not a valid behavioral pass
until corrected. This candidate requires an exact boolean true for each
behavioral group, preserves the returned details, and has a collector
regression. Seed success is explicit, all seven original predicates unchanged.
T36 separately wraps its predicates in assertions; the identified defect does
not invalidate them automatically.

Actual local HTTP and collector tests: 23/23 pass. The new PostgreSQL HTTP
matrix will test the real restricted-role reader from localhost requests with
synthetic server-side identity, two tenants, missing/expired/revoked grant,
real database state, no queue acceptance; plus a separate strict re-run of
the original service suite. The production identity provider, schema
authority, full queue, runtime SBOM, deployment, exact-head independent and
technical acceptance remain open. Driver install in CI is disposable, not
production dependency clearance. Workflow uses expanded critical path filter.

## Revocation correction following independent artifact audit
The original signed service artifact for ccea0bd (run 51148858868) contains
two explicit inner false predicates: membership loss (200 instead of 403)
and grant revocation sequence (200/200/200 rather than 403/200/403).
Corrected count 6/8 including seed. T36 9/9 underlying predicates confirmed.
The original fixture updated via the table owner under FORCE RLS, without
a rowcount assertion, so an update could silently affect zero rows. Migration
003 adds a restricted tenant-bound revoke-only role with column permissions;
the harness now requires one row and RETURNING active=false. Membership loss
expects an empty lookup row set mapped to 403, no content, as the query joins
active membership. No RLS relaxation, no test threshold loosening. HTTP matrix
tests cross-tenant/no-context denial, reactivation and scope changes denied.
003 Down removes this new role's grants/policies without restoring revoked
access or deleting records. These are still disposable integration tests;
production privilege grant, verified revocation-authority binding, schema
reconciliation and safe deployment/rollback are not yet accepted.
