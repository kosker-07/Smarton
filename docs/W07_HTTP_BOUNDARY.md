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
