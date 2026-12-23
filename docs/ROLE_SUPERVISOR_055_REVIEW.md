# 055 actual role-scoped worker fixture supervision

The existing queue required reviewer credentials for every worker readiness call.
This additive queue mode removes that unnecessary producer review authority.
PostgresQueue.for_worker allows only runtime operations; for_reviewer allows
only review operations. Existing constructors and A13 remain unchanged.
Review acceptance and evidence recording use separate exact role factories.

A disposable fixture supervisor reconstructs real A01/A02/A14/GM source plans,
attempt repositories, restricted queue, private draft promotion and transport
from process-specific PostgreSQL verify-full TLS connections. It has an
explicit synthetic-only provider callback. Existing 047 full-chain tests are
copied into a separate test entry; the original accepted tests remain intact.
Tests preserve actual four predecessors, independently reviewed evidence,
GM six backlinks and one synthetic GM callback. Independent A01/A02/A14
review source/test/acceptance uses separate scoped factory sets. GM final
review 051 remains separately reviewed and is not activated by this candidate.

This proves real restricted runtime/reviewer composition and work in disposable
PG, not a production service. The supervisor is test-only, with no provider
fallback, live deployment, canonical adoption or migration activation. It does
not yet demonstrate a distinct OS container per process with provisioned
secret mounts; that and the real approved operator plan-to-builder launch
remain required. A13's prior executable is deliberately unchanged.
