# 057 true isolated worker/reviewer fixture execution

Separate test-only image/entrypoints, not deployable product config. In a
disposable actual PG16 verify-full TLS fixture, A01/A02/A14/GM workers run
the real source-plan, claim, queue, attempt, dispatch, usage and promotion
adapters in separate nonroot read-only internal-network Docker processes.
Each gets only exact role credentials, immutable root-owned input metadata,
and its unique writable private-draft volume. GM gets only four exact
hash-checked predecessor bytes, in a separate read-only input directory;
no broad shared private volume. Actual child sends exactly one fixture-only
synthetic model callback and outputs real durable private bytes. Supervisor
checks exact body/output digests and copies only the exact child result.
The original A13 predecessor remains the independently accepted existing
runtime fixture, not modified.

A01/A02/A14 evidence testing, independent PASS and subsequent queue acceptance
also run in separate real nonroot Docker processes with only phase-specific
review roles, readonly exact artifact/source inputs, no writable volume and
no producer or provider roles. Each independently reads actual authorized
source rows, recomputes proof digest, and records/accepts the actual receipt
only after the same proof. Parent keeps original intermediate negative
assertions and observes real DB effects. 051 final GM review remains separate
and is not merged here.

The full 047/055 chain assertions remain in separate copies; this candidate
must prove all four predecessors and six exact GM input links, no duplicate
callback, actual worker and reviewer isolation. No external provider calls,
live activation, canonical adoption or production credentials. Do not deploy
the test-only image or use fixture-only authorization/Synthetic output in
production. Hosted actual CI required.
