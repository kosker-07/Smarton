# W07 canonical schema migration authority

Stacked on #11 exact 1ae6055. Proposed product migration authority:
snapshot_v1 is the only business schema used by the real reader/budget and
revocation components. 001 smarton foundation remains historical isolated test
evidence, not a second product schema. A pre-existing smarton schema or an
untracked snapshot_v1 schema is a migration blocker, not permission to drop
or overwrite anything. Existing data import/adoption requires separate
reviewed mapping and backup/restore plan. No deployment is performed.

Migration runner executes pinned forward 002/003 in an advisory-locked
single transaction using an exact restricted owner identity/database.
It tracks versions, SQL hashes and reviewed runtime catalog fingerprints in the canonical schema, rejects divergence,
role mismatch and RLS/policy/ACL/catalog drift; idempotent re-run does not rewrite
data. The real PostgreSQL CI checks rollback on explicitly injected disposable DDL failure,
wrong database/role, repeat, history drift, competing/untracked schemas,
RLS/policy/ACL/catalog drift and preservation of synthetic tenant data.
Production restore/backup and provider/queue migrations remain separate;
no automatic destructive rollback, no real customer data or hosting changes.

3/3 local manifest tests passed. Real PostgreSQL execution and independent
acceptance pending; not full W07.
