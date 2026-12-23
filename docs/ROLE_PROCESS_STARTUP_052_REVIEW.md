# 052 review-only process startup

Fixed fail-closed startup preflight for A01/A02/A14/GM producer, planner and
independent review process boundaries. Existing A13 executable unchanged.
Not activation, release approval, or a worker claiming a job. Root-owned
exact secret inventory, immutable review-manifest pin, scope/job/generation
metadata, verify-full PostgreSQL TLS, role login/session identity, no role
membership/CREATE/elevated privileges, exact new-role EXECUTE/no direct table
privileges, and zero parameter logging where required. Exits HOLD (78)
even after preflight because final canonical activation has not independently
passed. No provider, key decryption or private file access. Existing canonical
queue/attempt adapters retain independent exact runtime checks.

Only producers get queue/attempt/usage roles. Only planners get role-specific
hold writer. Reviewers split into evidence and independent reviewer processes.
No approval, intake/import, customer/session, owner, admin, migration DSNs in
producer inventory. GM final reviewer role 051 is absent from the pinned
050 manifest and never enabled. No process receives all DSNs or broad
credentials. No ambient PG or OpenAI credential is accepted on CLI.

Final plan-to-role builder and private source resolver wiring, and authorized
role-specific actual queue execution still require independently reviewed
canonical migration, exact approved role-job + pricing + provider plan,
isolated worker private mounts, and actual customer API access. Existing
tested builders are not substituted with simulated execution.

The hosted fixture installs actual 024 + 22 review SQL files in disposable
PG16, verifying 12 process inventories using independently authenticated
real TLS roles. Negative checks test cleartext TLS denial, wrong role,
dirty transaction, raw-table privilege, schema CREATE and parameter logging.
No remote deployment, live customer or external provider call.
