# Provider broker peer identity hardening (review only)

The private AF_UNIX worker/broker protocol previously compared distinct effective
UIDs, PIDs and start ticks but did not check the socket's peer GID or the two
processes' current supplementary groups, saved/filesystem identities or
capabilities. Distinct UIDs therefore did not establish group-level separation.
This patch requires all real/effective/saved/filesystem UIDs and GIDs to equal
the independently bound peer UID, no supplementary groups and no permitted,
effective or ambient capabilities, and rechecks PID generation. Unavailable
procfs identity evidence is a denial. Prior binding, launch, payload, provider
and wire behavior is unchanged. The fixture demonstrates primary/supplementary
broker-group access to a synthetic 0440 marker and denies the RPC before any
key or provider body. A broker with extraneous supplementary group also denies.

This is an admission prerequisite, not permission to dispatch. The current
source-only review still has an ungranted `snapshot_v1.broker_consume_launch`
requiring `session_user='role_attempt_runtime'`; each managed A01/A02/A13/A14 runtime
predicate and corresponding RLS is tied to that session identity. Six pinned
triggers still deny managed transport. Do not grant the private callback to
worker, use SET ROLE as a substitute, or change these deny pins. A separately
provisioned broker-exclusive canonical attempt service must be the only holder
of the runtime DB identity (with worker access restructured to mandatory scoped
RPC, distinct HBA/peer enforcement) or separately reviewed equivalent RLS
current-state validators must be provided for a distinct principal. The
existing restricted A14 attempt RPC is a review-only starting point; full
managed worker custody, one-shot canonical pre-send, post-TLS independent
authorization and terminal/UNKNOWN persistence must be verified together before
enabling any real run. No provider, production, credential enrollment or
canonical schema changes are made here.
