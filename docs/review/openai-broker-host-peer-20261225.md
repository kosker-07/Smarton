# Managed OpenAI host peer readiness (review only)

This additive package fixes a concrete release prerequisite: two distinct nonroot
containers can exercise the real managed peer identity verifier while the worker
has neither IP sockets nor the broker's separate metadata/canonical database
credentials. The private shared PID namespace is required for kernel SO_PEERCRED
PID/start-ticks verification; separate unrelated container PID namespaces would
not provide that visibility. This is not a host PID namespace and neither role
may share it with other services.

The source package pins 18 SQL review artifacts and 8 runtime artifacts from
the exact referenced review tree. The pins are an inventory, not migration
ordering or an activation plan. The alternate OpenAI profile is mutually
exclusive with the old default DeepSeek transport profile. Actual new schema
installer/journal, protected key/provider/role mounts, customer and GM
acceptance, and independent release approval must precede activation.

Both Compose services are in an explicit review profile, network none,
read-only roots, no-new-privileges, no public ports or restart. Actual Docker
injects a supplementary group into numeric USER, so the fixed root bootstrap
has only SETUID/SETGID startup capabilities and immediately clears groups,
drops all real/effective/saved IDs to the role UID, then execs immutable
nonroot review code with a clean environment. The exact existing peer verifier
still requires Groups=[] and zero permitted/effective/ambient capabilities;
CI verifies those values on the actual running processes. The bootstrap never
opens credentials or sockets. Both roles have hard/soft core dump limit zero.
The worker additionally proves that the shared PID namespace does not permit
opening the broker's secret mount through /proc/<pid>/root, its environment,
its memory, or enumerating its open descriptor directory. This is an explicit review-only startup boundary,
not proof of a production-approved root bootstrap.
The worker adds a Linux amd64 seccomp socket filter (AF_UNIX only; no x32 or
io_uring bypass) to the normal container filter. It mounts only its root-owned
binding and the peer directory read-only. The broker separately mounts its
synthetic metadata and canonical DSNs and CA, and protected binding/plan.
The fixed startup validates exact source blobs, immutable mount inventory,
actual process identities, and real local socket peer; it deliberately emits
HOLD and never opens a database or provider connection. No real keys are
included. The worker image here is a peer readiness probe, not the deployable
role worker. The review does not claim product runtime or external connectivity.

CI creates a new isolated Compose project for the valid and wrong-peer cases,
builds exact source images, binds actual kernel PIDs/start ticks via root-owned
files, verifies immutable container settings and private mount boundaries, checks
real AF_UNIX peer denial and no IP/DSN, and tears both projects down. Production
main, database, DNS, providers and customer data are untouched.
