# Three-actor OpenAI host custody readiness (review only)

Additive to the accepted two-actor host peer package; no accepted files or
production schema are changed. The broker and worker share the reviewed private
PID namespace solely for exact kernel peer UID/PID/start-ticks verification.
The independent receipt reviewer (UID 61241) has its own PID namespace and no
broker/worker endpoint, no broker vault or attempt DSNs, and no raw worker data.
All three images use the fixed minimal startup drop (only SETUID/SETGID before
exec) with no-new-privileges, exact distinct nonroot runtime IDs, empty
supplementary groups and effective/permitted/ambient capabilities, read-only
roots, core dumps disabled, and network none. Worker and reviewer independently
deny all new IP sockets with the additive kernel filter.

The root-only broker bootstrap opens an empty 0600 write-only FD6 and immediately
drops IDs; the worker cannot open its path, the broker secret/raw launch files,
or the broker's /proc root/memory/environment/descriptor paths. The broker
reconstructs the exact reviewed synthetic A01 authority/request/bundle and
independently normalizes one synthetic response (no network). The existing
`write_handoff` writes only to FD6, never worker IPC. The broker remains in its no-network review process until a root-only completion
marker so the reviewer private PID namespace is proven while the broker is
still alive (not by potentially reused namespace inode after exit). The root
supervisor verifies exact response, request, normalized hashes and permit, strips the synthetic
credential reference, and supplies the independent reviewer **only** root-owned
0400 immutable plan/raw FDs 3/4 and its own private reviewer DSN/CA. The reviewer
cannot reopen raw paths and runs the existing exact scoped pure review. Positive
must match broker normalized digest; tampered raw fails closed. Both reviewer
runs HOLD, with no actual PG connection or receipt insert. No raw response or
credential may appear in logs.

The 40 exact source blob pins include prior canonical/OpenAI A01/A02/A13
artifacts, A02 late-source review, four-stage OpenAI RPC, A14/GM review
artifacts and the independent positive broker/reviewer process. This is an
inventory, not a runnable SQL ordering or proof that all overlays combine. The
fresh alternate OpenAI installer and its exact catalog/role activation gates
remain separate: never coinstall the original managed DeepSeek transport
profile; no production grant, provider, receipt, worker, database,
DNS or customer activation is authorized by this package.
