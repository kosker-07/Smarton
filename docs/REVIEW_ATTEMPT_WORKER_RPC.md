# Separate A14 attempt worker RPC (review-only, no provider send)

The executable `python -m internal.runtime.attempt_worker_rpc` is a narrow
post-lease alternative to putting the canonical `role_attempt_runtime` database
password inside a worker. It exits 78/HOLD on every outcome. The original
worker process and normal execution path remain unchanged and disabled by
the prior review gates.

## Exact scope and startup

A trusted independent local supervisor supplies root-owned immutable read-only
plan descriptor 3 and one connected Linux AF_UNIX/SOCK_SEQPACKET descriptor 4
to the nonroot broker. The worker receives only the read-only plan and its
separate connected socket. The plan contains no DSN, key, raw evidence or
provider bytes. It binds the exact A14 DeepSeek stage key (tenant, subject, job,
worker actor, canonical lease generation), current authority digest, preapproved
request digest, immutable RoleJob metadata, expiry (maximum 120 seconds), and
both distinct UID/GID/PID/start-time principals. It also pins the exact three
reviewed SQL function bodies from independent source review. Do not establish a
pin by blindly trusting a live catalog; the disposable fixture selects hashes
from its newly installed exact checked migration source for testing only.

The executable admits only explicitly enabled `authorized_a14_attempt_metadata`
mode with no ambient provider/DB overrides; root UID is rejected. The fixed
broker-only mount contains just the root-owned role_attempt_runtime DSN
(0400/0440) and public database CA, no provider/vault/decryption secret. The
worker must never receive this mount or inherit its credential. Actual kernel
peer credentials, process start time, all real/effective/saved/fs UIDs and GIDs
and empty supplementary groups are checked for each operation. The protocol is
canonical bounded JSON over one connected seqpacket socket: no caller-selected
SQL, DSN, model, role, tenant, job, epoch, path, output, usage, or credential.
Each packet matches the fixed plan digest, request digest, exact ordered
sequence and one of three operations. Multiple connections, an independently
provisioned supervisor, destination-limited worker network and real production
identity are not open through this review-only module.

The first strict fixture caught a real prior gap: canonical 012 current
returned base metadata after owner manifest revocation, even though the
existing managed stage claim trigger correctly refused. The separate
`attempt_worker_rpc_current_fence.proposal.sql` preserves the exact original
signature/ACL/owner and replaces only that reviewed function body to invoke
the already private current A14 DeepSeek source/manifest check. The current
function stays the existing SECURITY DEFINER; the private function remains
ungranted to role_attempt_runtime. Other roles keep their exact previous
path (and the existing A14 current guard's unmapped legacy rule is unchanged).
No new grants, new table or raw reader. The executable has fixed reviewed
hashes for this successor and its four private helper functions, so the old
base-only current cannot be selected by a plan. Claim and finish still require
independent exact reviewed SQL pins; no adoption or production migration is
authorized. Reverting this guarded function would reopen the current gap,
so do not perform an automatic rollback to the old body.

The gateway uses the existing RoleAttemptRepository current/claim/finish
contracts, but only three fixed SQL strings can execute. Each transaction
requires the original authenticated role, exact database, verified TLS,
no temp/create/membership escalation, zero parameter logging, exact function
owner/search path/definer/volatility/body/ACL and tenant/actor bindings.
Current must match the exact A14 reviewed authority and the canonical approved
RoleJob digest, request and lease. Canonical claim still requires a prior
independently verified PRECLAIM audit and exact current SQL approval; the RPC
cannot manufacture it or change consent. Finish is **only UNKNOWN_EXTERNAL**
using the actual server-held claim with no output, raw hash, usage or receipt.
That intentionally retains the hold and prevents a second claim. On invalid
frame, peer loss, changed authority, expiry or unconfirmed commit, close the
session and never retry. Neither an output-bearing finish nor a NOT_SENT
attestation is accepted; there is no provider transport, dispatch, consume,
PRESEND, audit endpoint, new permission, or credential resolver.

## Scope of actual fixture

Opt-in `MANIFEST_ATTEMPT_WORKER_RPC_ONLY=yes` runs after the independent
synthetic manifest, exact A14 canonical hold, actual lease claim and audited
PRECLAIM in disposable PG16. It uses real verify-full TLS, independent clean
EXEC worker and broker with actual distinct kernel identities. The worker
cannot read the broker DSN, has no inherited credential or IP socket, and
its fixture seccomp policy rejects IP socket creation. It verifies real
manifest revoke before current, malformed request/sequence/PRESEND denial,
wrong source hash/lease generation/peer denial, actual one canonical attempt
claim then conservative terminal, no output, no provider-presend/dispatch
rows, exact retained UNKNOWN_EXTERNAL hold, and no second terminal replay.
The fixture's isolated temporary logging settings and revoked synthetic scope
are restored only as part of testing; no real service or keys are contacted.

## Remaining actual delivery gaps

This is not an authorized GM/A14 execution composition or a full worker refactor.
The independent managed provider broker still needs a safe canonical consume
and presend authority; the original worker startup still mounts the old
canonical DSN and vault access. It must be changed to an independently
provisioned exclusive broker LOGIN, narrow preapproved **lease claim** and
trusted audit path, fresh source/custody proof, durable real provider send and
usage/output-bearing terminal controls, plus verified worker egress and key
separation. The real customer OpenAI route, real GA4, customer data, operator
provisioning and deployment remain HOLD. No real provider/customer calls,
model cost, production or publication are authorized here.
