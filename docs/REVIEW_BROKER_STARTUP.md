# Independent managed broker startup — review successor

Source-only successor to the post-freeze review branch. The product entry point is
`python -m internal.runtime.provider_broker_startup`, under a trusted independent
local supervisor. It is disabled unless explicitly configured for
`authorized_metadata_preflight` and **always exits 78/HOLD**, including after
successful metadata verification. It accepts neither caller-selected paths,
providers, nor model credentials, and is not a production execution entry point.

- The supervisor must pass root-owned immutable binding FD 3, a connected Unix
  seqpacket socket FD 4, and root-owned immutable plan FD 5. Both actual kernel
  peer and local process UID/PID/start-time are checked against the exact binding.
  The plan contains only database name, exact binding SHA, plan SHA and fixed
  metadata-startup purpose. No credential can be supplied by the worker.
- Fixed /run/secrets inventory comprises ONLY the root-owned dedicated
  broker-role DSN (mode 0400/0440) and database CA, no worker, provider, decryption,
  or original canonical runtime credential. Verify-full TLS and ordinary distinct
  DB LOGIN, exact function/raw ACL, zero parameter logging, no ambient provider/
  PostgreSQL settings and exact six broker SQL bodies/grants required.
- The actual dedicated metadata SQL entry `attest_broker_launch` matches exact
  bound tenant/subject/job/epoch, actual immutable independent launch approval
  digest (same canonical JSON serialization as request), plan/request/payload
  digests, approved expiry, existing matching presend observation, active broker
  membership, recovery/quarantine/revocation/disable/replay fences. It takes
  the existing launch+broker lock and a current membership lock; reports only
  a boolean; no request, consume, secret, grant, record or provider call.
  Prior request/unknown APIs remain metadata-only; the private consume ACL is
  unchanged and the startup pins reject any grant to another runtime.
- Attestation ends on transaction commit and does **not** prove current stage/
  source/hold/key-generation verification or authorize a later send. The startup
  returns HOLD instead of creating a request that cannot safely be consumed.
  No additional table/recovery topology is introduced; modified proposal down
  drops the additional function and retains the existing populated-history refusal.

## Remaining blockers

The worker still needs the original canonical `role_attempt_runtime` for
claim/current/finish and the existing canonical dispatch checks explicitly depend
on its authenticated session identity. Giving that login the private consume
grant (or using SET ROLE/GUC/ordinary callback) would violate the broker-exclusive
authority boundary. Before any actual product broker execution, implement and
independently verify a separate broker-only canonical transaction role/gateway,
new exact grant/current-source/hold/revocation/TLS finalization checks, then hand
off worker composition without vault/decrypt access or provider egress, preserving
actual DB access and one-shot terminal UNKNOWN. Production provider permissions,
customer data, GA4, exact GPT route, authorization and release remain HOLD. This
development-only managed DeepSeek stage metadata is not the required customer
OpenAI route and cannot substitute for it. No new provider calls, customer
credentials, live deployments or spending.

The optional disposable A14 fixture `MANIFEST_BROKER_STARTUP_ONLY=yes` exercises
the new SQL entry and actual dedicated broker executable on a real distinct-UID
kernel IPC connection and verify-full TLS PostgreSQL, with worker DSN access denied.
It is a scoped test of metadata startup, not real customer execution.
