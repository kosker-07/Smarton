# Persistent worker process

Separate executable `python -m internal.runtime.worker_launch` and
Dockerfile.worker, restricted non-root service, one configured tenant,
subject and verified worker actor per instance. The process loops while
running, checks readiness before and after bounded sweeps, claims only one
job for a bounded 60-second lease, then invokes the exact role coordinator
from trusted server composition. Acknowledged normalized content/receipt
must be independently verified before queue promotion to REVIEW_PENDING.
No self-review; independent A15 remains a distinct gate. On uncertainty,
missing evidence or closed prerequisites the process exits HOLD (78);
lease recovery treats expired running work as UNKNOWN_EXTERNAL and never
automatically retries an uncertain provider effect. No logs of job IDs,
private content, tokens or provider payloads.

The executable is **not yet a production-enabled worker**: canonical 012
is fixture-only and stores digests, not private output bytes/receipts.
Production composition is a fixed reviewed module worker_authority
(not arbitrary plugins or environment import). It must implement real
014 authorization, validated role/evidence and private content receipt
storage before any worker claims. Until installed, startup fails closed
even if the enable flag is set. Explicit infrastructure config references
SMARTON_WORKER_ENABLE=authorized, SMARTON_WORKER_TENANT,
SMARTON_WORKER_SUBJECT, SMARTON_WORKER_ACTOR and fixed files under
/run/secrets (smarton-queue-runtime-dsn, smarton-queue-reviewer-dsn,
smarton-role-attempt-dsn, smarton-provider-authorization); no secret is
read or supplied by this candidate. No live credentials or grants.

Actual disposable PG fixture uses the real worker loop, real queue and
012 durable attempt authority with deterministic injected test transport.
It proves disabled worker leaves job PLANNED, one bounded dispatch invokes
one attempt and persists digest, absent content receipt prohibits promotion,
expired lease goes UNKNOWN_EXTERNAL, no second transport. Independent
review/provider activation, real private content store and production
launch are not asserted.

## Restricted MVP strategy-insights production composition

The fixed production factory worker_authority.create_authorized_worker
now exists and binds one exact configured request key, reviewed A13
marketing-attribution role and skill, not GM. Draft attribution
evidence and explicitly unknowns only; no missing agent evidence is invented.

A root-owned non-writable secret plan binds tenant, subject, worker, job,
model, positive cap, independent pricing/rates, exact pre-counted payload
tokens, configuration, scope grant, expiration and three exact evidence
refs. SHA-256 pinned evidence bytes are root-owned private secret files.
The actual GA4 observation bytes must exactly equal the fresh restricted
lease-bound GA4StrategyReader projection (provider, quality, day, asOf,
sessions, receiptSha). Only independently persisted actual GA4 observations
are admitted. The worker cannot mint a receipt or call GA4. All coordinator
reads and dispatch reverify it; no fixture fallback. 014 permit must
exactly match cap, tokens, rates, configuration and approved payload hash.
Blank cap, missing credentials, receipt or count always denies paid calls.

Production secret files under /run/secrets (no plaintext OpenAI key; only future 017 encrypted tenant vault resolution): root-owned 0440 with authorized
worker group, existing launcher refs plus smarton-production-usage-reviewer-dsn,
smarton-artifact-writer-dsn, smarton-ga4-strategy-reader-dsn,
smarton-evidence-<approved-id>. DSNs require exact
role/DB, TLS verify-full, distinct credentials, no PG* override. The plan
is smarton-provider-authorization. Missing final 014/015 module or file
denies startup. The worker never creates grants; absent grant after claim
cannot cause paid action and leaves conservative expiry.

Attach durable private volume /var/lib/smarton/private-drafts owned by
worker UID 65534, mode 0700, encrypted/backed up by operator. Normalized
content is stored only after authoritative 014 acknowledgment of
REVIEW_PENDING. Content key binds tenant/subject/job/worker/generation/hash.
No-replace link and file/directory fsync, exact 0600 bytes and verified DB
artifact receipt required before queue promotion. Ambiguity leaves a
private orphan/held attempt, never publication or autoaccept. Independent
A15 must review content. Actual integrated PG and adapter acceptance,
production identity/credentials, real GA4 receipt, exact approved payload
count and positive owner cap still required. No live request/deploy here.

Delivery mode must be customer_api_key with exact 017 encrypted tenant vault, currently HOLD; no local plaintext OpenAI key, developer API fallback, SIWC attempt or model call.
