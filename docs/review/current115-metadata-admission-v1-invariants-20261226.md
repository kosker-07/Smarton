# Current115 new scoped metadata review and allocator proposal

Review-only source. This is not a legacy broker binding, provider permission,
credential release, send, live deployment, or completed product activation.

## Capability boundary

The existing native A01 launch-only receipt remains the genuine canonical
parent: `6355bcba7b6eaba732185c0d852131b31d081bb7`,
[260 grouped actual checks](https://github.com/kosker-07/Smarton/actions/runs/51878359647/job/160391608492).
It proved the actual independent signed owner manifest, A01 hold/current
generation/lease, launch approval and durable PRESEND/observed request;
there was no broker binding or actual broker epoch. That lease and scratch
are destroyed and may not be replayed.

The new schema is separate from the historical singleton A01 broker relation.
It contains a one-shot independent identity-review challenge, independently
recorded reviewer decision, immutable scoped metadata enrollment and
append-only revocation. The original owner-decision schema remains partial
owner consent only. Owner revocation is independent of admission enablement.
All new functions and objects are owner-only; no new login/role or grant.
The default gate is a literal false, not a user-controlled GUC or flag.
Do not replace it with an unconditional true for activation.

### Application authority

1. Existing authenticated POLICY owner decides an exact metadata intent under
   the original manifest and current mapped A01 queue; this is partial
   consent, not launch/identity/current runtime/transport permission.
2. Existing independent START operator can open a bounded one-shot review
   challenge against that immutable owner intent. The exact intent is
   committed from its canonical text and checked against the closed field
   shape; no arbitrary extra fields or caller epoch.
3. A distinct future dedicated trusted metadata identity service uses the
   existing RS256/OIDC signature, issuer/audience, nonce, MFA, freshness and
   server-owned local subject binding verification. Metadata audience is
   distinct. The proposed metadata reviewer must be exactly the independently
   mapped identity, distinct from customer, owner, operator, worker, launch
   reviewer and broker. The trusted reviewer UI must display the exact stored nonsecret intent and persist an explicit APPROVE_METADATA_ONLY action bound to that scope/nonce/policy and bounded expiry. Authentication or login alone never approves; the action receipt has its own exact commitment and trusted actor/UI provenance. The durable DB challenge is consumed atomically by
   unique challenge/request decision; the trusted service commits only after
   verified success, rolls back on failure. The SQL role/session is a separate
   explicitly scoped trusted principal, not a caller-held identity digest.
   There is no actual metadata reviewer role, issuer audience, independent
   production binding, service deployment, explicit trusted UI action/state proof or durable trusted callback proof
   yet. The source adapter's synthetic recorder is not that proof.
4. The original actual `role_attempt_runtime` session independently
   revalidates the exact existing owner-only current A01 guard, transport
   identity classification (not a send), approved launch plan and durable
   observed PRESEND request, current held reservation, exact owner and
   independent review plus expiry/revoke. It can then allocate an epoch via
   the **new** database identity-backed metadata row, not caller input.
   The epoch is authoritative only as a committed metadata row; rollback
   may leave a sequence gap and must never be interpreted as a binding.
   No old singleton binding, broker request/challenge, consume, wire,
   provider, credential or dispatch operation is called.
5. Actual POLICY owner may append revocation irrespective of admission enable.
   Shared existing tenant policy lock and distinct metadata request lock
   serialize the future authorized enrollment/review/revocation. No original
   lease renewal, rewrite/reuse of old slot, or authorization after expiry.

## Proposed nonsecret commitment recipes

The future current, locked actual reader must reconstruct these from durable
canonical metadata; a test fixture cannot invent them. Hash UTF-8 PostgreSQL
`jsonb_build_array(... )::text` using SHA-256, in the following exact order:

* `smarton-a01-metadata-hold-v1`, tenant, subject, mapped job, generation,
  hold reservation ID, hold amount, hold period start, hold authority SHA,
  hold job SHA, hold config SHA, hold grant expiry, hold reservation expiry,
  hold lease until, reservation kind, amount, currency, period start,
  outbox state. Existing current guard independently verifies actual hold
  binding, budget lock/state, provider configuration and source authority.
* `smarton-a01-metadata-ref-v1`, existing provider metadata label, nonsecret
  credential reference metadata, generation, configuration SHA. Only the
  commitment is compared/stored; no key/ciphertext is fetched, returned,
  logged or needed.
* Identity proof commitment uses the exact domain-separated delimited
  tenant, independent verified reviewer actor, intent digest, nonce digest,
  approved identity-policy digest, and explicit action commitment. The latter is the domain-separated approved choice, tenant/actor/intent/nonce/policy and original bounded action expiry. The trusted service's actual explicit UI action, verified signature and caller role are indispensable; this digest alone is not
  authentication.

## Independent review and remaining proof

No positive records or epochs may be created until independent source,
actual identity-policy/service, scope/role and activation review. A new fresh
synthetic native request with distinct metadata-only operator approval must
bind the exact actual immutable manifest/launch/request, actual profile
cluster/plan/journal, private scratch image/volume/network/readonly approval
mount and source custody. Existing launch-only positive-purpose approvals
do not authorize it. The explicit server-owned independent metadata issuer
audience, current signed identity mapping and durable review callback must be
established (not synthetic actor assignment or direct fixture row insertion).
New narrowly scoped process grants, if approved, cannot alter any historical
grants, role boundaries, RLS, body pins, or GM hard stops.

Default-off actual PG negative tests only can prove installation, owner-only
ACL/forced RLS/one-shot constraints, no epoch allocation on denied/repeated/
rolled-back calls, independent old catalog equality, and pure intent shape.
They cannot prove an actual reviewer decision, current successful enrollment,
positive replay/concurrency semantics or actual epoch. Those need genuinely
authorized same-catalog operations and actual cleanup with no provider.

This new scoped state avoids inserting the historical singleton broker binding.
It does not make the historical signed broker process compatible or make
normal multi-tenant product live. Existing POLICY/START and launch reviewer
principal provisioning still has singleton limitations; production role and
per-tenant identity onboarding, a separate approved metadata consumer, and
later independent wire/custody acceptance remain explicit separate gates.
