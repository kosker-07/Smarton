# Current115 post-PRESEND admission — dormant migration proposal (HOLD)

This is deliberately NOT executable SQL, a migration, an authority or a grant.
Do not apply it. No current A01 capsule or separately authorized send exists.
The comparison-only Python metadata contract is not a database signature verifier.

## Exact observed existing seam

At base ca245e9894c37503d268d32723317114fa6f3027:
- Current bridge `tests/deploy/current115_product_test_owner_current_bridge.py`
  removes the legacy broker binding insert and requires zero binding,
  send-enable, dispatch and usage rows, with exact manifest/launch/attempt/job
  joins PRESEND, RUNNING and generation 1.
- Historical `tests/deploy/customer_strategy_signed_a01_measured_positive_review_ci.py`
  inserts binding as owner using values (broker login, tenant, subject, job,
  A01, broker actor, epoch 1) and verifies the immutable launch row including
  request, stage, reviewer, plan, request/payload/configuration hashes,
  credential reference/generation and expiry. The canonical A01 atomic hold
  produces reservation/outbox/budget rows joined by tenant/request key and by
  tenant/kind/period/currency respectively: amount 1, HELD, held 1, settled 0.
- Historical `tests/postgres/signed_a01_mtls_broker_actual_case.py` directly
  inserts send-enable as snapshot_owner with (tenant, subject, job, A01,
  epoch 1, canonical launch row digest, expiry) and temporarily alters roles
  and grants callbacks; those operations must never be reused here.
  The existing canonical broker consumes an existing binding/send-enable and
  continues through existing attestation, request, consumption and wire
  admission; do not change that behavior.

## Required minimal new transactional boundary

A future migration must be reviewed against all exact installed DDL, existing
RLS, catalog fingerprints, canonical predicates and role policy before it
can be authored, let alone applied. No present RPC establishes this boundary.

1. Define a protected append-only admission decision record and a distinct
   trusted independent signer/verifier boundary. Its unique decision digest
   and unique exact fixture attempt key must persist even after revocation;
   neither an RPC caller argument nor a mutable GUC, caller-created Python
   observation, raw public key supplied with signature, nor a claimed actor
   string can be treated as trusted provenance. Require a separately
   provisioned and reviewed fixed key/identity root and non-replay store.
   Verify the exact domain, canonical encoding and signature before recording
   the decision; alternatively accept only a protected record from an
   independently authenticated verifier whose write privilege is narrowly
   limited to this record. No such protected verifier role/table/RPC has
   been established here. Do not invent names or grant permissions.
2. Define one fixed, guarded canonical enrollment transaction that gets its
   identity from database-authenticated session/role and its decision from
   the protected verified record. It must not accept free-form targets,
   principals, stage/provider/model, epoch, authority flags or expiration.
   Require the same exact independent final scope, new distinct signer and
   full actor history, current host/scratch identity and immutable A01
   PRESEND identity, including real role material and current policy
   evidence. Only a newly reviewed explicit synthetic scope is eligible.
3. Lock and re-read the exact canonical manifest, approval, job, attempt,
   lease, reservation, outbox, budget and protected scope record using the
   existing canonical lock ordering; compare every current canonical
   eligibility/source/pricing/provider/configuration/credential predicate
   and its expiry, not just caller witness hashes. Check applicable cap and
   currency conversion, remaining held amount, no settled amount, immutable
   source and reviewed synthetic-only model policy. Enforce independent
   actor separation and original deadline without extending it. Check
   revocation, prior enrollment, broker request/dispatch/usage and
   consumed scope under the same locks, including tenant isolation.
4. Only after those checks, atomically consume this exact decision and
   create the one binding and one send-enable row using locked-state values.
   No upsert, retry, epoch advancement, scope widening, role alteration, grant,
   receipt, transport, provider operation or other mutation. Conflict/revoke/
   expiry must fail closed; no alternative path. Independently verify
   canonical callbacks still private/default-off and catalog exact before any
   separately scoped continuation.
5. Do not implement a SECURITY DEFINER owner shortcut. Select a narrowly
   reviewed function owner and exact table/column privileges only when the
   installed RLS and role layout demonstrate this can be safe; explicitly
   revoke PUBLIC execution, leave all application/runtime roles without
   EXECUTE, and retain the product's hard HOLD. Only a separately reviewed
   later scope may consider actual activation. Tests must cover owner and
   unrelated role denial, wrong actor and signature, malformed input,
   duplicate/non-current scope, expiry/lease/hold/revoke over concurrency,
   atomic rollback, no replay after retirement, and unchanged protected
   provider/transport/receipt paths.

## Why no executable SQL yet

The available observed legacy rows are enrollment data, not independently
verified authorization. Their known insert arities do not establish a
protected signed scope record, signer trust root, authorization verification
or persisted replay/retirement mechanism for this new exact scope. The
current capsule and externally verified new actor material are also absent.
Exact complete schema constraints, ACL/RLS and lock order for the proposed
new transaction have not been independently established. A SQL function that
validates caller-provided hashes and then inserts these rows as snapshot_owner
would therefore recreate the prohibited fixture shortcut. An inert SQL stub
would not resolve the missing authority and is not a migration solution.
Keep `enroll_one_post_presend` unconditionally HOLD.
