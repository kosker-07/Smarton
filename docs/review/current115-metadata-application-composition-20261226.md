# Metadata reviewer UI/repository and runtime allocation entrypoint — dormant source

This extends independently reviewed default-off metadata model
`e8aa298f0fe368b357b55380ea5458952ddba36d` (150/150 actual PG16
negative checks, 5/5 isolated synthetic identity/action checks). No positive
activation or claim of a real reviewer, action, enrollment, epoch, credential
or provider. Existing legacy broker singleton and GM fences stay untouched.

## Trusted application composition

* Review service uses a protected server-owned connection factory with
  verify-full mTLS, exact dedicated reviewer service role/session, exact
  expected private database IP and role DN/client issuer DN, exact database,
  no elevated role/membership, and disabled parameter logging. The repository
  is disabled by default; a caller cannot authorize it via request fields.
  The future actual protected process and independent identity policy are
  prerequisites and not installed here.
* Trusted UI reads only stored exact nonsecret intent through the dedicated
  new read-only challenge RPC. Recompute the closed pure canonical intent
  and compare its commitment to the stored intent sha and exact actor scope.
  An authenticated independent reviewer sees this scope, metadata-only
  explicit APPROVE or DENY, and no send/legacy binding permission. The
  server generates one-shot state and CSRF tokens and persists only digests.
  Server-side verified reviewer identity must match the stored independent
  actor; exact state, CSRF, scope, expiry and explicit action are checked.
  A durable state/action store must atomically consume state and persist the
  exact action or denial. No browser-supplied action digest or login-only
  approval. No built-in memory fallback; unit tests intentionally inject
  a mock store (not durable evidence).
* The trusted review repository loads the exact previously persisted action,
  never accepts an action or reviewer actor supplied by the HTTP caller.
  Existing OIDC verifier validates actual signature, dedicated audience,
  MFA, nonce, freshness and server-owned actor mapping in the step-up flow.
  The durable SQL review decision is staged within this same transaction.
  Commit only after complete successful verification and exact single
  approval result; otherwise rollback. Commit ambiguity is HOLD, not
  success or automatic retry. No raw identity token retained/logged.
  A real trusted action-state store, protected reviewer UI/state/PKCE
  callback, service policy with dedicated actual issuer audience/mapping,
  and service deployment/role are **not** implemented or activated here.
* Runtime metadata entrypoint is an additive fixed-operation subclass of the
  **existing** exact scoped RoleAttemptRepository, not a generic SQL route.
  Default disabled. It requires actual existing current A01 Authority,
  original exact mapped native request and committed review receipt, and
  the new SQL operation independently revalidates original current guard
  and durable owner/reviewer/launch/hold scope. Exact mTLS connection
  identity is rechecked in the fixed new SQL call. No caller epoch. Return
  new metadata-only epoch only after the original transaction commits;
  no execution, legacy binding or transport authorization. Ambiguous commit
  remains HOLD, no automatic retry. A synthetic caller receipt is never
  sufficient because the canonical DB review is an independent prerequisite.
* Future actual same-catalog allocation fixture has empty reviewed source
  pins and a deliberate protected activation HOLD. It cannot currently run.
  A separately reviewed fresh native scope and genuine trusted reviewer
  action are mandatory; actual DB readback of review and current canonical
  authority before allocation, exact committed metadata row readback after,
  and no second row or old binding/send on replay. The outer reviewed
  fixture owns actual role retirement and scratch cleanup, no claims from
  planned cleanup alone.

## Intent typing

SQL and Python require exact string scalar types for request key, mapped job,
attempt ID and cluster identifier; a JSON number that happens to have the
right digits cannot substitute. Time/credential-generation values use
the same bounded positive integer shape. Targeted synthetic PostgreSQL
parser-only fixture extracts the exact SQL parser and exact existing
deterministic stage-key helper in a new network-none disposable PG16 with
no canonical table, data, role, enrollment or provider. It does not rerun
or claim the actual full corrected115 catalog.

Remaining positive gates: actual independently approved service/UI durable
action store and dedicated reviewer policy/session, actual fresh native and
metadata-only protected scope, current real owner and operator decisions,
complete independent review, actual current/revoke/expiry/replay/concurrent
and cleanup, exact proof no credential/transport permission. The legacy
broker singleton and normal multi-tenant principal onboarding remain HOLD;
metadata-only success does not make a provider or customer release live.
