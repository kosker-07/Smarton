# W09 — read-only aggregate tool broker

**Scope:** P17 W09 foundation contract, T17/T18/T35. Based on #15 exact
92f6b8492c8b12e33b2d7583621b9bfaff2a89ea. This is the product server's
repository-backed authorization and response boundary. Existing mock_metrics
fixture and its test harness remain unchanged; no provider SDK, credentials,
network calls, ad mutation, spending, customer data, or external deployment.

At the trusted server composition root, instantiate `ReadBroker` using a
`GrantRepository` and explicitly reviewed `ReviewedAdapter` instances.
Only an exact verified `internal.contracts.service.Context` with MFA may
invoke `handle`; never build it from user, model, skill, or provider text.
Registry is closed to the five P09 aggregate sources and exact metrics. Empty
registry defaults to blocked; no automatic registration or arbitrary tool
execution. Existing fixture counts/clock are not used. Exact request:
`action=read_authorized_aggregate, source, account, metric`; no free-form
queries, tenant, token, scope or grant fields accepted.

Grant repository contract: one authoritative fresh lookup of active membership
and matching tenant, subject, source, account, exact singleton scope,
expiration and monotonically increasing grant generation. Missing, malformed
or overbroad authorization denies. Adapter receives only verified tenant,
account and reviewed metric. It returns exact typed local aggregate record
with matching identity, UTC day/as-of, integer count limited to 0–(2^53−1) for lossless JSON/JavaScript; unknown/extra/raw
provider fields can't pass; zero is valid. Data older than 48 hours or reporting
day older than two calendar days relative to provider observed time blocks.
No account, subject, tenant or raw provider text is returned.

A second fresh authorization after reading must match the original grant,
including generation and expiry. Revocation, regrant, membership loss or
expiry during read discards data; the final authoritative check is the
authorization linearization point, not an assertion that a subsequent
revocation can retract an already-returned response. Audit is mandatory for disclosure and must acknowledge persistence/acceptance
with the exact boolean True; absence, false/nonboolean result or exception
fails closed. Audit only receives a fixed decision code, no identities,
secrets, output or diagnostics. Failure of a repository, adapter or audit
returns no data; no automatic retries. Invalid or backwards service clock
observations within a request also fail closed.

The injected production repositories remain to be implemented/provisioned
and independently verified with database RLS, secure customer-managed grants,
IdP verification, expiry/revocation consistency, clock, permission and
timeouts. Repository callbacks are trusted, reviewed synchronous server code, not
sandboxed against malicious Python. The broker does not implement execution
timeouts or prove bounded callback runtime/network isolation. Each actual
adapter must enforce local read-only I/O and time bounds separately at the
composition and infrastructure boundary. No actual source integration, live grant, customer account,
real credential or browser endpoint is established by this candidate.
Provider-specific scope names and capabilities remain W16/W17/W19 work,
not claims of actual OAuth permissions. No new migrations or HTTP endpoints.

Local evidence: 18 deterministic tests cover all five field allowlists, exact
zero count, two fresh lookups, malformed/forged context, untrusted payload,
overbroad scope, account/tenant/source mismatch, expiry/revocation/generation
changes mid-read, wrong and sensitive output, staleness, missing registry,
mutation denial, sanitized adapter/audit outage, mandatory audit acknowledgment, JS-safe
integer, backward/exception clock, grant repository failures and
account/scope collisions; CI runs same tests and
existing offline regressions on exact candidate.
