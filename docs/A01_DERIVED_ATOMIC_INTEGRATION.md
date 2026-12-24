# Actual A01 source-bound hold to independent A15 review and A02 public projection

Candidate-only combined harness. Bases: 031 actual 922da37790bb69ee1c2e077d7f00299c206519f2
and 035 actual f6ce11ce008d1e40091db9185eb138acafe23ea2, on exact canonical 024/030
prerequisites. Applies 027 → 030 → 031 → 035 in a fresh disposable PG16 database.
No previous SQL/runtime proposal is changed or canonically adopted by this harness.

- The A01 path never calls the generic unbound reserve. It creates exact
  035 quote through existing production grant issuer, verifies wrong-scope
  denial and least-privilege hold executor, then concurrently invokes the
  actual atomic hold adapter. One reservation+binding, one replay.
- Actual 030 preapproved worker uses that exact hold and one synthetic-only
  provider callback. Exact quote/hold/grant/provider authority, model,
  scope, config and credential-reference metadata joined in the fixture;
  no credentials or raw content emitted.
- Original 031 independent content check + separate actual EVIDENCE and
  A15 PASS receipts, accepted queue and distinct public-only A02 projection.
  Explicit extra proof joins derived parent to both original source
  backlinks and the exact 035 reservation binding.
- Preserve all four previous 031 cases: original source revoke, independent
  derived consent revoke, expiry during a live A02 lease, and legacy
  ACCEPTED without independent proof denies projection.
- A02 uses a synthetic fixture-only budget reservation to satisfy the
  existing role grant FK and exercise its actual scoped read. It is never
  used for dispatch/credential resolution; no A02 model attempt/dispatch,
  no A02 A01-hold binding. A02 atomic hold and dispatch recheck remain
  separate development work, not asserted by this harness.

Local Python syntax/AST checks pass. Existing 031 and 035 individual
results are distinct from this combined workflow: hosted execution on
an exact combined commit is required before claiming it passed.
