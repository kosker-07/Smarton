# OpenAI managed strategy metadata review candidate (25 Dec 2026)

**Scope: internal preparation, no dispatch authority.** The existing API-key vault
is already an encrypted customer/OpenAI vault. Metadata admission in
`customer_strategy_manifest_v1.proposal.sql` accepts OpenAI and checks
`customer_api_vault` generation, but this is not the OpenAI managed execution
route. The following remain HOLD:

- `customer_strategy_manifest_a13_derivation.proposal.sql` (blob 8416acd063d1886e88e06bea46b36b716661b4fe):
  source proof, stage/model, configuration, owner-cost ceiling, generation,
  provider grant insertion and holder trigger checks currently use DeepSeek.
- `customer_strategy_manifest_a13_runtime.proposal.sql` (blob 501ef1eccbaf6814e34ff5b5cdb576a8e67ca94a):
  current source proof and exact grant/config/approval verification pin DeepSeek.
- `customer_strategy_manifest_launch_observation.proposal.sql` (blob c3613eac1efed7c4e5bba2a66d908653cb47839d):
  launch approval schema and exact plan review pin DeepSeek for A01/A02/A13/A14;
  GM's current managed closure is separate.
- `provider_transport_broker_proposal.py` (blob e3d2cccf431f4dcf8c930783d741d12bcc988157)
  and `provider_broker_process_proposal.py` (blob 17a144a950973fb39fee068fe8d2377d35513d9e):
  launch, credential reference shape, permit and actual canonical adapter use
  DeepSeek. No OpenAI live send authority is granted.

The additive `internal/runtime/openai_managed_preflight.py` checks independent
metadata against the real existing OpenAI Responses body and exact broker request
shape. It binds owner decision, tenant/subject/job/actor/lease, source commitment
and ordered evidence, active enrolled vault generation, versioned reviewed
tokenizer and pricing configuration, exact approved maximum input plus output
context, and bounded worst-case cost against a current HELD reservation and
combined-owner/tenant monthly allocation. Monetary metadata use integer cents
and micro-USD, without inventing a model/price or reading any raw credentials.

It produces a review-only immutable result whose dispatch flag is always
false; no provider/client/database calls, executable/credential resolver,
grant issuance, consume, launch, legacy-worker bypass, settlement or retries.
It does not certify metadata provenance, replace database locks, or sign off
actual customer access. The existing opaque OpenAI configuration hash is not
automatically adopted by the new versioned configuration commitment.

Next durable implementation: separately authorize and persist the immutable
OpenAI configuration/price/tokenizer/source and per-stage exact plan; tie
OpenAI managed A01/A02/A13/A14 + GM to their own independent source/hold,
generation/expiry/revocation and launch review with least privilege; preserve
canonical managed transport-deny until a broker-*exclusive* canonical one-shot
consume and a post-TLS one-shot presend with durable unknown/final state are
proven, including concurrent replay, failed/unclear commits and key rotation.
Run actual PG16 + broker local TLS and then independently authorized provider
acceptance. A successful pure metadata test is NOT completion/live release.

Candidate base 5049c4d865c4b1f3e9796d9252825794447ff42c. No production changes.
