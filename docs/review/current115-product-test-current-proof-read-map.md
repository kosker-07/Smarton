# Product-test transaction-time current proof — source-only review

Exact immutable archive 09208ea1/tree e5c37349. The current proof cannot be
obtained by impersonating runtime in the independent reviewer DB session.
The historical OpenAI A01 runtime function
`customer_strategy_manifest_a01_openai_runtime.proposal.sql` 0984564d...
checks session_user=role_attempt_runtime and then calls two more independent
role-bound helpers. `manifest_a01_openai_config` (12694b19...) checks actual
reviewed config, reviewer membership, revocation, trigger/lock, token/cost
bounds and active tenant key-reference/cap metadata. `a01_sources_current`
(terminal role_deepseek_v1 source 7b32ef7e..., existing body pin 62c2d393...) independently locks exactly both source receipts, validates
actual content digest, kind, consent/freshness and revocation. A root signed
witness or pre/post runtime probe cannot replace this in the reviewer
transaction. No SET ROLE/session authorization or GUC identity substitute.

The separate source compiler proposes private test-only clones of those
three exact bodies with explicit protected product-test scope guard,
retaining all semantic predicates, exact source/config/recovery/manifest
locks, original historical function/trigger pin checks and no generic
query. It narrows non-prepared fallback to false, removes old runtime scope
GUC assignments, and uses the same actual locked row-context query to
compare every canonical observed field against immutable approved test
intent, including actual policy/limit versions. Raw evidence/ref/config
content never returned; only boolean. The proof gate itself is hard FALSE.

## Required scoped permission review (not an installed policy)

No direct table grants to reviewer, no broad owner or BYPASSRLS role, no
historical role/function changes, no production policy changes. Existing
forced RLS does not let reviewer service see these canonical rows under
snapshot_owner. A separately reviewed disposable-only policy variant, if
accepted, must permit only SELECT and where required row locks under
snapshot_owner with session_user exactly customer_strategy_metadata_review_service,
proof_enabled true, independently protected active root test scope and exact
current request. All policies refer to immutable protected scope, never
client custom GUC. The private fixed verifier only executes inside the
reviewer's current transaction; no direct EXECUTE grant for helper/query.
Test proof gate remains FALSE in this source.

Minimum proposed read/lock map (actual table names from exact archived
runtime/config/source helpers and previously measured canonical witness):

| Existing row source | Scope bound to protected intent | Needed access |
| --- | --- | --- |
| customer_strategy_request, customer_strategy_run, customer_strategy_manifest | tenant,subject,request | SELECT + exact row lock for current witness |
| customer_strategy_run_job | tenant,subject,request, five exact deterministic stage keys | SELECT |
| queue_job | tenant,subject, exact deterministic five stage keys under request | SELECT + row lock (all five, canonical stage-state predicate) |
| customer_strategy_manifest_a01_prepared | tenant,subject,request,A01 job | SELECT + row lock |
| customer_strategy_manifest_gate_binding | tenant,subject,request, gate login exact | SELECT |
| customer_strategy_manifest_used | tenant,subject,request,A01 stage | SELECT |
| customer_strategy_manifest_revoked | tenant,subject,request | SELECT (including revocation if present) |
| customer_strategy_principal | tenant and exact POLICY owner/START operator actor | SELECT + row lock |
| membership | tenant, exact customer/worker/owner/operator/config reviewer actor + required role | SELECT + row lock |
| customer_strategy_run_policy, customer_strategy_limit | tenant and approved version or newer (newer must be visible to deny stale policy) | SELECT |
| queue_grant | tenant,subject | SELECT + row lock |
| role_attempt, role_attempt_grant | tenant,subject,A01 job,generation, actual worker | SELECT + row lock |
| production_provider_approval | tenant,subject,A01 job,generation | SELECT + row lock |
| manifest_launch_approval, manifest_launch_observed | tenant,subject,A01 job, exact request/attempt as appropriate | SELECT + row lock |
| manifest_launch_revoked | tenant,subject,A01 job | SELECT including revocation |
| managed_openai_a01_review_binding | tenant,subject,request,A01 job, configuration and actual reviewer | SELECT + row lock |
| managed_openai_review_configuration, managed_openai_review_config_revoked | tenant, exact configuration SHA (revocation visible) and reviewed actor where applicable | SELECT; canonical config advisory lock retained |
| customer_api_vault | tenant and exact reference/generation from the signed manifest (no raw ref or cipher output) | SELECT metadata existence + row lock (only synthetic key-reference row in disposable test) |
| a01_hold_approval, a01_hold_binding | tenant,subject,A01 job,generation,reservation, worker as applicable | SELECT + row lock |
| reservation, outbox | tenant,reservation key | SELECT + row lock, canonical reservation advisory lock retained |
| a01_public_approval | tenant,subject,A01 job,generation, worker | SELECT |
| a01_public_snapshot, a01_public_revocation | tenant,subject, exact two receipt IDs joined to approved source rows (revocation visible) | SELECT; canonical source-receipt advisory locks retained; only digest/consent comparison, no content output |
| manifest_broker_binding, production_dispatch, production_usage_receipt | tenant,subject,A01 job | SELECT to deny any row present |

The existing `recovery_is_open()` actual SECURITY DEFINER row-lock helper
(archive 011_recovery_quarantine_up.sql 897d2ec3...) is retained, no new
global recovery policy. Existing source/content/config lock order retained
in exact cloned source, test wrapper locks tenant then metadata with
NOWAIT shared/appropriate current row locks. Lock-only RLS UPDATE policies,
if necessary for FOR SHARE, must use existing pattern WITH CHECK(false);
no DML permission or actual writes on canonical tables. Exact catalog
policy/role/body/ACL/trigger inventory must be measured before any test
activation; if existing guard pins would reject added policy, HOLD rather
than repinning or weakening them. Probe actual role-specific visibility
and wrong role/tenant/request/actor/generation/expired/revoked cases,
current source/hold/config changes and row-lock races before positive.
No false absence-based authorization while RLS hides revocation rows.

Actual test overlay must be independently reviewed under the distinct
product-test root protected approval, exact isolated scratch and lease,
no normal product identity or grant. Snapshot historical catalog before,
compare after applying only separately accepted test policies and prove
unchanged historical function bodies/ACL/triggers/roles, finally revoke
test scope, retire exact service ACL/role, remove only temporary test
policies and verify historical RLS/catalog equality, destroy scratch even
on failure. No provider/epoch/enrollment/transport or prior reviewer
fixture receipt. This document does not create policies.

Terminal archive correction: the original 030 source was replaced by 035 and then role_deepseek_v1. The terminal source body matches the already-existing immutable OpenAI runtime pin 62c2d3931f2a971bc0c9d0e932a78d0a6035dc70c990cba817172dc2a56169ee; the generated test clone retains the terminal dynamic held-model provider check via role_job_provider, never a hardcoded provider. Actual installed hash must equal that existing pin. No historical pin/body is changed.
