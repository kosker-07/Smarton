# A06 and A09 structured draft proposal — independent module, default off

Scope pinned to existing source 8a3fdf36f4f128643f4c2076b080c47797656eca,
w10-v1 reviewed A06 marketing-copywriting / T07 and A09 marketing-ai-seo / T10.
No edits to role_execution.py, role_artifact_output.py, v1, reviewed manifest,
candidate, or envelope. The separate module cannot dispatch, publish, approve,
store, train or bill. Existing actual provider and real source collection HOLD.

## Input and output

Use only the existing authorized RoleJob and OutputPolicy, and exact separately
reviewed immutable evidence bytes read through the current approved evidence
path. The source projections are bounded JSON
{"schema":"role-copy-geo-source-v1","kind":<exact role input kind>,"records":[...]}.
Their bytes must match the existing ArtifactInput digest and map one-for-one to
required evidence IDs. They are additional strict engineering requirements,
not a claim that current generic evidence already conforms. No untyped fallback.

A06 uses explicit reviewed copy-ready text fragments (headline/body) from product
facts, reviewed offer text, one adult audience and exact campaign locale. The
model selects record IDs only; the server resolves exact fragments and source
digests. Output remains a composite draft and *not* a statement that its
combination or claims are independently approved. No language transformation or
free-text copy generation is inferred. A missing approved offer/fragment,
incompatible locale or no distinct headline/body pair blocks before a model
request. The approved input producer/rights policy remains responsible for the
accuracy and approved use of those fragments.

A09 uses an exact dated public page excerpt, exact authorized dated answer-engine
sample and approved brand fact. The model selects their IDs plus a bounded
review suggestion. The server derives only one citation-state for the selected
page in that sample; incomplete citations yield CITATION_UNKNOWN unless the
page was present. Unknown citation IDs are never echoed. Same locale and
page-capture date no later than sampled answer are mandatory; no ranking,
visibility, causal, external citation or universal absence claims. The source
collector is responsible for provenance, trustworthy timestamps/completeness,
rights and privacy; this normalizer cannot independently verify external facts
or collection freshness. No actual provider, collection or customer data tested.

## Suggested non-applied integration

1. Keep this module under internal/skills/role_copy_geo_output.py. Do not activate
   by extending the existing global flag to every role. A new explicit default-off
   reviewed policy_version role-copy-geo-v2 (only A06/A09) must be allowed only
   by trusted server configuration/current authority, with mutual exclusion
   against existing v1, GM and role-artifact v2 branches. No client option.
2. In RoleExecutionCoordinator._prepare, after existing exact ApprovedEvidence
   tenant/digest/model_input_authorized/provider/scope-grant checks, construct
   payloads={record.artifact_id:record.content for record in inputs}. Call
   role_copy_geo_schema(policy,payloads) only for the explicit new variant.
   This happens before durable claim. Existing authority + exact input hashes
   + exact schema request digest remain intact.
3. In the existing completion path after real nonzero usage and current authority
   checks, call normalize_role_copy_geo(raw,policy,payloads,route=authority.route,
   usage=usage), using the exact request.evidence captured in _prepare, not a
   fresh unbound result. Continue unchanged precommit, atomic finish and
   REVIEW_PENDING; no completed copy artifact handed to another agent before
   exact independent A15 review. Keep A03 optional-media review guard intact.
4. Source projection producers must be independently specified and reviewed, with
   exact artifact type, input source version/rights/retention, proper private
   storage, source-approved copy readiness and provenance, before activating
   this policy. Presently deny unsupported generic bytes. Actual GPT quality and
   operational behavior, real source collection, canonical deployment, UI,
   durable handoff and T07/T10 full qualification not proved.

## Validation

Offline authored synthetic exact source bytes against actual reviewed loader,
OutputPolicy, role envelope, normalize_reply and existing old v1 path. Independent
held locale/text/sample fixtures are distinct from development fixtures. No
external call, actual GPT inference or training. Missing/altered/untyped source,
invented claim/price/URL/rank, wrong role action, wrong locale/slot, invalid dates,
incomplete citations, unavailable coherent candidates, and missing reply
evidence all deny. Existing v1 remains functional for both roles and existing
role-artifact-v2 still denies both until integrated.

Example command against the exact materialized base:
PYTHONPATH=<proposal_root>:<exact_base> python -B <proposal_root>/tests/skills/test_role_copy_geo_output.py

