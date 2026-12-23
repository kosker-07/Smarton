# A07/A08 structured source-backed review contract — proposal only

Baseline exact role source `8a3fdf36f4f128643f4c2076b080c47797656eca`.
The existing `role_artifact_output.py` supports only A01/A02/A14. The existing
coordinator and v1 normalizer for A07/A08 remain unchanged; neither is wired to
this proposed output. Do not register or select `seo-aso-review-v1` in any
runtime/authority configuration until separately reviewed; the current
coordinator can fall through to generic v1 on unrecognized policy versions,
so a config label alone is not routing. No new policy authority is implied.

Implementation is one pure offline module. It binds exact existing reviewed
A07 SEO and A08 ASO skill/envelope digests, existing v1 output authorization
and input-role validation. It checks exact source bytes, source kinds,
locale, period, known/unknown flags, and integer measured counts. It creates
only typed observations and constrained review recommendations; caller/model
cannot inject an observed value, fabricate usage or publish. Required source
records must match proposed typed schema exactly; current input collectors
are NOT adapted or asserted to supply this proposal format.

- A07: metadata title/description, crawl/index status (explicit UNKNOWN if
  absent), optional measured impressions/clicks, integer half-up click rate
  in basis points. Missing or zero denominator remains UNKNOWN and requires
  requesting measurement. No claim about ranking or indexing without source.
- A08: localized Apple/Google title presence, required measured product views
  and installs in a single declared source window, integer half-up rate in
  basis points, exact product-facts source. Unknown/zero denominator requires
  requesting measurement. Metadata or experiment review codes require the
  corresponding source eligibility; no permission to edit or publish.
- Steps are reviewed draft categories only; no proof of an actual change,
  customer claim, model-generated recommendation, ranking, advertising spend
  or platform permission. No GETs, provider/GPT calls, SQL or external data.
- All measured observations are calculated in deterministic code from
  evaluator-controlled JSON bytes. The separate authored recommendation
  reply passes existing v1 role safeguards, exact code/evidence bindings,
  and cannot supply observations or arbitrary text claims. Output declares
  `execution_authorized: false`. No token usage fields are fabricated.

The proposed normalized source contract is deliberately narrow. Real source
adapters must independently establish metric definitions, same platform/funnel,
timestamps/currentness, denominator scope, locality, tenant/provenance,
permissions and correct distinct periods before mapping source bytes into it.
This parser checks exact bytes supplied on an existing trusted interface,
not persisted grants/real source collection or actual fact truth. Date order
is checked against the supplied snapshot; it does not imply real currentness.
`metadata_draft_permitted` only restricts draft recommendation codes and
never grants action authority. No runtime integration is performed.

## Tests

`PYTHONPATH=. python -B tests/skills/test_seo_aso_review_output.py` from
materialized exact source plus this module. **13/13 local unittest methods
PASS, zero FAIL/SKIP.** Cases cover exact 938/313 basis-point rates, unavailable
optional and zero denominator UNKNOWN, blocked permission/facts, source hash
tamper, missing/extra source, wrong provenance/locale/window/metric,
out-of-range values and bool-as-int rejection, wrong/missing/duplicate
recommendation sources, unauthorized platform change, injected observation,
usage and execution fields, and unchanged generic v1 behavior. Existing
independent 080 continues to deny unsupported v2 policy at real original
entry for all 12 roles; this new proposal does not enable it. No actual GPT
inference, real training, production, paid campaign or T01–T40 completion.

Before activating: independent source-schema and semantic review; actual
collector/role routing explicit allowlist and authority review; live GPT
qualification only with secure authorized credentials, cap and separate
independent held evaluator. Keep canonical restricted MVP source unchanged.
