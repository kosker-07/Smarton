# Review-only 033: exact A02 adult aggregate + owner market priorities

Canonical prerequisites: existing 018 role/provider/queue/recovery authority in
the exact canonical-024 A01 candidate 829a1f9b20567ade2d55ac05be92083d0eb92456;
separate proposal only. Reviewed contract `marketing-customer-research` w10-v1
SHA256 `afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0`,
envelope SHA256 `d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c`.
Actual envelope requires all three distinct inputs: `approved_market_priorities`
(OWNER_POLICY), `adult_audience_aggregate` (AUTHORIZED_AGGREGATE), and
`A01_public_competitor_profile` (AGENT_ARTIFACT). This proposal implements only
the first two intake boundaries. 031 independently supplies the A01 input.
Neither generic brand/goals, A13 data nor competitor artifact is relabeled.

## Typed content and consent

* Aggregate: one previously completed Monday–Monday UTC week, one non-sensitive
  adult learning/customer-information need category, adult-verified sample size
  40–1,000,000, need count with minimum cell **and complement** of 20 or explicit
  null + suppressed=true. No raw small count admitted by importer. Sample below
  40 entirely denied, no extrapolation. One immutable aggregate observation per
  tenant/week (including a different subject or category), to avoid repeated
  differencing slices. A valid suppressed receipt means no observed need count,
  not a zero or fabricated result. This narrow schema intentionally does not
  represent arbitrary market segments or re-identifiable dimensions.
* Importer and approver both explicitly attest actual lawful adult-only,
  privacy-minimized aggregate; upstream verification of lawful source, actual
  adult status and suppression remains a real customer prerequisite. These
  bounded checks cannot prove truth of customer attestations or formal
  differential privacy. No child/individual identifiers, free text, raw
  telemetry, demographic granularity, address, contact, IP or URL in payload.
* Owner market policy: one primary and optional distinct secondary broad market,
  adult-only strategic objective, allowed unpaid channel, explicit priority and
  effective timestamp. No paid channel, no ad spend cap or action authorization
  (budget authority continues separately). Bounded enum only, no instructions or
  free-form data. Distinct owner-market approver/importer and aggregate
  approver/importer cannot cross approve, import or revoke each other's receipt.
* All approvals bind exact tenant/subject/worker/job/generation, policy kind,
  reviewed role-job digest and exact normalized source SHA, model scope grant
  ID/generation, OpenAI consent and max 24h expiry. Imports are separate and
  immutable. Source freshness: aggregate completed week <=28 days old; owner
  policy <=30 days; no future evidence. All expiry and current consent checks
  repeated on read, exact RUNNING queue owner and lease generation/deadline,
  current queue grant, reviewed A02 primary GPT grant, production approval
  authority/model/token/cost ceiling and expiry. No preclaim raw read. Advisory
  receipt lock + shared role/provider/queue locks avoid stale read on committed
  revocation. Adapter checks actual catalog SQL pins, function owner/search path,
  exact ACL, forced RLS and normalized exact bytes. No source/approval metadata or
  payload is exposed through customer endpoint here.
* Content is immutable even on revoke, but denied for further use. Proposal has
  no canonical schema ledger change, operator adoption, external calls, model
  attempt, provider dispatch, real customer data, promotion or deployment. A02
  full 3-source worker, atomic reserve/recheck/dispatch, derived A01 revocation
  lineage, complete A02 independent acceptance and real customer authorization
  still required.

## Evidence

Seven actual local Python unit tests passed; disposable PG16 workflow
`ops/roky-a02-source-intake*` must run to prove actual SQL/RLS/source/queue
behavior. Harness fixtures are synthetic only. Uses actual PG queue and
restricted grant/approval operations, with deliberately incomplete A02 RoleJob
(digest includes exact imported inputs but does not invent a missing A01
reviewed artifact), synthetic operating hold for grant FK; no provider or
role-attempt execution. Tests cover independent approvals/imports/revocation,
minimum/complement cells, suppression bytes, whole-week anti-differencing,
signed scope, exact provenance, production consent, lease and generation,
expiration and concurrency, forbidden direct ACL operations.
