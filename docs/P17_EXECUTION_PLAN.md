# P17 — SMARTon detailed execution plan / 28-day engineering roadmap
2026-12-16 | PRE-AWARD / HOLD | Owner requested detailed work plan. No task activated, no issues opened, no automation, paid services, code or deployment. Day 1 is relative to verified K00 written kickoff + award/payment + actual access/approval readiness. Existing V1.6 CR-01–16, CR-10A, P04–P16 and WORK_PLAN.md prevail. Planning target, not delivery guarantee; 28-day engineering acceptance, 29–35 defect buffer, 36–45 handover, commercial estimate 40–45 calendar days conditional on scope/access/capacity.
## Organization
| ID | Role |
|---|---|
| D01 | Project manager / ChatGPT |
| D02 | Deputy technical lead |
| D03 | Independent controller |
| D04 | Backend data/auth |
| D05 | Backend connectors |
| D06 | Backend budget/evidence |
| D07 | Frontend design |
| D08 | Frontend workflows |
| D09 | AI orchestration |
| D10 | AI skills/connectors |
| D11 | DevOps/security |
| D12 | Test automation |
These are 12 development roles, not the 15 specialist marketing agents + GM. Model assignment within development is PM-controlled after actual capacity validation. Start with D01, D04 and D07; D02/D03 review. Add other workers only after successful pilot and CI. D01 assigns only named work, D02 technical review/approved green merge, D03 independent verification, no self-approval. All days relative to kickoff. Parallel tasks with satisfied dependencies may run concurrently; dependent tasks wait for actual evidence, not calendar. No forced merge or unverified milestone.
## Daily execution queue
| Task | Day | Owner | Prerequisites | Deliverable | Acceptance evidence / planned test IDs |
|---|---:|---|---|---|---|
| W01 | 1 | D01 | K00 | Confirm kickoff evidence, assign pilot D04/D07, freeze scope and private access checklist | Owner authorization and commercial/access readiness recorded without secrets; issue/branch plan; T26 |
| W02 | 1 | D04 | W01 | Pilot backend data/auth skeleton and tenant-bound API contract | Isolated PR, schema/auth unit evidence, no external connectivity; T18, T34 |
| W03 | 1 | D07 | W01 | Pilot English Liquid Glass shell from approved baseline | Isolated PR, before/after screenshots, keyboard/contrast check; T22 |
| W05 | 2 | D03 | W02, W03 | Independently assess pilot evidence, role/CI capacity and blockers | PASS/FAIL on exact PR heads before W04 merge; order clarified below |
| W04 | 2 | D02 | W02, W03, W05 | Review exact pilot heads and merge accepted green PRs only | Architecture review, merge receipts, base CI; D03 independent verdict |
| W06 | 3 | D11 | W04, W05 | CI, secret isolation, dependency/SBOM review and security controls | CI gates, pinned reviewed dependencies and secret scan; no live deployment; T17, T23, T32 |
| W07 | 3 | D04 | W04, W05 | Tenant-scoped PostgreSQL data model and migration design/implementation | Migration/revert tests, RLS and cross-tenant denial; T18, T34, T36 |
| W08 | 4 | D09 | W06, W07 | Durable job queue, DAG, lease fencing and idempotency | Fixture runner proves dependency ordering, restart and duplicate denial; T01, T33 |
| W09 | 4 | D05 | W06, W07 | Default-deny tool broker with read-only adapter contracts | Scope/tenant/field allowlists and negative tests; no real grants assumed; T17, T18, T35 |
| W10 | 5 | D10 | W08, W09 | Reviewed skill loader, manifest/hash allowlist and normalized model schemas | P05 cleared subset loaded into synthetic adapters; GPT normalized schema validated; T27, T32 |
| W11 | 5 | D06 | W07, W09 | Atomic operating/ad budget reservation and audit foundation | Zero-budget deny, concurrent reservation and unknown-charge tests; T20, T36 |
| W12 | 6 | D08 | W03, W07, W08 | Connect shell to job, strategy and connection-state mock APIs | TR/EN customer UI truthful measured/simulated/unknown states; tenant-safe requests; T22, T38 |
| W13 | 6 | D12 | W08, W09, W10, W11 | Run deterministic foundation regression and collect exact-head evidence | Observed vs expected, fixture versions, command outputs, failure log; T01, T17, T18, T20, T26, T32, T33, T36 |
| W14 | 7 | D03 | W06, W07, W10, W11, W12, W13 | G7 platform acceptance and measured capacity check | Independent gate: working controlled platform/pilot, base CI, dependency clearance for used subset |
| W15 | 8 | D10 | W14 | Adapt A01/A02/A06 and GM to approved knowledge/evidence store | Versioned fact/evidence contracts and synthetic strategy briefs; T02, T03, T07, T16, T34 |
| W16 | 8 | D05 | W14 | App Store Connect and Play Console read-only adapters | Mocks and authorized aggregate access where granted; missing access BLOCKED; T18, T35 |
| W17 | 9 | D05 | W16 | Apple Ads and GA4/Firebase aggregate read-only adapters | Property/group scope, freshness and metric mapping; no campaign writes; T18, T35 |
| W18 | 9 | D10 | W15 | A04/A05 creative workflow with brand-lock and provider-neutral quote/jobs | Synthetic asset pipeline, rights checks; actual media only in approved capped pilot; T05, T06, T30 |
| W19 | 10 | D05 | W17 | Instagram insights and isolated mock publisher; read-only research adapter | Authorized read-only evidence or BLOCKED; publishing remains mock/disabled; T04, T18, T29, T35 |
| W20 | 10 | D10 | W18 | Adapt A03/A07/A08/A09, five-language content and discovery workflow | Draft calendar, SEO/ASO/GEO outputs; no unauthorized write; T04, T08, T09, T10 |
| W21 | 11 | D10 | W20 | Adapt A10–A15, independent A15 review path, validate all role contracts | 15 specialist roles + GM, independent exact-artifact QA; no spend; T11, T12, T13, T14, T15, T16, T31 |
| W22 | 11 | D08 | W12, W18, W19 | Creative studio, competitor insights, agent status and connections screens | Approved design baseline, accessible states, scope/freshness labels; T22, T38 |
| W23 | 12 | D09 | W21, W11 | Prove GPT runtime with approved capped primary/fallback test routes | GPT primary and fallback/repair routes return validated outputs; measured usage; no customer session; fallback/repair fixtures; T24, T27, T28, T30, T33 |
| W24 | 13 | D12 | W16, W17, W19, W21, W22, W23 | Run specialist, language, brand, permissions and integration test batch | Record actual PASS/FAIL/BLOCKED per source and route; no fake live results; T02, T03, T04, T05, T06, T07, T08, T09, T10, T11, T12, T13, T16, T27, T29, T30, T31, T35 |
| W25 | 14 | D03 | W24 | G14 controlled operational pilot acceptance | All 16 role paths demonstrable in approved scope; independent evidence; inaccessible channels explicitly blocked |
| W26 | 15 | D06 | W25 | Aggregate marketing metric definitions and reconciliation pipeline | Matching period/currency, dedup, UNKNOWN handling; no accounting integration; T14, T19, T21 |
| W27 | 15 | D04 | W25 | Persist aggregate evidence, reports and experiment snapshots | Versioned schema, tenant isolation and source lineage tests; T21, T34 |
| W28 | 16 | D06 | W26, W27 | A13 eligibility gate and owner-approved spend workflow | No spend with missing evidence or approval; atomic limit and audit; T12, T14, T19, T20, T36 |
| W29 | 17 | D10 | W28 | A11/A12 proposals and GM experiment prioritization | Evidence-based Apple Ads and partnership drafts; no independent financial commitments; T12, T13, T19, T25 |
| W30 | 17 | D08 | W26, W27 | Executive reports, acquisition funnel, cost/budget and experiment views | Actual/simulated/unknown distinguished; definition/source/window visible; T15, T21, T38, T39 |
| W31 | 18 | D09 | W29, W30 | Close strategy-feedback loop, revise plan on changed competitor or metrics | Durable unattended replan with evidence and bounded action proposals; T27, T28, T33 |
| W32 | 19 | D05 | W28, W31 | Wire scoped authorized-action path and separate publication/ad approvals | Mock by default; controlled real organic only if separately granted; ad spend remains zero absent explicit cap; T20, T29, T31, T35 |
| W33 | 20 | D12 | W30, W31, W32 | Run reconciliation, budget, experiment and autonomous feedback acceptance | Negative tests, receipts, matching metric windows and independent review; T12, T14, T15, T19, T20, T21, T25, T28, T29, T31, T36 |
| W34 | 21 | D03 | W33 | G21 aggregate evidence and budget-control acceptance | A13/A14 verified marketing workflow; no payment/accounting access; owner cap enforced |
| W35 | 22 | D11 | W34 | Operational hardening, encrypted backups, alerts and restore rehearsal | Measured recovery evidence, fault and secret tests in isolated environment; T23, T24, T37 |
| W36 | 22 | D09 | W34 | Provider failure, circuit breaker, deadlines and bounded retry hardening | Reconcile ambiguous external actions; no duplicate side effects; T24, T27, T33 |
| W37 | 23 | D06 | W35, W36 | Measure actual approved pilot cost/throughput; enforce separate caps | Reconciled receipts, load/cost report versus P13 assumptions; T30, T36, T39 |
| W38 | 23 | D07 | W30, W34 | Final visual and accessibility regression against approved design | Desktop/mobile screenshots, keyboard/contrast, no invented metrics; T22, T38 |
| W39 | 24 | D08 | W35, W38 | Owner observation, exception and emergency controls; logged-out operation | Pause/resume, role/tenant deny, accurate reconnect state; T27, T31, T38 |
| W40 | 25 | D12 | W35, W36, W37, W39 | Full regression T01–T39, exact-head evidence and defect triage | All applicable critical cases PASS before release; BLOCKED is not PASS; T01, T02, T03, T04, T05, T06, T07, T08, T09, T10, T11, T12, T13, T14, T15, T16, T17, T18, T19, T20, T21, T22, T23, T24, T25, T26, T27, T28, T29, T30, T31, T32, T33, T34, T35, T36, T37, T38, T39 |
| W41 | 26 | D11 | W40 | Customer-owned identity/hosting and handover rehearsal | Rotate/revoke developer credentials in approved rehearsal, restore, no seller dependency; T23, T27, T37, T40 |
| W42 | 27 | D03 | W40, W41 | Independent final acceptance and outstanding-risk review | Full T01–T40 matrix with actual evidence and release blockers; T40 |
| W43 | 28 | D02 | W42 | G28 candidate release review and merge/CI closure | Exact accepted release SHA, base CI green, no production release without owner approval |
| W44 | 29 | D01 | W01 | Days 29–35 defect resolution and blocked integration follow-up, even if G28 fails | Prioritized defect orders, re-run affected tests and re-review failed gates; no scope expansion |
| W45 | 35 | D03 | W43, W44 | Internal readiness recheck and handover package sign-off | G28 PASS after any re-evaluation, defect review complete; remaining critical blockers explicit |
| W46 | 36 | D11 | W45 | Days 36–45 customer-owned deployment/handover subject to acceptance and owner release | Transfer agreed assets/credentials, independent operation, customer acceptance and approved release; T23, T37, T40 |
| W47 | 45 | D01 | W46 | Commercial closure target within days 40–45, or report delay | Signed acceptance, service inventory, outstanding exceptions and support terms |
## Weekly gates
| Gate | Required outcome | Stop condition |
|---|---|---|
| G7 / W14 | Platform pilot, scoped broker, durable jobs, shared loader, TR/EN customer UI and independent CI | Any failed critical foundation/security or capacity check |
| G14 / W25 | 15 specialist + GM controlled role paths, GPT primary/fallback routes, approved read-only integrations, media/QA | Unresolved critical role, model, permission or QA failure; inaccessible channels reported BLOCKED, no fake PASS |
| G21 / W34 | Verified aggregate funnel, A13/A14, experiment feedback, fail-closed budget | Missing evidence or scope prevents spend; critical reconciliation defect blocks gate |
| G28 / W43 | T01–T40 evidence, reliable autonomous operation and customer-independent release candidate | Critical tests not PASS, restore/handover failure, unapproved release |
| G35 / W45 | Defect closure and internal readiness | Unresolved critical gaps delay release |
| G45 / W47 | Customer acceptance and transfer under agreed terms | No release/closure without approval and independent evidence |
## Execution protocol
- Every run reads AGENTS, checkpoint, P17 queue and exact assigned task; D01 creates issue only after K00 with owner, files allowed, base SHA, prerequisite evidence, acceptance IDs and stop conditions. Branch isolated; LOCK before work, DONE with PR/commit/tests/CI, or BLOCKED with reason and next independent work. No new unrelated initiatives; no modifying tests to force green.
- D02 merges only authorized current exact head, green CI and D03 independent PASS; wait base CI green. D03-owned gate evidence reviewed for completeness by D02/owner, never represented as self-approved production release. PM updates checkpoint at every batch. Daily status: planned/ready/in progress/review/blocked/done, count and next task; all states now PLANNED_HOLD.
- Customer does not manage routine marketing. SMARTon GM owns strategy and assignments, A15 independent quality verdict, broker enforces grants/caps. Five campaign languages EN/RU/UK/TR/AR; customer dashboard TR/EN (owner decision 22 Dec; historical pilot English). Existing customer channels read-only first; actual unavailable access is BLOCKED. Paid inference/media require separate owner-approved operating cap. Advertising starts at $0; CR-08 verified evidence plus explicit owner approval before new ad spend. Customer backend/payment/accounting and identifiable child data out of scope.
- Acceptance fixtures, CI and measured model/provider usage after authorized kickoff. No independent review or actual test outcomes claimed here. Escalate approval, unsafe scope, missing access, ambiguous external effects; continue independent work only. Day numbers are priorities and target windows, not permission or guaranteed capacity.
## Gate failure and corrective loop
At every failed gate, D01 issues corrective orders immediately against actual defects; keep prior FAIL/BLOCKED evidence, rerun affected tests, and obtain independent D03 re-review. Downstream gates/releases wait for PASS; safe independent work may continue. W44 is available in the days 29–35 buffer against unresolved defects even when W43/G28 has not passed. W45 requires both W44 review completion and actual W43/G28 PASS after re-evaluation. A calendar date never overrides a blocker.
## Machine-readable queue
[docs/P17_TASK_QUEUE.json](P17_TASK_QUEUE.json) is a draft dispatch inventory, not active schedules or GitHub issues. Static checks: 47 unique task IDs, 12 owners, dependency graph topologically ordered from K00, all T01–T40 referenced, 0 executed. Actual estimates and final model/provider choices subject to pilot. Existing scope, fee and 40–45 day conditional commercial estimate unchanged.

CR-17 owner override (2026-12-21): GPT-only initial release; Claude is not a gate. Reconcile machine-readable queue and acceptance fixtures before W01 dispatch. All other gates remain.
