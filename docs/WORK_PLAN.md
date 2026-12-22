# SMARTon AI Marketing Agency — execution plan
2026-12-16 | Owner direction: reuse and adapt vetted open-source marketing agents instead of developing every skill from scratch. This is a standalone AI digital advertising agency application, not a modification to the client's product. Commercial status: NOT AWARDED / HOLD. Planning and offline read-only research only; no production coding kickoff, paid services, live credentials, external campaigns, automation activation or deployment before explicit owner authorization and commercial approval.

## Source of truth
Read root AGENTS.md, then docs/CHECKPOINT.md, docs/SPECIFICATION.md (V1.6, CR-01–16 and CR-10A), docs/MARKETING_AGENCY_BENCHMARK.md, [P04 Agent & Skill Readiness Pack](P04_AGENT_SKILL_PACK.md), [P03 QA Matrix](P03_OFFLINE_QA_MATRIX.md), [Creative Media Providers](CREATIVE_MEDIA_PROVIDERS.md), and the pinned preflight branch files. Private customer intake CR-2026-12-16-01 and original media are held in the owner's controlled reference archive; do not put them or credentials in the public repository. Never guess missing facts.

## Ready-agent strategy
- Primary candidates: citedy/adclaw (Apache-2.0) for runtime/orchestration evaluation; aitytech/agentkits-marketing (MIT) for agent roles/workflows; coreyhaines31/marketingskills (MIT) for specialized skills.
- Reserve: hugo-drummond/marketing-agents and wearehyperai/digital-marketing-claude (MIT root licenses).
- These are workflow/skill implementations, not independently trained model weights. Root licenses were reviewed previously; exact upstream revisions, dependency licenses, security, costs and compatibility remain unverified. Do not run upstream installation scripts, import packages, send secrets or activate external tools during preliminary review.
- Pin and audit upstream revisions, inventory dependencies and notices, review network/tool behavior and prompt-injection risks; prefer the smallest cleared components. Compare AdClaw against minimal in-house orchestration; reject compulsory paid/proprietary dependencies unless authorized. Maintain provenance and license notices. Do not clone competitor proprietary implementations.
- Our own differentiators: manager + 15 specialist role contracts; versioned product/brand memory; shared task and review queue; connector abstraction; creative approval workflows; aggregate acquisition analytics; budget/safety enforcement; Turkish/English Liquid Glass customer dashboard; audit and secure handover.
- Keep 12 development roles separate from 15 commercial specialists. First prove manager/backend/frontend pilot claim–branch–commit–PR–CI–report before scaling. No claim of continuous execution or capacity before runtime validation.

## Delivery sequence (relative to authorized kickoff, not calendar dates)
| Days | Work | Exit evidence |
|---|---|---|
| 1–7 | Confirm customer permissions and data availability; evaluate and pin ready agents; build shared runtime, role contracts, brand knowledge and draft-only queue; first read-only connector skeleton | Day 7 working platform and runtime pilot, dependency/license audit, independent CI evidence |
| 8–14 | Adapt 15 roles; creative studio, localization, organic growth workflows, read-only Apple Ads/GA4/store/Instagram integration where authorized | Day 14 authorized operational pilot; quality fixtures and real read-only tests, otherwise external blockers reported |
| 15–21 | Aggregate acquisition/subscription funnel, campaign proposals, experiment design, evidence-based budget gate and reports | Day 21 revenue-evidence workflow and privacy/permission tests; no direct accounting or payment access |
| 22–28 | Integrate and validate, improve reliability, audit agent outputs/costs, enforce brand and child safety, run regression and security tests | Day 28 production acceptance target; no release on failed critical tests |
| 29–35 | Resolve verified defects, complete authorized integrations and handover rehearsal | Internal 28–35 day target, subject to proven capacity and approvals |
| 36–45 | Client acceptance, documentation and handover, buffer for third-party approval delays | Commercial estimate 40–45 calendar days, conditional on kickoff/access/approvals; not a guarantee |

## Controls
Existing customer marketing channels first; new channels only where available and authorized. Initial approved ad spend zero. No budget increase without sufficient verified attributable net marketing outcomes from approved aggregate evidence and explicit owner approval. Never request child profiling, identifiable customer records, customer backend, accounting or payment access. No hidden failures or fabricated metrics; missing data is UNKNOWN. Customer owns account identity, OAuth/service credentials and MFA; secrets stored separately. Preserve complete TR/EN customer UI, English-only historical investor demo, five campaign languages, existing approved design, original brand materials, and customer-provided pricing facts. No change to commercial fee or delivery scope without owner approval.

## Completion protocol
Each task records owner, dependency, branch/head, source references, commands/tests actually run, PASS/FAIL, blockers and exact next task. Independent reviewer must verify acceptance. Update docs/CHECKPOINT.md after each meaningful work batch; preserve history in Git. Do not mark an agent operational based on static JSON checks. Production launch requires owner approval, successful acceptance and documented credential handover.

## P04 readiness pack — implementation entry point
The 15 specialist assignments plus GM, 39 distinct pinned upstream references, initial model-routing/cadence proposals, task contracts and handoffs are defined in P04. P04 supersedes conflicting historical role names and work descriptions, not binding V1.6 requirements. The five CR-15/16 cases T27–T31 and nine P06–P15 cases T32–T40 are now recorded in P03; none have run. After K00, first audit dependencies, approve provider terms and model routes, implement SMARTon-controlled skill loading and scoped tool broker, then prove unattended strategy/QA/recovery with GPT primary and fallback before enabling authorized external actions. This is planning only, no schedules/agents activated and no paid services. Keep 12 development roles separate; no commercial schedule changes.

## P06–P15 technical preparation
See [readiness index](P06_P15_READINESS_INDEX.md). Ten workstreams drafted; 39 upstream files retrieved and heuristically screened, no full dependency clearance. Use P14 assignments and P07/P09/P10 contracts after K00. P03 now includes 40 planned tests, none executed. All proposals remain subject to independent review, measured pilot, customer authorization and existing gates.

## Detailed daily execution — P17
[Daily execution plan](P17_EXECUTION_PLAN.md) and [draft task queue](P17_TASK_QUEUE.json): 47 named task packages, 12 development owners, prerequisites, exact planned T01–T40 coverage, G7/G14/G21/G28 and handover gates. Start W01 only after K00; initial pilot D01/D04/D07, independent D02/D03 review, scale on proven capacity. All task states PLANNED_HOLD. No schedules, issues, implementation or deployment authorized. Day ranges remain targets and conditional estimates.
