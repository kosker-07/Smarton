# P14 — Twelve development-agent execution orders
2026-12-16 | PRE-KICKOFF DESIGN / HOLD. No runtime activation, provisioning, credentials, live campaigns, paid actions or deployment. V1.6 CR-01–16, CR-10A, P04/P05 and existing commercial gates prevail. Proposed engineering defaults must be verified during authorized pilot.
Separate from commercial GM + A01–A15. These are draft assignments, not active automations. Preserve existing 12-role staffing and gates; no new CI schedules or code during HOLD.
| ID | Owner / scope | First deliverable after K00 | Dependency / acceptance |
|---|---|---|---|
| D01 | PM (ChatGPT) | issue DAG, assignments, day gates | K00; record explicit order and evidence |
| D02 | deputy technical lead | architecture review, CI merge queue | D01; no self-merge, approved green exact SHA |
| D03 | independent controller | acceptance trace matrix and negative review | D01; independent PASS/FAIL |
| D04 | backend data/auth | tenant schema, auth, role isolation | P10; T18/T34/T36 |
| D05 | backend connectors | scoped connector broker, receipts | D04; P09/T29/T35 |
| D06 | backend budget/evidence | cap reservations, aggregate reconciliation | D04; CR-08/T14/T20/T36 |
| D07 | frontend design | approved English Liquid Glass shell | P12; baseline visual/accessibility T22 |
| D08 | frontend workflows | strategy, agents, media, reporting, controls | D07/D04; T38 |
| D09 | AI orchestration | durable DAG/worker/model gateway | D04; P07/T01/T27/T33 |
| D10 | AI skills/connectors | reviewed skill loader, GPT/Claude tool schemas, A15 handoff | D09/D05; P06/P08/T32/T34 |
| D11 | DevOps/security | CI, secret store, deployment/backup design and implementation | D04; P11/T37/T40 |
| D12 | test automation | fixture runner, regression and fault tests | D03, implementation PRs; T01–T40 evidence |
## Dispatch
D01 records issue ID, role, prerequisites, allowed files, exact base SHA, acceptance tests and stop condition. Worker verifies current head, claims LOCK in issue, uses isolated branch, runs applicable tests, reports DONE + commit/PR/CI or BLOCKED with reason, proceeds only independent assigned work. Never rewrite tests to force green. D02 reviews and merges only independently accepted current green head; wait base CI, no self-merge; D03 can reject. No real customer secrets in PRs/logs. No unassigned scope or live deploy without owner.
Pilot first D01+D04+D07 with D02/D03 review availability and actual capacity, then scale. Day 7 platform proof; day 14 authorized operational pilot; day 21 aggregate evidence/cap gate; day 28 integrated acceptance; defect closure and 40–45 day commercial estimate unchanged. 12 planned roles not claim of parallel availability.
