# SMARTon — current checkpoint
Checkpoint ID: SM-CP-2026-12-16-01
Status: **HOLD — project not awarded, payment and explicit kickoff not confirmed.**
Purpose: resume from this exact state across conversations; inspect latest Git head and this file before taking action. No production implementation or provisioning authorized.

## Last verified state
- Customer intake recorded as CR-2026-12-16-01; technical specification V1.6 updated, including scope, access/handover checklist CR-10A and competitive benchmark CR-14.
- Customer provided product information and four PNGs plus promotional video; controlled reference archive with owner. Private reference materials and credentials excluded from public repo. Do not claim the archive is stored on GitHub.
- Existing customer accounts identified: Apple App Store Connect, Google Play Console, Apple Ads, Instagram, GA4/Firebase. Receiving identity, actual read-only grants, OAuth/API access, metric definitions and authorized reports remain pending. Product test login supplied but not validated; no secrets in Git.
- Demo exists: https://smarton-demo-production.up.railway.app/ and /presentation.html. Previous approved English demo commit 0078bc17af0095517f5fc2fa3d837ebfb3421ccc; last reported deploy successful, not re-verified this session. Demo is static/simulated, not operational agent platform.
- Competitive analysis and 12 proposed features BM-01–12 recorded in docs/MARKETING_AGENCY_BENCHMARK.md; no added commercial commitment.
- Preflight branch prep/agent-evaluation, recorded head 1cf549da180d28dfcde2e5438256d37ff9251806: prep/AGENT_EVALUATION.md, prep/agents/registry.json, prep/agents/preflight-result.json. 9/9 static checks reported; root licenses checked, no imported upstream code, model invocation or runtime proof. Keep that branch separate until reviewed.

## Next tasks, in strict order
| Task | State | Next action / proof |
|---|---|---|
| P00 | DONE | Record approved ready-agent strategy, execution plan, checkpoint and root entrypoint |
| P01 | READY — preliminary only | Read-only review AdClaw repository pinned revision, license/dependency manifest, install scripts, network endpoints, security; compare minimal own runtime. Record findings, no installs |
| P02 | READY — preliminary only | Map AgentKits and Marketing Skills to existing A01–A15; record provenance, dependency and gap matrix; no code import |
| P03 | READY — preliminary only | Draft offline product/safety/QA test matrix and review acceptance; no paid calls or live integration |
| K00 | BLOCKED | Written owner kickoff authorization + deal/payment confirmation + actual access/approval readiness. Record evidence, not secrets |
| K01 | BLOCKED by K00 | Day 1 kickoff from docs/WORK_PLAN.md; pilot development agents and actual runtime tests before scaling |
| K02 | BLOCKED by K01 | Proceed through day 7/14/21/28 acceptance gates, 28–35 internal target, 40–45 commercial estimate |

No new scheduled tasks, paid provisioning, external campaign activity, deployments or customer communications from this checkpoint. If a new agent is asked to continue while HOLD persists, it may only perform explicitly authorized preliminary documentation/read-only research. Report blocker and do not silently start production. Owner is final authority.

## Handoff format
At each update record UTC timestamp, task ID/status, exact current branch and commit, files changed, tests with actual outcomes, open blockers and next start point. Do not replace authoritative requirements with chat recollection. Update this file before ending a work batch, including partial work and failures. 
