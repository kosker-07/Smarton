# P12 — SMARTon control plane UI/API design
2026-12-16 | PRE-KICKOFF DESIGN / HOLD. No runtime activation, provisioning, credentials, live campaigns, paid actions or deployment. V1.6 CR-01–16, CR-10A, P04/P05 and existing commercial gates prevail. Proposed engineering defaults must be verified during authorized pilot.
Preserve approved silver-grey Liquid Glass, graphite typography, original purple/yellow brand accents, Turkish/English customer dashboard (owner decision 22 Dec; industrial design unchanged), original media reference. Static demo remains simulated; no modifications to approved visuals here. Customer observes, does not operate daily agency.
| Screen | Proposed service route (illustrative) | Data/interaction |
|---|---|---|
| Executive overview | GET /v1/overview | measured funnel, current strategy, next priorities, freshness, blockers |
| Strategy | GET /v1/strategies/current; GET /v1/decisions | evidence, hypotheses, revisions, agent decisions |
| Agents & activity | GET /v1/agents; GET /v1/jobs | roles, health, task DAG, trace, attempts, status |
| Competitor insights | GET /v1/competitors/changes | dated sources, observed vs inferred, opportunities |
| Creative studio | GET /v1/artifacts; GET /v1/reviews | accepted/draft/blocked, rights, version, cost, language |
| Channels | GET /v1/connections | scopes, status, freshness, secure reconnect only when required |
| Costs / budgets | GET /v1/usage; GET /v1/budgets | LLM/media/ad separation, actual vs estimate, remaining cap |
| Reporting | GET /v1/reports | aggregate metrics, windows/definitions, uncertainty |
| Audit / exceptions | GET /v1/audit; GET /v1/incidents | redacted event trail, exception reason, owner-only emergency controls |
Owner-only POST /v1/control/pause and resume with explicit confirmation, role/scope checks, versioning/audit. Owner-only approval of new cap/scope via separate request and approval; never agent self-approval. GET no side effects, server-side tenant enforcement, cursor pagination, no secret values, secure short-lived media URLs. Poll or authenticated event stream for status, reconnect from cursor; not a second runtime. Every displayed metric labels actual/simulated/unknown and time window. No invented analytics during demo.
Customer language is independent of five campaign languages EN/RU/UK/TR/AR. Product text, states, metric provenance, monetary values, dates, login/error and operator-control labels must be complete in TR/EN. Use locale-safe formats; do not synthesize zero, price, freshness, permission or agent status. Historical English-only offline pilot remains unchanged.
Acceptance T22/T27/T28/T31/T38: both TR/EN customer routes and labels, approved baseline screenshot comparison, responsive keyboard/contrast, customer logged out while workflow continues, show actual state after reconnect, cross-tenant deny and emergency stop.
