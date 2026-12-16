# P13 — Operating cost and capacity scenarios
2026-12-16 | PRE-KICKOFF DESIGN / HOLD. No runtime activation, provisioning, credentials, live campaigns, paid actions or deployment. V1.6 CR-01–16, CR-10A, P04/P05 and existing commercial gates prevail. Proposed engineering defaults must be verified during authorized pilot.
Planning estimates, not verified provider quotes or approved budget. Strategy-first, no volume quota. Prior media report contains sample model-specific rates and caveats. Obtain dated current quotes and terms after approval; no purchases now.
## Scenario assumptions (monthly USD)
Illustrative blended LLM input $2/million and output $10/million, not a current GPT/Claude price quote. Each job averages 6,000 input + 1,500 output tokens = $0.027 per call. Jobs may need multiple calls; count each. Media per attempted image $0.003–0.15 and per attempted 5s clip $0.35–1.96 based on prior illustrative report, not equivalent quality.
| Scenario | Model calls | Image attempts | 5s clip attempts | LLM estimate | Media range | Assumed infra+storage | Combined range |
|---|---:|---:|---:|---:|---:|---:|---:|
| Lean | 300 | 40 | 10 | $8.10 | $3.62–25.60 | $25 | $36.72–58.70 |
| Base | 900 | 100 | 20 | $24.30 | $7.30–54.20 | $50 | $81.60–128.50 |
| Higher activity | 1800 | 200 | 40 | $48.60 | $14.60–108.40 | $100 | $163.20–257.00 |
Excludes taxes, paid research/search data, additional providers, longer video, engineering/support, ad spend and unusual retries beyond stated attempt counts. Infra values are assumptions, not vendor quotes. No guarantee of actual token counts or costs. Current approved spend $0. Monthly cap and category allocation require explicit owner approval; do not conflate with ad budget.
## Capacity proposal
Pilot start 2 vCPU/4GB RAM for lightweight API and worker orchestration plus managed DB/object storage as budget permits; use external inference, no local GPU assumed. This is sizing hypothesis, not tested capacity. Measure requests/min, token quotas, peak queue depth, latency, worker memory, DB connections, storage and costs; scale from observed saturation rather than one container per specialist. Start one worker per active role maximum and total concurrency 2–4 after pilot; ensure provider quotas. A15 reserve independent review capacity. Keep artifacts versioned, dedup by hash; storage grows with retention.
Formula monthly cost = sum(model input/output/cached units x exact tariff) + media attempts x quote + hosting/data/observability + approved paid sources. Reserve upper bound before call; log actual billed amount and reconcile. Alerts proposed 70/90/100% cap, hard deny at cap; no auto top-up. T30/T36/T39.
