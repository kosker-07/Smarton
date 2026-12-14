# SMARTon — agent preflight (owner authorized preliminary work)
Production kickoff remains on hold until funding, access and required approvals. No deployment, API calls, installs, external campaign actions or spending in this phase.

## Candidate screening
- [citedy/adclaw](https://github.com/citedy/adclaw): Apache-2.0; LICENSE blob e2e1784cc8677d551c5ad45885331086105d2edd; orchestration, memory; Citedy cloud credits and external services must be optional.
- [aitytech/agentkits-marketing](https://github.com/aitytech/agentkits-marketing): MIT; LICENSE blob 0b2df7c5e059b8a66ec17d60603d9e664366ba1d; agent role and workflow reference.
- [coreyhaines31/marketingskills](https://github.com/coreyhaines31/marketingskills): MIT; LICENSE blob 7c48dd638a9ebed49a8ef0c0c4eea90105381cdf; marketing knowledge reference.
- [hugo-drummond/marketing-agents](https://github.com/hugo-drummond/marketing-agents): MIT; LICENSE blob 7029f6d36114994655e236c854baaaddba0345b5; ads, social, SEO workflow reference.
- [wearehyperai/digital-marketing-claude](https://github.com/wearehyperai/digital-marketing-claude): MIT; LICENSE blob a75437e27e0ce7ce6dc6b23303a22375638744fb; reserve candidate; audit fork and upstream.
Root LICENSE contents independently retrieved on 2026-12-14. Root licensing is not dependency clearance. No upstream code imported. Before importing, pin exact commits; inspect license scope, NOTICE, dependencies/SBOM, asset/model/provider terms, install scripts, outbound endpoints, secrets access, agent prompt injection surfaces, and all transitive licenses. Reject paid-service requirements without explicit approval. Preserve applicable notices and license texts in distribution; record modifications where required. No assumption that provider APIs or content are free.

## Order
1. Read-only evaluation of AdClaw runtime vs minimal own orchestrator. Inspect and test offline, without running upstream install scripts or exposing credentials. Reject mandatory proprietary services.
2. Map AgentKits and Marketing Skills to A01–A15; adapt only independently reviewed and license-cleared skills. Marketing Agents and Digital Marketing Claude are reserve references until their dependency and provenance checks pass.
3. Offline fixtures for product facts, competitors, adult audiences, copy, finance and adversarial inputs. Test each role's output quality, citation accuracy, privacy, refusal of unauthorized actions and budget gate. No real model calls yet; registry is a specification, not trained model weights.
4. Development pilot: manager plus one backend and one frontend worker, verify claim/branch/commit/PR/CI/report before scaling to 12 roles; no scheduling before separate production authorization. Maintain owner-approved English public demo unchanged.
5. On approval and access: benchmark model cost and performance, test API sandbox, independent acceptance, then real integration. No paid advertising until actual attributable revenue verified and owner expressly approves.
6. Client 40–45 calendar day estimate unchanged; no acceleration estimate accepted until pilot proves throughput.

## Acceptance
All 15 roles and manager must pass draft-only checks, source provenance, output quality and safety. No skipped tests. Code-level fixture checks are not agent-runtime or model-quality tests. Record PASS/FAIL and blockers.
