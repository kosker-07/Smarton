# SMARTon AI Marketing Agency — competitor benchmark and development proposals
Review date: 2026-12-16. Status: research and proposed backlog, not a production delivery commitment. Sources are vendor descriptions, not independently tested outcomes. No proprietary code, private customer materials or credentials included.

## Benchmark
| Reference | Publicly described capability | Design lesson |
|---|---|---|
| [Marketeam.ai](https://www.marketeam.ai/) | Nine marketing agents across SEO, AEO/GEO, social, influencer, ads, email, content, analytics and market intelligence | Shared strategy, specialized roles and one work queue |
| [Smartly Synapse](https://www.smartly.io/press/smartly-synapse) / [Intelligence Pro](https://www.smartly.io/press/smartly-launches-intelligence-pro-to-connect-campaign-planning-performance-and-incrementality) | Creative, media activation, optimization and incrementality | Connect creative versions to campaign evidence and experiments |
| [AdScale](https://adscale.com/) | Ecommerce-oriented AI advertising team and Google/Meta execution | Account audit, campaign proposals and continuous feedback; do not import ecommerce/customer-order access assumptions |
| [Albert](https://www.albert.ai/faq/index.html) | Autonomous campaign optimization using approved creative and cross-channel signals | Bound automation by explicit approvals, caps and observable results |
| [Jasper](https://www.jasper.ai/) / [Pricing](https://www.jasper.ai/pricing) | Marketing agents, brand context, content and GEO workflows | Versioned brand knowledge, approved claims, multilingual content QA; published Pro price $69 monthly or $59/month annual billing, business/API/agent features and credits separate |
| [Madgicx](https://madgicx.com/) | Meta media buying, account audits, creative variations and action recommendations | Daily waste checks and propose-before-execute |
| [AppsFlyer](https://www.appsflyer.com/solutions/subscription-apps/) | Mobile, web and subscription attribution and renewal analytics | Aggregate acquisition-to-paid funnel, deduplication and attribution confidence; no new SDK or MMP assumed in scope |

Do not claim competitor feature absence where source does not establish it. Other pricing not independently established. Custom USD 4,000 development fee is not comparable to recurring subscriptions without total operating cost, integrations, maintenance and scope assumptions.

## Proposed priorities (existing 15 roles, not extra headcount)
| ID | Priority | Capability | Acceptance evidence |
|---|---|---|---|
| BM-01 | P0 | Brand brain: versioned approved assets, product facts, five campaign languages, source/date, approved and forbidden claims; Turkish/English operational customer dashboard (owner decision 22 Dec) | Product fact fixtures, price/config provenance, correct localization, no unsupported school/educational guarantees |
| BM-02 | P0 | Agency command center: manager assigns briefs, deadlines and agent dependencies; draft/review/approved/published states and audit logs | Idempotent jobs, timeout/retry, independent QA, permission denial, visible blocked status |
| BM-03 | P0 | Connector registry: existing Apple Ads, app stores, GA4/Firebase and Instagram first; customer-owned auth and least privilege | Read-only connection tests, scope/revoke tests, freshness and capability status, no imaginary live data |
| BM-04 | P0 | Marketing funnel: impressions/clicks, registrations, free task conversion where aggregate data authorized, paid subscriptions, renewals, CAC, ROAS and LTV where available | Source/date/currency, duplicate prevention, platform metric definitions, unknown not zero, no identifiable child data |
| BM-05 | P0 | Creative studio: briefs, copy, scripts, approved image/video variants, localized calendar, campaign-linked asset versions | Brand and language QA, copyright provenance, adult audience policy, draft approval before initial publish |
| BM-06 | P0 | Apple Ads optimization: query/keyword performance, proposed negative keywords, campaign group reports and efficiency alerts | Replay aggregate fixtures; read-only proposals; no real write without provider access, verified evidence and explicit owner approval |
| BM-07 | P0 | Budget gate: initial spend authorization zero, reconcile actual attributable net marketing results from approved aggregate reports, enforce owner decision/caps, fail closed | Missing evidence/approval, stale approval, duplicate action, cap and emergency-stop tests |
| BM-08 | P1 | Experiment lab: creative/market hypotheses, predeclared metric, measurement window, minimum sample rule, control comparisons if feasible | Inconclusive state for weak samples, no causal claim from simple before/after data |
| BM-09 | P1 | Organic growth and discovery: SEO/ASO, influencer collaboration proposals, parent-focused content and GEO citation visibility | Evidence-backed recommendation and links; no fake reviews, spam, child targeting or claims of guaranteed AI placement |
| BM-10 | P1 | Additional paid and AI ad channels, only when customer owns accounts and provider offers approved API/eligibility | Per-channel capability and policy matrix; explicit write authorization, no unsupported API claims |
| BM-11 | P1 | Daily performance digest, weekly agency review, operating-cost visibility and secure handover package | Agent run/cost and audit summaries, credential rotation/revocation, reconnect runbook |
| BM-12 | P2 | Optional advanced attribution/MMP, incrementality, creative fatigue and multichannel allocation | Separate customer approval for paid providers, SDK/product changes or extra scope; privacy review and independent measurement |

P0 = prioritized for core MVP, P1 = conditional within existing agreed scope and capacity, P2 = later/optional; not guaranteed additional deliverables. No access to SMARTon accounting, payment infrastructure, backend or customer-level records. A13 is aggregate marketing evidence and cost validation, not accounting. A14 is marketing reporting. Preserve 15 roles, customer-owned integrations, no child profiling, no paid spend without verified revenue evidence and owner approval. No live release or paid provision on the strength of this document. Preserve day 7/14/21/28 internal gates and 40–45 day commercial estimate; reprioritize by dependency and owner approval. All benchmark-derived changes require tests and measured acceptance.
