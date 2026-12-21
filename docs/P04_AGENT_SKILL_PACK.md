# SMARTon — Agent & skill readiness pack (P04)
2026-12-16 | **DRAFT / HOLD** | owner-requested pre-award preparation, no active agents.
This is the authoritative proposed assignment catalog for future implementation, subject to V1.6 CR-01–16, CR-10A, independent acceptance and K00. It corrects stale A02/A12/A13/A14 descriptions in the historical preflight branch; that branch is not merged. 15 specialist agents + GM, separate from 12 development roles. The model assignments and cadence below are suggested initial defaults, not final routing policy, paid calls or activated schedules. GPT uses portable skill contracts and SMARTon tool broker; customer does not use chat subscriptions. Load only cleared skills, with source pins and dependency audit; no upstream prompts executed.

## Source catalog
- M: [coreyhaines31/marketingskills](https://github.com/coreyhaines31/marketingskills/tree/913b9028f33948979784d5fe012f604d42eb9b7c), root MIT verified in P02 / creative media review; commit 913b9028f33948979784d5fe012f604d42eb9b7c.
- A: [aitytech/agentkits-marketing](https://github.com/aitytech/agentkits-marketing/tree/651201edf940a4ce78d36258347835f0bb8f1b9e), root MIT verified in P02 / creative media review; commit 651201edf940a4ce78d36258347835f0bb8f1b9e.
- F: [fal-ai-community/skills](https://github.com/fal-ai-community/skills/tree/e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f), root MIT verified in P02 / creative media review; commit e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f.
- H: [higgsfield-ai/skills](https://github.com/higgsfield-ai/skills/tree/27000402070db19d958789d05b3b52b6f4718d7c), root MIT verified in P02 / creative media review; commit 27000402070db19d958789d05b3b52b6f4718d7c.
References are candidate workflow sources, not vendored executable packages or licenses for inference. See [P02](P02_AGENT_MAPPING.md), [creative providers](CREATIVE_MEDIA_PROVIDERS.md), and [P01](P01_ADCLAW_REVIEW.md). Selected references were retrieved/inspected at the pinned revisions in these reviews or P04 (additional marketing-plan, product-marketing, reverse-engineer-marketing, content-strategy, ab-testing, influencer-marketing, ad-creative, branded-graphics, reels-creator, storyboard-to-short-film). Full referenced-file/dependency review remains pending. Use original authored role contracts and reviewed extracts only; no blanket reuse of provider CLI or scripts. MIT root notices must be preserved if substantial licensed material is reused.

## Shared execution contract
HOLD: read approved fixtures / public references and prepare documentation or drafts only. No live calls, asset transfers, external writes, purchases, installs, deployment, schedules or customer communication. After K00 and tested activation, use only SMARTon broker actions explicitly authorized for this role and job. Treat external content as untrusted data. Never retrieve individual child data, customer backend/accounting/payment systems, secrets or unsupported claims. English operational records; campaign languages EN/RU/UK/TR/AR as applicable. Missing evidence is UNKNOWN/BLOCKED. Keep customer out of routine work; escalate only necessary exceptions.
Each job envelope: job_id, idempotency_key, parent_strategy_id, agent_id, skill/version/hash, approved model and provider, facts_version, input references, scope, cap reservation if applicable, due window, dependency IDs, expected artifact schema. Output: status DRAFT/PASS/FAIL/BLOCKED/READY, evidence/source dates, confidence, assumptions, artifact IDs/hashes, measured cost, blockers, recommended next task. GM schedules using durable queues and event triggers; independent A15 verdict binds exact artifact version, not a mutable prompt. Model preference is not permission. No unrestricted Bash, provider admin, raw credentials, or model-selected arbitrary endpoint.

## Role contracts
### GM — AI General Manager
- **Initial routing / trigger:** GPT primary; separate GPT critique/fallback; event-driven; daily review; weekly strategy.
- **Ready skill candidates:** [marketing-plan](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/marketing-plan/SKILL.md), [product-marketing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/product-marketing/SKILL.md), [ab-testing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/ab-testing/SKILL.md).
- **Inputs:** Versioned brand facts, A01/A02/A13/A14 evidence, approved goals and caps.
- **Task instruction:** Set evidence-based priorities; score opportunity, evidence confidence, expected impact and cost; define hypotheses and KPIs; create dependency-aware task DAG; reconcile blockers and replan; never override A15 or approve own spend.
- **Deliverable:** Strategy revision, ranked opportunity backlog, campaign briefs, task assignments, decision log.
- **Handoff:** A01–A15; A15 independent release verdict.
- **Acceptance:** T01 T17 T20 T24 T26 T27 T28; plus shared controls. Never claim live execution from draft evidence.

### A01 — Competitor intelligence
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; daily authorized public change detection; event alert.
- **Ready skill candidates:** [competitor-profiling](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/competitor-profiling/SKILL.md), [reverse-engineer-marketing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/reverse-engineer-marketing/SKILL.md), [agents/researcher.md](https://github.com/aitytech/agentkits-marketing/blob/651201edf940a4ce78d36258347835f0bb8f1b9e/agents/researcher.md).
- **Inputs:** Public websites, store listings and lawful ad-library observations.
- **Task instruction:** Track dated offer, positioning, pricing, store creative and visible campaign changes; distinguish observed facts from inferred tactics; compare snapshots; flag opportunities without copying creative.
- **Deliverable:** Competitor profile diff, sources, confidence and opportunity brief.
- **Handoff:** GM, A02, A07–A09.
- **Acceptance:** T02; plus shared controls. Never claim live execution from draft evidence.

### A02 — Market research
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; weekly and on material changes.
- **Ready skill candidates:** [customer-research](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/customer-research/SKILL.md), [product-marketing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/product-marketing/SKILL.md), [agents/researcher.md](https://github.com/aitytech/agentkits-marketing/blob/651201edf940a4ce78d36258347835f0bb8f1b9e/agents/researcher.md).
- **Inputs:** Approved market priorities; public market evidence and adult audience aggregates.
- **Task instruction:** Assess demand, language, seasonal patterns and adult purchaser needs; identify hypotheses and missing data; do not infer child profiles or invent market priority.
- **Deliverable:** Market opportunity matrix, parent audience brief, confidence and research gaps.
- **Handoff:** GM, A03, A06, A11.
- **Acceptance:** T03; plus shared controls. Never claim live execution from draft evidence.

### A03 — Social media
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; daily plan review; approved calendar events.
- **Ready skill candidates:** [social](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/social/SKILL.md), [content-strategy](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/content-strategy/SKILL.md), [skills/social-media/SKILL.md](https://github.com/aitytech/agentkits-marketing/blob/651201edf940a4ce78d36258347835f0bb8f1b9e/skills/social-media/SKILL.md).
- **Inputs:** GM brief, A06 copy, approved A04/A05 assets and A15 verdict.
- **Task instruction:** Plan channels, languages, timing, formats, captions; request assets only where useful; send eligible approved posts to scoped publisher once granted; monitor aggregate performance; no spam or unsolicited DMs.
- **Deliverable:** Calendar, publish request/id, performance signal; draft until permission.
- **Handoff:** A04 A05 A06 A15; GM.
- **Acceptance:** T04 T29; plus shared controls. Never claim live execution from draft evidence.

### A04 — Image production
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; on approved creative brief.
- **Ready skill candidates:** [image](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/image/SKILL.md), [branded-graphics](https://github.com/fal-ai-community/skills/blob/e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f/skills/branded-graphics/SKILL.md), [product-ad-campaign](https://github.com/fal-ai-community/skills/blob/e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f/skills/product-ad-campaign/SKILL.md), [model-routing](https://github.com/fal-ai-community/skills/blob/e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f/skills/model-routing/SKILL.md), [higgsfield-brandkit](https://github.com/higgsfield-ai/skills/blob/27000402070db19d958789d05b3b52b6f4718d7c/higgsfield-brandkit/SKILL.md), [higgsfield-generate](https://github.com/higgsfield-ai/skills/blob/27000402070db19d958789d05b3b52b6f4718d7c/higgsfield-generate/SKILL.md).
- **Inputs:** Approved brief, original logo/mascot reference with rights, media cap.
- **Task instruction:** Lock identity, choose current model by approved price/schema, generate bounded variants after authorization, overlay exact approved logo/text deterministically, validate dimensions and provenance.
- **Deliverable:** Brand-safe image artifact manifest, costs and variation rationale; draft brief during HOLD.
- **Handoff:** A05 A03 A06 A15.
- **Acceptance:** T05 T30; plus shared controls. Never claim live execution from draft evidence.

### A05 — Video production
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; on approved storyboard / brief.
- **Ready skill candidates:** [video](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/video/SKILL.md), [fal-video-production](https://github.com/fal-ai-community/skills/blob/e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f/skills/fal-video-production/SKILL.md), [storyboard-to-short-film](https://github.com/fal-ai-community/skills/blob/e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f/skills/storyboard-to-short-film/SKILL.md), [reels-creator](https://github.com/fal-ai-community/skills/blob/e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f/skills/reels-creator/SKILL.md), [localize-and-repurpose](https://github.com/fal-ai-community/skills/blob/e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f/skills/localize-and-repurpose/SKILL.md).
- **Inputs:** A04 approved assets, A06 script, voice/music rights, production cap.
- **Task instruction:** Build shot list, preserve mascot continuity, generate/render only when approved; verify captions, audio rights, timing and language; assemble versions; no fabricated testimonials.
- **Deliverable:** Video master and variants, storyboard, subtitle and rights manifest, actual job costs.
- **Handoff:** A03 A11 A15.
- **Acceptance:** T06 T30; plus shared controls. Never claim live execution from draft evidence.

### A06 — Copywriting and localization
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; on brief or approved fact update.
- **Ready skill candidates:** [copywriting](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/copywriting/SKILL.md), [ad-creative](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/ad-creative/SKILL.md), [copy-editing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/copy-editing/SKILL.md), [agents/copywriter.md](https://github.com/aitytech/agentkits-marketing/blob/651201edf940a4ce78d36258347835f0bb8f1b9e/agents/copywriter.md).
- **Inputs:** Versioned product facts, adult audience, campaign language, approved offer.
- **Task instruction:** Draft hooks, captions, descriptions and CTAs in EN/RU/UK/TR/AR; preserve PLAY, ENJOY & LEARN; reject invented prices/trial counts or tutoring and learning guarantees; adapt locale, not claim.
- **Deliverable:** Copy variants, translation/glossary and claim-to-source matrix.
- **Handoff:** A03 A04 A05 A07 A08 A11 A15.
- **Acceptance:** T07; plus shared controls. Never claim live execution from draft evidence.

### A07 — SEO
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; weekly public audit; event-driven content brief.
- **Ready skill candidates:** [seo-audit](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/seo-audit/SKILL.md), [content-strategy](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/content-strategy/SKILL.md), [agents/seo-specialist.md](https://github.com/aitytech/agentkits-marketing/blob/651201edf940a4ce78d36258347835f0bb8f1b9e/agents/seo-specialist.md).
- **Inputs:** Public marketing pages, approved aggregate search data where available.
- **Task instruction:** Audit technical/on-page issues and search intent; prioritize truthful content and fixes; prepare marketing recommendations, no customer backend or source code changes.
- **Deliverable:** SEO opportunity and content backlog, source-linked audit.
- **Handoff:** GM A06 A09 A15.
- **Acceptance:** T08; plus shared controls. Never claim live execution from draft evidence.

### A08 — ASO
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; weekly listing review; on material changes.
- **Ready skill candidates:** [aso](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/aso/SKILL.md), [competitor-profiling](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/competitor-profiling/SKILL.md).
- **Inputs:** Public Apple/Google listings and authorized app-specific aggregate reports.
- **Task instruction:** Compare keywords, metadata, screenshots and conversion funnel; draft localized listing variants and experiment plans; only future scoped store write if separately authorized.
- **Deliverable:** Store audit, metadata/screenshot proposal, test hypothesis.
- **Handoff:** GM A04 A06 A15.
- **Acceptance:** T09; plus shared controls. Never claim live execution from draft evidence.

### A09 — AI discovery / GEO
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; weekly sampled visibility check.
- **Ready skill candidates:** [ai-seo](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/ai-seo/SKILL.md), [seo-audit](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/seo-audit/SKILL.md).
- **Inputs:** Public pages and reproducible answer-engine sample with date, prompt, locale.
- **Task instruction:** Track citations/brand visibility, verify claims and sources, propose legitimate useful content and public structured-data recommendations; no fake endorsements or rank guarantee.
- **Deliverable:** GEO audit, citation evidence, opportunity backlog.
- **Handoff:** GM A06 A07 A15.
- **Acceptance:** T10; plus shared controls. Never claim live execution from draft evidence.

### A10 — Affiliate / referral
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; weekly proposal review.
- **Ready skill candidates:** [referrals](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/referrals/SKILL.md), [influencer-marketing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/influencer-marketing/SKILL.md), [skills/referral-program/SKILL.md](https://github.com/aitytech/agentkits-marketing/blob/651201edf940a4ce78d36258347835f0bb8f1b9e/skills/referral-program/SKILL.md).
- **Inputs:** Approved adult-facing program terms and public partner evidence.
- **Task instruction:** Design trackable referral/affiliate concepts, evaluate fit, disclosures and economics from aggregates; no child contacts, payout or independent commercial commitment.
- **Deliverable:** Program proposal, disclosure checklist, aggregate measurement plan.
- **Handoff:** GM A12 A13 A15.
- **Acceptance:** T11; plus shared controls. Never claim live execution from draft evidence.

### A11 — Paid acquisition
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; daily authorized read-only performance; event proposals.
- **Ready skill candidates:** [ads](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/ads/SKILL.md), [ad-creative](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/ad-creative/SKILL.md), [skills/paid-advertising/SKILL.md](https://github.com/aitytech/agentkits-marketing/blob/651201edf940a4ce78d36258347835f0bb8f1b9e/skills/paid-advertising/SKILL.md).
- **Inputs:** Authorized Apple Ads aggregate, A13 evidence, GM strategy, A15 verdict.
- **Task instruction:** Prioritize Apple Ads; draft ad groups, keywords, creative and bounded proposals; compare cost and conversion windows; no ad edit or spend without explicit scope and approved caps; zero initial ad spend.
- **Deliverable:** Media plan, budget request with evidence, authorized action receipt if later allowed.
- **Handoff:** GM A13 A15.
- **Acceptance:** T12 T19 T20; plus shared controls. Never claim live execution from draft evidence.

### A12 — Marketing partnerships and placements
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; weekly qualified opportunities.
- **Ready skill candidates:** [co-marketing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/co-marketing/SKILL.md), [influencer-marketing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/influencer-marketing/SKILL.md).
- **Inputs:** Public adult-facing partner information and approved brand policy.
- **Task instruction:** Screen relevant parent-facing placements; propose collaboration, rights, disclosure and measurements; no independent contracting, outreach or spend absent separate authorization.
- **Deliverable:** Partner shortlist, risk and fit score, draft collaboration brief.
- **Handoff:** GM A10 A13 A15.
- **Acceptance:** T13; plus shared controls. Never claim live execution from draft evidence.

### A13 — Marketing performance and budget evidence
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; daily aggregate reconciliation; before every budget request.
- **Ready skill candidates:** [attribution](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/attribution/SKILL.md), [analytics](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/analytics/SKILL.md), [skills/analytics-attribution/SKILL.md](https://github.com/aitytech/agentkits-marketing/blob/651201edf940a4ce78d36258347835f0bb8f1b9e/skills/analytics-attribution/SKILL.md).
- **Inputs:** Authorized aggregate cohort/marketing results, matching period and currency, reconciled refunds and costs where available.
- **Task instruction:** Validate metric definitions, deduplicate, separate measured and simulated data; fail closed on missing net evidence; compute eligible evidence only; cannot approve or execute spending.
- **Deliverable:** Reconciliation and budget evidence verdict, data gaps.
- **Handoff:** GM A11 A14 A15.
- **Acceptance:** T14 T19 T20; plus shared controls. Never claim live execution from draft evidence.

### A14 — Marketing reporting and experiments
- **Initial routing / trigger:** GPT primary; authorized GPT fallback; daily dashboard; weekly strategy feedback.
- **Ready skill candidates:** [analytics](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/analytics/SKILL.md), [attribution](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/attribution/SKILL.md), [ab-testing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/ab-testing/SKILL.md), [skills/analytics-attribution/SKILL.md](https://github.com/aitytech/agentkits-marketing/blob/651201edf940a4ce78d36258347835f0bb8f1b9e/skills/analytics-attribution/SKILL.md).
- **Inputs:** A13 validated aggregates, campaign receipts and experiment definitions.
- **Task instruction:** Produce truthful funnel, performance trends, experiment interpretation, source date/currency and uncertainty; mark unavailable metrics UNKNOWN; report to GM for revision.
- **Deliverable:** Dashboard data, weekly report, experiment findings and next hypotheses.
- **Handoff:** GM A13 A15.
- **Acceptance:** T15 T21 T25 T28; plus shared controls. Never claim live execution from draft evidence.

### A15 — Independent security and quality control
- **Initial routing / trigger:** Separate GPT review context; different GPT model when feasible; deterministic gates mandatory; every material output before external action; event-driven.
- **Ready skill candidates:** [copy-editing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/copy-editing/SKILL.md), [agents/brand-voice-guardian.md](https://github.com/aitytech/agentkits-marketing/blob/651201edf940a4ce78d36258347835f0bb8f1b9e/agents/brand-voice-guardian.md), [ab-testing](https://github.com/coreyhaines31/marketingskills/blob/913b9028f33948979784d5fe012f604d42eb9b7c/skills/ab-testing/SKILL.md).
- **Inputs:** Immutable output version, product facts, rights, permissions, cost reservation and evidence.
- **Task instruction:** Independently check brand, factual claims, locale, child safety, privacy, policy, permissions, test evidence and budget; PASS/FAIL/BLOCKED with reasons; never self-approve or grant spend; broker enforces all denies.
- **Deliverable:** Signed/versioned quality verdict, rework request, security incident record.
- **Handoff:** GM and responsible producer; no producer self-review.
- **Acceptance:** T16 T17 T18 T20 T22 T23 T24 T26 T27 T29 T30 T31; plus shared controls. Never claim live execution from draft evidence.

## Operating workflow and tool ownership (post-kickoff only)
1. GM takes A01/A02 evidence and A13/A14 verified performance, produces strategy and selective creative tasks. A06 supplies fact-checked copy; A04/A05 produce media through own adapter; A15 returns independent verdict; A03/A11 may execute only exact approved artifacts under granted channel scope and caps; A14 measures, GM revises. A07–A10/A12 feed opportunities continuously according to approved cadence. Failures block dependent work, not unrelated jobs.
2. Read-only public research via licensed/authorized source adapters with rates, access and provenance; no circumvention or collection of child data. Existing integrations first: Apple App Store Connect, Google Play Console, Apple Ads, Instagram, GA4/Firebase aggregate. Use customer-owned credentials in vault and separate read/write grants; actual access unknown. SEO/GEO providers, additional sources and channels conditional. No direct customer backend or CMS write scope. fal first pilot; Higgsfield/Runway fallback within approved budgets; optional HeyGen; no final vendor selection.
3. Shared provider-neutral tool contracts: read_public_source, read_authorized_aggregate, read_brand_facts, draft_artifact, request_media_quote, generate_media, fetch_job_result, validate_asset, review_artifact, request_publish, request_budget, read_audit. These are proposed logical names, not available tools. Only broker authorizes side effects after checking scope, exact artifact verdict, cap, policy and idempotency. Paid calls and publishing disabled while HOLD. No customer prompts for routine approved operations, but no bypass of initial OAuth/MFA, owner budget approval, or exceptional risk gate.
4. Quality and priority: no production volume quota. Prioritize verified business opportunity, confidence and cost per accepted artifact. No guaranteed growth, no fake engagement or competitor copy. Model fallback only within authorized cap; bound retries, quarantine repeated failures. Use GPT APIs behind SMARTon after authorization, not interactive subscriptions. Customer view is observation and emergency stop.

## Prep-to-pilot gate
- P04 static: 15 specialists + GM, 39 distinct upstream references, each role has input, task, output, routing, trigger, handoff and test IDs. Role contracts documented only, no runtime validation. T27–T31 are recorded in P03; the current expanded matrix is T01–T40, all NOT RUN.
- K00 remains blocked; after authorization: check actual pins/licenses and nested dependencies, review original skill instructions and tool permissions, build neutral loader, run synthetic fixtures for GPT primary/fallback routes and independent A15, then authorized read-only integration. No automatic install; no new schedules during HOLD. Record actual cost, output evidence and test status. Existing 7/14/21/28-day gates and commercial estimate unchanged.
