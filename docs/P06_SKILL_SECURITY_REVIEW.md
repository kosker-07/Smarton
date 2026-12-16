# P06 — Skill supply-chain and security pre-review
2026-12-16 | PRE-KICKOFF DESIGN / HOLD. No runtime activation, provisioning, credentials, live campaigns, paid actions or deployment. V1.6 CR-01–16, CR-10A, P04/P05 and existing commercial gates prevail. Proposed engineering defaults must be verified during authorized pilot.
## Actual evidence
39/39 pinned upstream files retrieved and scanned line by line for command/installer, connector/credential, external action, personal/row-level data, and nested reference indicators. Heuristic matches are review leads, not vulnerability determinations. Four root MIT licenses previously verified, and P05 inventory read-back passed. No scripts executed; no dependencies installed. Source files are references, not imported packages.
| Source | Count | Pinned revision | Main review concerns |
|---|---:|---|---|
| Marketing Skills | 22 | 913b9028f33948979784d5fe012f604d42eb9b7c | external APIs, shell/CLI, analytics row-level data and many nested references |
| AgentKits | 8 | 651201edf940a4ce78d36258347835f0bb8f1b9e | researcher/SEO MCP and tool assumptions, agent prompt permissions, CLI dependencies |
| fal skills | 7 | e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f | provider CLI/MCP, rendering dependencies, data uploads, live quotes and per-model rights |
| Higgsfield | 2 | 27000402070db19d958789d05b3b52b6f4718d7c | Bash/CLI, assets and nested brandkit tooling, provider access and charges |
## Controls by risk
- Command/installer indicators (marketing-plan, social, video, co-marketing; AgentKits researcher/copywriter/SEO/brand guardian): never auto-run upstream commands; use reviewed, version-locked local rendering toolchain only after approval. Higgsfield frontmatter Bash access explicitly denied in commercial agents.
- Data/analytics (attribution, analytics, customer-research, localization): aggregated marketing reports only; reject personal identifiers, child-level data, raw credentials and customer backend. Allowlisted fields and source purpose.
- External actions (social, ad-creative, influencer/co-marketing, media): draft only unless broker grants exact action, account, artifact hash, rights and cap; no arbitrary browsing/upload/email.
- Nested references (notably reverse-engineer-marketing, ai-seo, ads, brandkit): follow and review recursively before any reuse; freeze exact file hashes, license notices, dependencies and model-specific terms. Do not equate root license with third-party model or output rights.
## Activation checklist per skill
Record upstream repo/commit/path/blob, local draft hash, reviewed dependency graph, licenses/notices, CVE/SBOM evidence for actual executable components, allowed data/tools, network destinations, privacy/retention, prompt-injection fixtures, cost ceiling and independent reviewer. Block unknown or mutable dependencies, non-cleared rights, failed negative tests or missing reviewer. Only reviewed local original workflow can be activated; no dynamic skill fetch or stock AdClaw installer.
Status: initial 39/39 source scan PASS for retrieval; full transitive dependency review, security testing and import clearance BLOCKED pending actual runtime design/independent review. P05 remains isolated. T17/T18/T23/T31/T32 in [P03 acceptance matrix](P03_OFFLINE_QA_MATRIX.md) apply.
