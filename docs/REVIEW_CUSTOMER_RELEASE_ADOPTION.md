# Restricted release adoption handoff — review candidate only

Frozen source: `5e3f2981ad335bbc356679b70cabacee5fe1dc65`. No production query or write was performed. The current customer image and its test harness are verified against the same source blobs as successful job 159812131636. Fixture SQL is **not** a production migration ledger.

## Evidence boundaries
- `internal/db/migration_authority.py:15–50` pins 002–018. Separate operator authorities for 019/020/021–023/024 are invoked at `tests/postgres/full_chain_055_a02.py:71–88`. Do not append unreviewed proposal numbers to that ledger.
- `full_chain_055_a02.py:89–133` creates dedicated noinherit/no-superuser/no-bypass roles and deliberately installs 043 before the three 042 review packages after the 15 predecessors. Compare exact pre/post union function pins from role_union_043_pins.json.
- `gm_union_overlay.py:7–82` checks schema/body/ACL/constraints/policy/trigger pins before each union, then installs timezone lookup and first/fresh provider extensions. Its `there_and_back` checks populated inverse migration with old rows untouched; inverse order role_deepseek_final, a13_consent_hold, role_deepseek. Existing new decision rows correctly block reversal.
- `customer_run_case.py:19–35` installs final review/draft packages before customer wish and dispatch. `customer_strategy_request_flow.py:17–50,185–292,484–499` proves enrollment and rollback denial. Remove dispatch before request; no deleting unresolved stages or actual customer/provider history.
- `ga4_tls_harness.py:100–123` proves separately ordered 046/answer/setup/report against the 018/019/020 GA4 prefix; `ga4_extended_harness.py:53–55,159–163` verifies inverse schema and refuses reversal with report evidence. Do not claim the separate GM/GA4 fixtures prove combined deployment order or adoption.
- `signed_in_customer_flow.py:113–189` uses an unpatched nonroot Docker customer image with private DB certificates, real loopback TLS, separate fictional OIDC and exact branded host. The GA4 extended, Play and Apple projections are not all part of that positive browser fixture. The release handoff inventory below scopes to strategy and GA4 extended only; other connectors stay closed until separately approved/tested.

## Operator evidence review
Run `python3 -B tools/review_customer_release.py --inventory` for the frozen 23 canonical IDs, 35 strategy case proposal IDs/Git blob pins, 4 GA4 case proposal IDs/Git blob pins and role groups. The `down` pins were checked by expected _down.proposal.sql filenames only; absence means **not verified**, not proof no inverse exists. Do not blindly reverse migration IDs, especially the 043→042 ordering. Prefer separately restored compatible populated backup and reconciliation, not arbitrary SQL down. Actual linked production DB schema/data must be reviewed privately, never dumped into Git.

The tool only validates bounded redacted JSON from stdin, with fields:
- canonical: ordered observed version IDs (not proof of catalog integrity alone).
- strategy and ga4: separate reviewed fixture sequences as ordered pairs [id, up blob], not actual production ledger claims.
- customer_roles and other_roles: names of separately approved planned role enrollments corresponding to the selected scope; the latter is the proposal/support subset, not a complete cluster role inventory. Customer service must never receive unrelated operator, provider, vault or writer credentials. Dedicated certificates must match role CN, verified TLS and exact database; no owner credentials; parameter log settings and function ACLs independently verified.
- origin, db_host, callback: exact branded HTTPS origin, smarton-db.railway.internal, and approved branded /oidc/callback.
- gates: each named evidence claim is boolean only. Never include secret values or customer identity details. Each true must have independently verified evidence held privately.
Unknown values are not echoed. Missing/extra/order/duplicate metadata gives HOLD. Even all matches give REVIEW_REQUIRED, never READY; exit 2 is intentional for every actual report, since this cannot authorize deployment. This is one read-only planning aid, not independent evidence of production readiness.

## Required before actual technical/live acceptance
1. Reconcile proposed ordered dependencies into independently reviewed canonical adoption with immutable exact pins, approved role provisioning, no fixture bypasses/impersonation, atomic migration, populated restore and rollback rehearsals. Existing DB and owner service must remain unchanged meanwhile.
2. Private DB proof needs exact independent customer certificates, verified server CA/SAN, role-only CONNECT, NOINHERIT and no membership or elevated role, HBA certificate CN/SCRAM; no public database endpoint.
3. Approve new separate customer service and cost; preserve owner domain. Set reviewed image/config with exact branded origin, genuine customer OIDC provider, private role secrets; no model/vault/provider writer secret in edge. If a temporary Railway hostname is needed, separately review an exact approved origin instead of adding arbitrary hostname or the owner origin. No DNS switch until release approval.
4. External HTTPS/certificate and actual authorized customer login, /ready 200, TR/EN tenant isolation, logout and denial without credentials. /health 200 alone is process liveness.
5. Verify actual live authorized provider and GA4 API consent, budget limits, and automatic handover separately; no advertising, publication, or unapproved spending.

No deployment command, credential material, network access or DB mutation is included in this candidate. No merge or canonical promotion is implied.
