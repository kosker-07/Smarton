# Actual role coverage — restricted MVP / 25 December 2026

Exact reviewed source: `5049c4d865c4b1f3e9796d9252825794447ff42c`.
Compared to `fcc41677e97412b67ce3778b5d8e14629d325e08`, 20 commits ahead,
zero behind. The skill manifests/rules, role worker modules, strategy manifest
and canonical artifact receipts were unchanged by that delta.

| Scope | Evidence / status |
|---|---|
| GM + all A01–A15 (16 roles) | One original reviewed inert contract and role envelope each in `internal/skills/static_envelope_review/manifest.json`, SHA-256 `a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590`. This is static clearance, not agent activation. |
| A01, A02, A13, A14, GM | Five managed jobs are explicit in `internal/db/customer_strategy_manifest_v1.proposal.sql` (stage constraint; GM depends on four accepted sources); local synthetic-provider integrated five-stage test [51798261968](https://github.com/kosker-07/Smarton/actions/runs/51798261968). Root's independent start/round test [51796980930](https://github.com/kosker-07/Smarton/actions/runs/51796980930). No real provider/customer calls or installed production. |
| A15 | Separate independent-review authority in `internal/artifacts/postgres.py`, `internal/runtime/gm_final_review_launch.py`, and reviewed SQL. Producer `QueueWorker` never calls queue.accept. This is a distinct acceptance boundary, not a sixth managed model stage or completed autonomous A15. |
| A06 | Existing draft-only five-language controlled-reference assembly `internal/skills/localized_content.py` and exact A06 artifact kind in canonical `009_artifact_receipts_up.sql`; no managed A06 scheduler/worker, live registry or model transport. |
| A03–A05, A07–A12 | Reviewed draft contract and static/fixture safeguards only; no managed stage, worker, independent role runtime or provider/customer operation verified. A04/A05 do not represent actual image/video generation. |

Canonical generic receipt SQL accepts draft artifact kinds only for
GM/A01/A02/A06/A13/A14; generic memberships/loader declarations for other roles
are not proof of approved durable content paths. A03 consumes only an exact
reviewed A06 copy and GM brief; existing role-envelope validation explicitly
withholds optional A04/A05 media until each artifact has its own verified review.
The restricted MVP must not be expanded to a sixteenth managed job, new media
provider, paid call or publication. The latest checkpoint explicitly separates
the broader 15-specialist + GM autonomous operation from the restricted first
real GPT draft, genuine customer login and read-only GA4 acceptance. No role is
claimed as production-operational.

## Narrow existing-component evidence

`tests/postgres/a06_copy_review_handoff_case.py` exercises existing controlled
copy assembly, canonical queue, real PostgreSQL artifact receipt/independent
review and A03 predecessor read with exact draft bytes and separate fixture
identities. It creates its own disposable Unix-only PG16 database; no
managed role or runtime code is added, provider/model calls are zero, no
customer data and no production. A successful result verifies the bounded
component handoff only. The broader A06 role still needs a trusted persistent
registry and model-selection output contract, exact managed authority/worker
path, and independent runtime proof before activation. Other role content
contracts, storage, authority and source/review dependencies remain unverified.

Actual independent hosted run:
[51801061707 / 160144159792](https://github.com/kosker-07/Smarton/actions/runs/51801061707/job/160144159792),
Ubuntu PG 16.16; **39/39 distinct checks, zero failed**, new disposable cluster,
no TCP listener, canonical migrations, actual five-language bytes/draft digest,
receipt/replay, independent evidence and verdict, exact predecessor acceptance,
wrong role/tenant/target/self-review denials, and revoke-then-read denial. The
test's exact source commit is `4a2042f2a12136f18cc8a5d8160db429749d3dcb`,
tree `200f95faf4dc576ea847612a4a0bdadaa47a8579`, CI-only trigger
`03aab38d02d1b8772155d9a96880cfb3f6369a5e`. The preceding hosted run
`51800959872` failed on a fixture helper database-name default mismatch;
corrected without any application-source change. Local Python compile passed;
local socket creation was sandbox-denied, so no local PG runtime pass is
claimed. Existing component tests are not a substitute for actual agent
execution. `role_worker_processes=0`, `role_model_calls=0`,
`managed_role_added=false`, `actual_customer=false`, `production=false`.
