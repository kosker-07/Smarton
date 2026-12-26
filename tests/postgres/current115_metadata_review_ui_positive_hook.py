"""Future actual native UI -> durable metadata reviewer decision fixture.

No role or activation here. Must use a NEW independently approved native
scratch with real canonical current launch, actual independent reviewer
identity UI/step-up and protected operator metadata-only scope. No fake
stored action, epoch, historical binding or provider.
"""
from hashlib import sha1,sha256
import json,os,re,time
from pathlib import Path
from internal.runtime.current115_metadata_application_repository import (
    MetadataAllocationRepository,MetadataCurrentContext,review_intent_from_context,
)
from internal.skills.role_execution import Authority
from internal.runtime.current115_metadata_review_scope import ReviewScopeCandidate

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_UI_ACTIVATION_PINS=(("internal/runtime/current115_metadata_reviewer_native_identity.py","4989ce737f96f71e48c5ab327cb7e21dd0b45a14"),
    ("internal/runtime/current115_metadata_reviewer_identity.py","252acd71fc0f54d0b55e5a4969a2819ad4682359"),
    ("internal/runtime/current115_metadata_application_repository.py","488168c1325f730a5d0cd55f4d5b0b0e9abf6001"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_metadata_operator_scope_signature.py","bf5dcf2e1d4a52acffde4028f4fbeb83e390f50f"),
    ("internal/runtime/current115_metadata_ui_store_repository.py","86e25749770c7950f0bf0e7b4fdb6084451d8684"),
    ("internal/runtime/current115_metadata_review_action.py","c11ab89561f2af988a5b2ea8cc0a6b5a14997fe6"),
    ("internal/runtime/current115_metadata_review_ui.py","120fc5c42fd5c81a45fc5992bec70b77f39adcae"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/entry.sh","bf4afa77eea747324ade29d0dbe67acb7d5082d3"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/Dockerfile","d27c776887edd288fcc014bc3d64ca4dd60c94cf"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/Dockerfile","7f01bf5a665c177c9788216f03cb6c8443aef7d1"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/entry.sh","c0e5ba5830387a8283cf6cd3517005bf12e5e6a9"),
    ("internal/db/current115_metadata_owner_decision_v1.proposal.sql","262c8f288acafeae591587c42e28ee3762d96450"),
    ("internal/db/current115_metadata_admission_v1.proposal.sql","d0b0e8e9673226f2c59251506a682e5152c60b75"),
    ("internal/db/current115_metadata_ui_v1.proposal.sql","f53a76bee52efc23fe97ccec24215def25520b2c"),
    ("internal/db/current115_metadata_review_scope_sandbox_v1.proposal.sql","f194a8b36907ea3e5944fdc45df6e9fafb8c8d42"),
    ("tests/deploy/customer_current115_native_metadata_review_stack_ci.py","c686e3723f84c94fd6740f7cb7133bf88e83784e"),
    ("tests/deploy/customer_current115_native_metadata_review_e2e_ci.py","38d20c8bf56f1ebed94ccde960bde72c942d5001"),
    ("tests/deploy/current115_metadata_operator_setup.py","d3e95d55d9785da4e1e9caf41d712d0cab43cd9b"),
    ("tests/deploy/current115_native_reviewer_issuer_diagnostic_ci.py","c5af8da32a6372bf8ed1e85b80fbda1d3d1151e0"),
    ("tests/deploy/test_current115_reviewer_issuer_diagnostic_source.py","fdbd7c05fb18281278848dc0d4cc2dad610e9a87"),
    ("tests/deploy/test_current115_reviewer_issuer_entry_hold_categories.py","70320fe5ea08e2a5fce2c9e59d9ef8ff70eb1065"),
    ("docs/review/current115-issuer-bash-readonly-mount-20261226.md","ac38250d063a952effe01bfefdc8db149e5d8ac8"),
    ("tests/deploy/test_current115_reviewer_generated_namespaces.py","7e6831b23c4e2bc078da3b3099f85c9a4a4a1050"),
    ("docs/review/current115-reviewer-generated-namespaces-20261226.md","7d2dba77a2e99ea95dceec7cefe2bbb9ccbcb0bd"),
    ("tests/deploy/current115_metadata_owner_policy_version_probe.py","e2898d1f73cef25966636f479be898e80d657879"),
    ("tests/deploy/current115_metadata_owner_decision_diagnostic.py","dc95ebd4dde8fd33029c8db182bbf16ea7456673"),
    ("tests/deploy/test_current115_metadata_owner_decision_diagnostic.py","ea78215d42718f90cb855a111c2d83a29d6fab33"),
    ("docs/review/current115-metadata-owner-readonly-diagnostic-20261226.md","50040f94896a5cdbc9d9142aba9f364b086aa5ea"),
    ("tests/deploy/current115_native_reviewer_browser_preparation_ci.py","3c3ca6d2404be885cd92d6a9c092bda68c216608"),
    ("tests/deploy/test_current115_reviewer_browser_diagnostic_source.py","804a643ccda34894a970d284c69bc71bc933333a"),
    ("docs/review/current115-reviewer-browser-phase-diagnostic-20261226.md","1a2584b3e5d19bb9abefc21a9ff5a3d47ebadd25"),
    ("tests/deploy/test_current115_reviewer_preauth_network_stability.py","cc18f2120682846fbd6ed8e6bc977457a21c4971"),
    ("docs/review/current115-reviewer-preauth-network-stability-20261226.md","31ea01455cad3a803af7a5c297101307c13238bf"),
    ("docs/review/current115-reviewer-action-response-diagnostic-20261226.md","92995c4ff566ea1a4800c93a3ad0da130311853b"),
    ("tests/deploy/test_current115_reviewer_http_hold_diagnostic.py","fc2f5ba7d3790f035af97883f236b9be460a41db"),
    ("docs/review/current115-reviewer-private-post-hold-diagnostic-20261226.md","fd3aff41df3022c5802e907a7ea6d3cf04edf332"),
    ("tests/deploy/current115_native_reviewer_ipc.py","26cc0a304a9d0bbe9cbdfd2e6b7240ca1a46f0a7"),
    ("tests/deploy/test_current115_reviewer_atomic_phase_ipc.py","5efe3d5a5786b3fc3ad243a4b29033a2691dccb0"),
    ("tests/deploy/test_current115_reviewer_exact_browser_headers.py","36941c77ddc9433c493189ad07ee9fbe50691491"),
    ("docs/review/current115-reviewer-phase-ipc-and-header-proof-20261226.md","41e004141a12caa6a12f0f21959548730d3c9fb8"),
    ("docs/review/current115-reviewer-header-compatibility-correction-20261226.md","fccf90b555974e1c071d87f320adb23b283a7b57"),)
class Hold(RuntimeError):pass
def need(v):
    if v is not True:raise Hold("native metadata reviewer fixture unavailable")
def require_reviewed_activation():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton")
    need(os.getenv("SMARTON_CURRENT115_NATIVE_METADATA_UI_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_UI_ACTIVATION_PINS))
    for path,digest in REVIEWED_UI_ACTIVATION_PINS:
        raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==digest)
    # Independently reviewed exact protected signed scope adapter, still
    # HOLD until accepted source pins and actual fresh approval verified.
    from tests.deploy.current115_metadata_review_scope_host import require_reviewed_scope_adapter
    require_reviewed_scope_adapter()

def run_actual_native_review(panel,*,runtime,authority,native_request,request_sha,protected_scope,bind_projection_path,browser_driver,check):
    """Conditional actual proof; not currently callable."""
    require_reviewed_activation()
    need(type(runtime) is MetadataAllocationRepository and type(authority) is Authority and type(protected_scope) is ReviewScopeCandidate and callable(browser_driver))
    need(not protected_scope.enrollment_authorized and not protected_scope.transport_authorized)
    approved=json.loads(protected_scope.canonical_record);approved_intent=json.loads(approved["intent_text"])["intent"]
    proposed_reviewer=approved_intent["proposed_metadata_reviewer_actor"];proposed_broker=approved_intent["proposed_broker_actor"]
    nonce_sha=approved["nonce_sha"];policy_sha=approved["identity_policy_sha"]
    need(panel.admin("SELECT approval_sha,intent_sha,identity_policy_sha,nonce_sha FROM current115_metadata_review_scope_v1.approved_scope WHERE slot")==
        [(protected_scope.digest,approved["intent_sha"],policy_sha,nonce_sha)])
    key=authority.key;t,s,j,w,g=key.tenant,key.subject,key.job_id,key.worker_actor,key.lease_generation
    need(g==1 and authority.role=="A01" and authority.model=="gpt-approved-test" and authority.provider=="openai"
        and runtime.current(key)==authority and time.time()<authority.lease_until)
    need(j==sha256(("customer-strategy-stage-1|"+native_request+"|A01").encode("ascii")).hexdigest()[:48])
    need(all(type(x) is str and re.fullmatch("[a-f0-9]{64}",x) is not None for x in (request_sha,nonce_sha,policy_sha)))
    ctx=runtime.collect_context(authority=authority,native_request=native_request,request_sha=request_sha)
    need(type(ctx) is MetadataCurrentContext and not ctx.execution_authorized)
    # Actual trusted activation adapter supplies scope, not browser input.
    intent=review_intent_from_context(ctx,proposed_reviewer=proposed_reviewer,proposed_broker=proposed_broker,
        native_approval_sha=approved_intent["native_approval_sha"],native_approval_purpose=approved_intent["native_approval_purpose"],
        native_approval_until=approved_intent["native_approval_until"],scratch_sha=approved_intent["scratch_identity_commitment_sha"],
        requested_until=approved_intent["requested_review_until"],now=int(time.time()))
    need(not intent.execution_authorized and intent.broker_epoch is None and intent.commitment_sha256==approved["intent_sha"]
        and intent.canonical_record.decode("ascii")==approved["intent_text"])
    v=json.loads(intent.canonical_record)["intent"]
    need(v["budget_state"]=="HELD" and v["held_amount_minor"]*10000==v["reserved_microusd"]==authority.reserved_microusd)
    need(panel.admin("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL")==[("smarton","smarton_admin","smarton_admin",True)])
    # Actual existing owner/START application identities, new scoped RPC only.
    from tests.deploy.current115_metadata_owner_decision_diagnostic import report_owner_witness
    with panel.tls("customer_strategy_limit_admin") as c:
        report_owner_witness(panel,c,approved=approved,scope_digest=protected_scope.digest,intent=v,authority=authority)
        need(c.execute("SELECT current115_metadata_owner_v1.record_owner_decision(%s,%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))",
            (s,native_request,j,intent.commitment_sha256,v["manifest_sha"],v["native_approval_sha"],v["scratch_identity_commitment_sha"],proposed_reviewer,proposed_broker,v["requested_review_until"])).fetchone()==(True,))
        c.commit()
    with panel.tls("customer_strategy_starter") as c:
        need(c.execute("SELECT current115_metadata_admission_v1.open_review(%s,%s,%s,%s,%s,%s,to_timestamp(%s))",
            (s,native_request,intent.canonical_record.decode("ascii"),intent.commitment_sha256,nonce_sha,policy_sha,v["requested_review_until"])).fetchone()==(True,))
        c.commit()
    check("metadata_actual_owner_operator_scope_and_context",True)
    def counts():
        return panel.admin("""SELECT (SELECT count(*) FROM current115_metadata_ui_v1.pending_state),
         (SELECT count(*) FROM current115_metadata_ui_v1.action_receipt),
         (SELECT count(*) FROM current115_metadata_admission_v1.review_decision),
         (SELECT count(*) FROM current115_metadata_admission_v1.enrollment),
         (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),(SELECT count(*) FROM snapshot_v1.production_dispatch),
         (SELECT count(*) FROM snapshot_v1.production_usage_receipt)""")
    need(counts()==[(0,0,0,0,0,0,0)])
    # Exact root bind projection from actual registered scope, original
    # guarded runtime collector, actual owner/challenge rows; no child root
    # peer/SQL/IPC. Child verifies protected file and actual stored challenge.
    from tests.deploy.current115_metadata_review_scope_host import registered_review_witness,write_registered_witness
    witness=registered_review_witness(panel,candidate=protected_scope,runtime=runtime,authority=authority,expected_native_policy_sha=policy_sha)
    bind_sha=write_registered_witness(bind_projection_path,witness)
    check("metadata_actual_root_verified_bind_projection",True)
    # Independently reviewed actual native browser route and real synthetic
    # signed identity service; cannot substitute direct action-store writes.
    # Driver must verify counts after native login, actual UI GET/POST action,
    # and distinct step-up callback, and prove repeat POST/callback do not add rows.
    browser_driver(intent_sha=intent.commitment_sha256,nonce_sha=nonce_sha,actor=proposed_reviewer,
        bind_projection_path=bind_projection_path,bind_projection_sha=bind_sha,counts=counts,check=check)
    rows=panel.admin("""SELECT a.state_sha,a.choice,a.action_sha,a.reviewer_actor,a.intent_sha,a.nonce_sha,a.policy_sha,a.action_until,
         d.action_sha,d.reviewer_actor,d.identity_policy_sha,d.intent_sha,d.nonce_sha,
         q.state,q.generation,at.state,o.request_sha
      FROM current115_metadata_ui_v1.pending_state p
      JOIN current115_metadata_ui_v1.action_receipt a ON (a.state_sha,a.nonce_sha,a.intent_sha)=(p.state_sha,p.nonce_sha,p.intent_sha)
      JOIN current115_metadata_admission_v1.review_decision d ON (d.tenant_id,d.subject,d.request_key,d.nonce_sha,d.intent_sha)=(a.tenant_id,a.subject,a.request_key,a.nonce_sha,a.intent_sha)
      JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(a.tenant_id,a.subject,%s)
      JOIN snapshot_v1.role_attempt at ON (at.tenant_id,at.subject,at.job_id,at.lease_generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
      JOIN snapshot_v1.manifest_launch_observed o ON (o.tenant_id,o.subject,o.job_id,o.attempt_id)=(at.tenant_id,at.subject,at.job_id,at.attempt_id)
      WHERE (a.tenant_id,a.subject,a.request_key)=(%s,%s,%s)""",(j,t,s,native_request))
    need(len(rows)==1)
    row=rows[0]
    need(row[1]=="APPROVE_METADATA_ONLY" and row[2]==row[8] and row[3]==row[9]==proposed_reviewer
        and row[4]==row[11]==intent.commitment_sha256 and row[5]==row[12]==nonce_sha and row[6]==row[10]==policy_sha
        and row[13:]==("RUNNING",1,"PRESEND",request_sha))
    need(counts()==[(1,1,1,0,0,0,0)])
    # Recheck actual original authority, exact current held/reference context
    # and original bounded lease after committed review; metadata-only, no
    # claim of atomic cross-session runtime authorization.
    final_context=runtime.collect_context(authority=authority,native_request=native_request,request_sha=request_sha)
    need(type(final_context) is MetadataCurrentContext and final_context.canonical_record==ctx.canonical_record and time.time()<authority.lease_until)
    seq=panel.admin("SELECT pg_get_serial_sequence('current115_metadata_admission_v1.enrollment','epoch')")[0][0]
    need(seq=="current115_metadata_admission_v1.enrollment_epoch_seq")
    need(panel.admin("SELECT last_value,is_called FROM current115_metadata_admission_v1.enrollment_epoch_seq")==[(1,False)])
    check("metadata_actual_original_current_context_after_review_epoch_untouched",True)
    check("metadata_actual_ui_action_and_independent_identity_decision_no_epoch_or_provider",True)
    # Outer independently reviewed fresh fixture verifies role retirement,
    # scratch destruction and original source unchanged, not a planned finally.
