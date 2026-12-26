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
REVIEWED_UI_ACTIVATION_PINS=()
class Hold(RuntimeError):pass
def need(v):
    if v is not True:raise Hold("native metadata reviewer fixture unavailable")
def require_reviewed_activation():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton")
    need(os.getenv("SMARTON_CURRENT115_NATIVE_METADATA_UI_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_UI_ACTIVATION_PINS))
    for path,digest in REVIEWED_UI_ACTIVATION_PINS:
        raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==digest)
    # Exact independently approved protected native/request/scratch scope,
    # new service identity and normal UI state/PKCE/mTLS process adapter must
    # be reviewed first. Never replace this with a global true or caller flag.
    raise Hold("independent protected metadata UI activation adapter not installed")

def run_actual_native_review(panel,*,runtime,authority,native_request,request_sha,protected_scope,browser_driver,check):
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
    with panel.tls("customer_strategy_limit_admin") as c:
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
    # Independently reviewed actual native browser route and real synthetic
    # signed identity service; cannot substitute direct action-store writes.
    # Driver must verify counts after native login, actual UI GET/POST action,
    # and step-up callback, and prove repeat POST/callback do not add rows.
    browser_driver(intent_sha=intent.commitment_sha256,nonce_sha=nonce_sha,actor=proposed_reviewer,counts=counts,check=check)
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
    check("metadata_actual_ui_action_and_independent_identity_decision_no_epoch_or_provider",True)
    # Outer independently reviewed fresh fixture verifies role retirement,
    # scratch destruction and original source unchanged, not a planned finally.
