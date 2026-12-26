"""Future actual metadata-only runtime entrypoint hook, deliberately HOLD.

No activation, reviewer creation, direct state insertion, legacy binding,
credential resolution or transport. Only a separate independently reviewed
fresh native same-catalog owner + reviewer service fixture may invoke this.
"""
from hashlib import sha1,sha256
import os,re,time
from pathlib import Path
from internal.runtime.current115_metadata_application_repository import (
    MetadataAllocationRepository,MetadataReviewResult,MetadataAllocationResult,
)
from internal.skills.role_execution import Authority

ROOT=Path(__file__).resolve().parents[2]
# Empty by design until exact protected service/action/UI, per-scope root
# approval, role activation and cleanup source receive independent review.
REVIEWED_ACTIVATION_PINS=()
class Hold(RuntimeError):pass
def need(v):
    if v is not True:raise Hold("native115 metadata allocation review unavailable")
def require_reviewed_activation():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton")
    need(os.getenv("SMARTON_CURRENT115_METADATA_ALLOCATION_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_ACTIVATION_PINS))
    for path,digest in REVIEWED_ACTIVATION_PINS:
        raw=(ROOT/path).read_bytes()
        need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==digest)
    # A future separately reviewed exact native approval/cluster/source scope
    # validator must be added here; do not substitute a Boolean or digest.
    raise Hold("independent protected metadata activation adapter not installed")

def run_actual_metadata_allocation(panel,*,repository,authority,native_request,request_sha,review,check):
    """Conditional same-catalog proof. Cannot currently run."""
    require_reviewed_activation()
    need(type(repository) is MetadataAllocationRepository and type(authority) is Authority)
    need(type(review) is MetadataReviewResult and review.state=="REVIEW_COMMITTED" and review.execution_authorized is False)
    key=authority.key;t,s,j,w,g=key.tenant,key.subject,key.job_id,key.worker_actor,key.lease_generation
    need(type(native_request) is str and re.fullmatch("[a-f0-9]{48}",native_request) is not None)
    need(j==sha256(("customer-strategy-stage-1|"+native_request+"|A01").encode("ascii")).hexdigest()[:48])
    need(g==1 and authority.role=="A01" and authority.model=="gpt-approved-test" and authority.provider=="openai"
        and time.time()<authority.lease_until and repository.current(key)==authority)
    need(type(request_sha) is str and re.fullmatch("[a-f0-9]{64}",request_sha) is not None)
    need((review.tenant,review.request_key,review.job_id)==(t,native_request,j))
    need(panel.admin("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL")==[("smarton","smarton_admin","smarton_admin",True)])
    rows=panel.admin("""SELECT d.intent_sha,d.action_sha,d.reviewer_actor,d.identity_sha,
        q.state,q.generation,q.lease_owner,a.state,a.request_sha256,
        o.attempt_id,o.request_sha,l.stage,
        (SELECT count(*) FROM current115_metadata_admission_v1.enrollment e WHERE (e.tenant_id,e.subject,e.request_key)=(d.tenant_id,d.subject,d.request_key))
        FROM current115_metadata_admission_v1.review_decision d
        JOIN current115_metadata_owner_v1.owner_decision od ON (od.tenant_id,od.subject,od.request_key,od.intent_sha)=(d.tenant_id,d.subject,d.request_key,d.intent_sha)
        JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(od.tenant_id,od.subject,od.job_id)
        JOIN snapshot_v1.role_attempt a ON (a.tenant_id,a.subject,a.job_id,a.lease_generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
        JOIN snapshot_v1.manifest_launch_observed o ON (o.tenant_id,o.subject,o.job_id,o.attempt_id)=(a.tenant_id,a.subject,a.job_id,a.attempt_id)
        JOIN snapshot_v1.manifest_launch_approval l ON (l.tenant_id,l.subject,l.job_id)=(q.tenant_id,q.subject,q.request_key)
        WHERE (d.tenant_id,d.subject,d.request_key,q.request_key)=(%s,%s,%s,%s)
        AND d.expires_at>clock_timestamp() AND od.expires_at>clock_timestamp()
        AND q.lease_until>clock_timestamp() AND l.expires_at>clock_timestamp()
        AND NOT EXISTS(SELECT FROM current115_metadata_owner_v1.revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(d.tenant_id,d.subject,d.request_key))
        AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(d.tenant_id,d.subject,d.request_key))
        AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_launch_revoked z WHERE (z.tenant_id,z.subject,z.job_id)=(l.tenant_id,l.subject,l.job_id))""",(t,s,native_request,j))
    need(len(rows)==1)
    row=rows[0]
    need(row[:3]==(review.intent_sha,review.action_sha,review.reviewer_actor)
        and row[4:9]==("RUNNING",1,w,"PRESEND",request_sha)
        and row[10:]==(request_sha,"A01",0))
    def legacy_counts():
        return panel.admin("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),
         (SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),
         (SELECT count(*) FROM snapshot_v1.manifest_broker_request),
         (SELECT count(*) FROM snapshot_v1.production_dispatch),
         (SELECT count(*) FROM snapshot_v1.production_usage_receipt)""")
    need(legacy_counts()==[(0,0,0,0,0)])
    result=repository.allocate(authority=authority,native_request=native_request,request_sha=request_sha,review=review)
    need(type(result) is MetadataAllocationResult and result.state=="METADATA_COMMITTED" and type(result.epoch) is int and result.epoch>0)
    need(result.metadata_only is True and result.execution_authorized is False and result.legacy_binding_authorized is False)
    exact=panel.admin("""SELECT epoch,generation,worker_actor,reviewer_actor,intent_sha,action_sha,metadata_only,execution_authorized,legacy_binding_authorized
      FROM current115_metadata_admission_v1.enrollment WHERE (tenant_id,subject,request_key,job_id)=(%s,%s,%s,%s)""",(t,s,native_request,j))
    need(exact==[(result.epoch,g,w,review.reviewer_actor,review.intent_sha,review.action_sha,True,False,False)])
    check("metadata_actual_committed_epoch_db_readback_only",True)
    # Same genuine current row cannot allocate a second metadata record.
    again=repository.allocate(authority=authority,native_request=native_request,request_sha=request_sha,review=review)
    need(again.state=="HOLD_DENIED" and again.epoch is None)
    need(panel.admin("SELECT count(*) FROM current115_metadata_admission_v1.enrollment WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,native_request))==[(1,)])
    need(legacy_counts()==[(0,0,0,0,0)])
    check("metadata_actual_replay_no_second_row_no_legacy_send",True)
    # No wire/cipher access or transport call. Outer reviewed native fixture
    # must independently verify role retirement and scratch destruction.
    return result
