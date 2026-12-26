"""Dormant direct canonical post-START A01 slice. Isolated synthetic fixture only.

The future host must independently prove the same live binding, final signed
decision and fresh customer/reviewer identities, exact role material, pre-existing
reviewed config/source/budget/vault and manifest/launch bindings. No current
product host satisfies that contract. Neither a supplied object nor these
methods authorize execution. Never compile/exec historical fixture text.
"""
from dataclasses import dataclass
import time
from tests.deploy.current115_product_test_post_start_a01 import need, PhaseOne, PhaseTwoReviewedMetadata
from tests.deploy.current115_product_test_post_start_a01_continuation import (
    DormantPostStartPlan, _import_only_profiles, OWNER_MANIFEST_SQL,
)

def _gate():
    # Independent final host, role and source authorization not implemented.
    need(False)

def _remaining(plan,authority=None):
    need(type(plan) is DormantPostStartPlan and plan.execution_authorized is False)
    now=time.time_ns()//1000
    need(now<plan.requested_until_us<=plan.signed_until_us<=plan.original_deadline_us)
    if authority is not None:
        need(now<authority.lease_until*1000000<=plan.requested_until_us)
        need(authority.deadline*1000000<=plan.original_deadline_us)
        need(all(now<v*1000000<=plan.requested_until_us for v in (authority.grant_expires_at,authority.reservation_expires_at)))
    return now

def import_fixture_profiles(panel,plan,session_digest):
    """Exact fixture profile imports after separately proven fresh session.
    No profile-reader connection or authority, no token issue or submit.
    """
    _gate()
    import secrets
    need(type(session_digest) is bytes and len(session_digest)==32)
    _remaining(plan)
    repo=_import_only_profiles(panel)
    until=plan.requested_until_us//1000000
    versions={}
    need(panel.admin("SELECT count(*) FROM profile_v1.profile WHERE tenant_id=%s",(panel.tenant,))==[(0,)])
    for kind,value in (("brand",{"name":"Fixture Brand"}),("goal",{"registrations":100})):
        _remaining(plan)
        aid=secrets.token_bytes(32);source="fixture-gm-"+kind
        ttl=until-int(time.time());need(1<=ttl<=120)
        need(repo.approve_import(session_digest,aid,kind,source,value,until,ttl) is True)
        _remaining(plan)
        response=repo.import_profile(session_digest,aid,kind,source,value,until)
        need(response.status==200 and type(response.body.get("version")) is int and type(response.body.get("payload_sha256")) is str)
        versions[kind]=(response.body["version"],response.body["payload_sha256"])
    need(panel.admin("SELECT kind,version,payload_sha256 FROM profile_v1.profile WHERE tenant_id=%s ORDER BY kind",(panel.tenant,))==[(k,*versions[k]) for k in sorted(versions)])
    _remaining(plan)
    return versions

@dataclass(frozen=True,slots=True,repr=False)
class PreparedCanonicalA01:
    """Comparison-only shape; actual independently reviewed source approval,
    cfg and immutable request construction still missing.
    """
    authority:object
    source_plan:object
    request:object
    execution:dict
    envelope:dict
    launch_reviewer_actor:str
    execution_authorized:bool=False

def _rpc(panel,operation,args):
    # Exact finite operation labels; callers cannot supply a role or SQL.
    _gate()
    fixed={
      "owner_manifest":("customer_strategy_limit_admin",OWNER_MANIFEST_SQL,4),
      "prepare":("customer_strategy_manifest_gate","SELECT snapshot_v1.prepare_manifest_a01(%s,%s,%s,%s,%s,%s)",6),
      "derive":("customer_strategy_manifest_gate","SELECT snapshot_v1.derive_manifest_a01(%s,%s,%s,%s,%s,%s)",6),
      "launch":("customer_strategy_launch_reviewer","SELECT snapshot_v1.approve_manifest_launch(%s,%s,%s,to_timestamp(%s))",4),
    }
    need(type(operation) is str and operation in fixed and type(args) is tuple and len(args)==fixed[operation][2])
    role,statement,_=fixed[operation]
    with panel.tls(role) as c:
        result=c.execute(statement,args).fetchone()[0];c.commit()
    need(result is True)

def _no_send(panel):
    need(panel.admin("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),
      (SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),
      (SELECT count(*) FROM snapshot_v1.production_dispatch),
      (SELECT count(*) FROM snapshot_v1.production_usage_receipt)""")==[(0,0,0,0)])

def _plan_matches_phase(binding_sha,phase1,decision,plan):
    # Pure comparisons only, not proof of final host authority.
    need(type(phase1) is PhaseOne and phase1.execution_authorized is False)
    need(type(decision) is PhaseTwoReviewedMetadata and decision.execution_authorized is False)
    need(type(plan) is DormantPostStartPlan and plan.execution_authorized is False)
    need(type(decision.expires_at) is int)
    need((plan.binding_sha,phase1.binding_sha)==(binding_sha,binding_sha))
    need((plan.phase1_commitment,plan.a01_job,plan.original_deadline_us)==(phase1.commitment,phase1.a01_job,phase1.deadline_us))
    need((plan.decision_sha,plan.signed_until_us)==(decision.decision_sha,decision.expires_at*1000000))
    need((plan.fresh_customer_session_sha,plan.fresh_identity_sha)==(decision.fresh_customer_session_sha,decision.fresh_identity_sha))

def _source_matches_authority(source,a,request):
    need((source.key,source.job,source.scope_id,source.scope_generation,source.provider)==
         (a.key,a.role_job,a.scope_grant_id,a.scope_generation,a.provider))
    need((request.role,request.model,request.route,request.provider,request.idempotency_key)==
         (a.role,a.model,a.route,a.provider,a.idempotency_key))

def _load_exact_request(a,source,request,*,repo=None):
    # Exact existing historical canonical loader. The planned and running
    # evidence paths are separately bound; transport is never called.
    _gate()
    from internal.runtime.worker_authority import _reviewed
    from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST
    contract,content=_reviewed()
    coordinator=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,
        model_routes={"gpt-primary":frozenset({a.model})},current=(lambda _:None) if repo is None else repo.current,
        evidence=source.planned if repo is None else source.current,claim=(lambda _:None) if repo is None else repo.claim,
        finish=(lambda *_:None) if repo is None else repo.finish,transport=lambda _:None,
        audit=(lambda _:True) if repo is None else repo.audit,enable_role_artifact_v2=True,provider="openai")
    _,loaded=coordinator._prepare(a.key,a)
    need(loaded==request)
    return loaded

def _launch_expected(root,reviewer,w,request,payload,lease_until):
    return (root,"A01",reviewer,w["execution_plan_sha"],request.request_sha256,payload,
            w["config_sha"],w["credential_ref"],w["credential_generation"],lease_until)

def run_canonical_presend(*,panel,binding,phase1,decision,plan,prepared):
    """Direct fixed canonical manifest -> prepare -> hold -> derive -> claim
    -> independent launch -> PRESEND. No START, submit, seed, dispatch,
    transport, key resolution, provider, receipt or retry. This remains HOLD
    until actual independent final host and role material is implemented.
    Caller inputs are comparison data only, never proof of authority.
    """
    _gate()
    from psycopg.types.json import Jsonb
    from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
    from internal.runtime.a01_source_plan import A01SourcePlan
    from internal.runtime.a01_atomic_hold import A01AtomicHold
    from internal.runtime.a01_claim import A01Claim
    from internal.runtime.worker import WorkerScope
    from internal.skills.role_attempts import RoleAttemptRepository,_digest
    from internal.skills.role_execution import Authority,AttemptBinding,AuditEvent,TransportRequest
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and type(decision) is PhaseTwoReviewedMetadata and type(prepared) is PreparedCanonicalA01 and prepared.execution_authorized is False)
    a=prepared.authority;source=prepared.source_plan;request=prepared.request;p=prepared.execution;envelope=prepared.envelope
    need(type(a) is Authority and type(source) is A01SourcePlan and type(request) is TransportRequest)
    _remaining(plan,a)
    record=binding.record();actors=record["actors"];k=a.key;t,s,j=k.tenant,k.subject,k.job_id;root=record["request_key"]
    need((t,s,j,k.worker_actor,k.lease_generation)==(record["tenant"],actors["customer_subject"],phase1.a01_job,actors["worker_actor"],1))
    _plan_matches_phase(binding.digest,phase1,decision,plan)
    _source_matches_authority(source,a,request)
    need(a.role=="A01" and a.route=="gpt-primary" and a.provider=="openai" and source.job_sha==_digest(a.role_job))
    need(prepared.launch_reviewer_actor==actors["launch_reviewer_actor"])
    w=envelope["A01"];need(type(p) is dict and type(w) is dict and w["execution_plan_sha"] and w["cap_micro"]==10000)
    payload=p["provider"]["payload_sha256"];need(p["provider"]["request_sha256"]==request.request_sha256)
    need(panel.admin("SELECT state,generation FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j))==[("PLANNED",0)])
    _no_send(panel)
    need(source.ready() is True)
    request=_load_exact_request(a,source,request)
    from hashlib import sha256
    from internal.skills.openai_transport import _payload
    actual_payload=_payload(request)
    need(type(actual_payload) is bytes and sha256(actual_payload).hexdigest()==payload)
    # Manifest requires independently reviewed exact all-five descriptors from
    # existing prospective read-only preflight; constructing them is not done here.
    _remaining(plan,a)
    _rpc(panel,"owner_manifest",(s,root,plan.requested_until_us//1000000,Jsonb(envelope)))
    _remaining(plan,a)
    _rpc(panel,"prepare",(t,s,root,j,Jsonb(w),Jsonb(p)))
    need(panel.admin("SELECT execution_plan_sha,execution_plan FROM snapshot_v1.customer_strategy_manifest_a01_prepared WHERE (tenant_id,subject,request_key,job_id)=(%s,%s,%s,%s)",(t,s,root,j))==[(w["execution_plan_sha"],p)])
    _remaining(plan,a)
    hold=A01AtomicHold(lambda:panel.tls("a01_hold_writer"),expected_database="smarton").reserve(source,enabled=True)
    need(hold.reason=="reserved")
    _remaining(plan,a)
    _rpc(panel,"derive",(t,s,root,j,Jsonb(w),Jsonb(p)))
    need(panel.admin("""SELECT g.authority_sha256,g.role_job_sha256,g.lease_until,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref
         FROM snapshot_v1.role_attempt_grant g JOIN snapshot_v1.production_provider_approval p USING(tenant_id,subject,job_id,lease_generation)
         WHERE (g.tenant_id,g.subject,g.job_id)=(%s,%s,%s)""",(t,s,j))==[(_digest(a),_digest(a.role_job),a.lease_until,request.request_sha256,payload,w["config_sha"],w["credential_ref"])])
    _remaining(plan,a)
    db=lambda:panel.tls("role_attempt_runtime")
    claimant=A01Claim(db,scope=WorkerScope(t,s,k.worker_actor),job_key=j,scope_grant_id=a.scope_grant_id,credential_ref=w["credential_ref"],configuration_sha256=w["config_sha"],expected_database="smarton")
    need(claimant.ready() is True)
    claim=claimant.claim();need(claim.generation==1)
    repo=RoleAttemptRepository(db,k,lambda _:a.role_job,expected_database="smarton",production_mode=True,provider_mode="openai")
    need(repo.current(k)==a)
    request=_load_exact_request(a,source,request,repo=repo)
    _remaining(plan,a)
    need(repo.audit(AuditEvent("PRECLAIM","AUTHORIZED",request.request_sha256)) is True)
    attempt=repo.claim(AttemptBinding(a,request.request_sha256));need(attempt is not None)
    _remaining(plan,a)
    # Independent pre-existing launch binding is mandatory; no INSERT here.
    _rpc(panel,"launch",(w["execution_plan_sha"],request.request_sha256,payload,a.lease_until))
    need(panel.admin("""SELECT request_key,stage,reviewer_actor,plan_sha,request_sha,payload_sha,configuration_sha,credential_ref,credential_generation,floor(extract(epoch FROM expires_at))::bigint
         FROM snapshot_v1.manifest_launch_approval WHERE (tenant_id,subject,job_id)=(%s,%s,%s)""",(t,s,j))==[_launch_expected(root,prepared.launch_reviewer_actor,w,request,payload,a.lease_until)])
    _remaining(plan,a)
    need(repo.audit(AuditEvent("PRESEND","AUTHORIZED",request.request_sha256)) is True)
    need(panel.admin("""SELECT at.state,at.request_sha256,at.lease_generation,q.state,q.lease_owner,floor(extract(epoch FROM q.lease_until))::bigint
        FROM snapshot_v1.role_attempt at JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(at.tenant_id,at.subject,at.job_id)
        WHERE (at.tenant_id,at.subject,at.job_id)=(%s,%s,%s)""",(t,s,j))==[("PRESEND",request.request_sha256,1,"RUNNING",k.worker_actor,a.lease_until)])
    _no_send(panel)
    _remaining(plan,a)
    # The future host must independently observe and retire all role material.
    # Never return an execution capsule or enable a provider from this slice.
    return ("PRESEND",request.request_sha256)
