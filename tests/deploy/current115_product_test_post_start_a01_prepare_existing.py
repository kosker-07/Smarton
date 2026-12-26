"""Dormant typed handoff to the canonical all-five read-only preflight.

No creation of scope grants, owner budget, vault, config review, manifest
gate binding or launch binding. The separately authorized host must establish
those using reviewed canonical mechanisms. No positive operational gate here.
"""
from hashlib import sha256
from contextlib import contextmanager
from tests.deploy import current115_product_test_post_start_a01_canonical as canonical
from tests.deploy.current115_product_test_post_start_a01 import need,STAGES
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from internal.runtime.a01_source_plan import A01SourcePlan
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.skills.role_execution import Authority
from internal.skills.role_attempts import _digest

def _execution(a,request):
    """Exact historical canonical execution format; does not grant authority."""
    from internal.skills.openai_transport import _payload
    k=a.key
    g=dict(tenant_id=k.tenant,subject=k.subject,job_id=k.job_id,worker_actor=k.worker_actor,
        lease_generation=k.lease_generation,role=a.role,skill=a.skill,version=a.version,
        skill_sha256=a.skill_sha256,envelope_sha256=a.envelope_sha256,manifest_sha256=a.manifest_sha256,
        role_job_sha256=_digest(a.role_job),authority_sha256=_digest(a),policy_version=a.policy_version,
        scope_grant_id=a.scope_grant_id,scope_generation=a.scope_generation,reservation_id=a.reservation_id,
        reservation_generation=a.reservation_generation,reserved_microusd=a.reserved_microusd,model=a.model,
        route=a.route,idempotency_key=a.idempotency_key,deadline=a.deadline,lease_until=a.lease_until,
        grant_expires_at=a.grant_expires_at,reservation_expires_at=a.reservation_expires_at,
        max_input_tokens=a.max_input_tokens,max_output_tokens=a.max_output_tokens,fixture_only=False,
        active=True,kill_switch_clear=a.kill_switch_clear,inputs_reviewed=a.inputs_reviewed)
    return {"grant":g,"provider":{"request_sha256":request.request_sha256,
        "payload_sha256":sha256(_payload(request)).hexdigest(),
        "evidence_sha256":[e.sha256 for e in request.evidence]}}

def _verify_snapshot(c):
    need(c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL,current_setting('transaction_read_only'),current_setting('transaction_isolation')").fetchone()==("smarton","smarton_admin","smarton_admin",True,"on","repeatable read"))

@contextmanager
def _same_readonly_connection(c):
    """Borrow, never close/commit or reopen the exact guarded snapshot."""
    _verify_snapshot(c)
    try:yield c
    finally:_verify_snapshot(c)

def prepare_existing(*,panel,binding,phase1,decision,plan,authority,source,request,configurations):
    """Build descriptor from the existing independently reviewed fixture rows.
    No second START, raw inserts, provider or transport; gate remains closed.
    """
    canonical._gate()
    from psycopg.types.json import Jsonb
    from internal.skills.role_execution import TransportRequest
    from tests.deploy.current115_native_four_stage_handoff import prepare_manifest
    need(type(binding) is ProductTestCanonicalBinding and type(authority) is Authority
        and type(source) is A01SourcePlan and type(request) is TransportRequest)
    canonical._plan_matches_phase(binding.digest,phase1,decision,plan)
    canonical._remaining(plan,authority)
    canonical._source_matches_authority(source,authority,request)
    b=binding.record();a=authority;k=a.key;actors=b["actors"]
    t,s,j,root=k.tenant,k.subject,k.job_id,b["request_key"]
    need((t,s,j,k.worker_actor,k.lease_generation)==(b["tenant"],actors["customer_subject"],phase1.a01_job,actors["worker_actor"],1))
    need((a.role,a.provider,a.route,a.model,a.reserved_microusd)==("A01","openai","gpt-primary","gpt-approved-test",10000))
    need(type(configurations) is dict and set(configurations)==set(STAGES) and all(type(c) is OpenAIReviewedConfiguration for c in configurations.values()))
    need(source.ready() is True)
    loaded=canonical._load_exact_request(a,source,request)
    execution=_execution(a,loaded)
    with panel.admin_connect("smarton") as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        _verify_snapshot(c)
        rows=c.execute("SELECT key_ref,generation FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s AND active AND encryption_key_version='fixture-v1' AND ciphertext IS NOT NULL",(t,)).fetchall()
        need(len(rows)==1)
        ref,gen=rows[0]
        rows=c.execute("""SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at) ORDER BY a.receipt_id)::text,'UTF8')),'hex')
           FROM snapshot_v1.a01_public_approval a JOIN snapshot_v1.a01_public_snapshot v USING(tenant_id,subject,receipt_id)
           WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(%s,%s,%s,1)""",(t,s,j)).fetchall()
        need(len(rows)==1 and type(rows[0][0]) is str and len(rows[0][0])==64)
        version=rows[0][0]
        rows=c.execute("SELECT encode(sha256(convert_to(%s::jsonb::text,'UTF8')),'hex')",(Jsonb(execution),)).fetchall()
        need(len(rows)==1 and type(rows[0][0]) is str and len(rows[0][0])==64)
        descriptor=dict(provider="openai",model=a.model,config_sha=configurations["A01"].commitment(),
            credential_ref=ref,credential_generation=gen,source_version_sha=version,purpose="strategy-draft:A01",
            cap_micro=10000,execution_plan_sha=rows[0][0])
        canonical._remaining(plan,a)
        envelope=prepare_manifest(admin=lambda:_same_readonly_connection(c),tenant=t,subject=s,request=root,
            request_sha=b["native_request_sha"],a01=descriptor,execution=execution,configurations=configurations,
            caps={stage:10000 for stage in STAGES},owner_cap=50000)
        _verify_snapshot(c)
    need(set(envelope)==set(STAGES) and envelope["A01"]==descriptor)
    canonical._remaining(plan,a)
    return canonical.PreparedCanonicalA01(a,source,loaded,execution,envelope,actors["launch_reviewer_actor"])
