"""Disposable-only deterministic GM commitment probe, never a product route.

A fixture administrator enrolls the exact independently sealed current scope.
Only this fictional test process can read its synthetic immutable artifacts.
No claim/hold/provider/grant or authorization is performed by this planner.
"""
from dataclasses import dataclass
from hashlib import sha256
from dataclasses import replace
import json,os,time
from internal.runtime.gm_preclaim import read_preclaim_proof
from internal.skills.role_execution import Authority,ExecutionKey,ApprovedEvidence,RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.role_attempts import _digest
from internal.skills.deepseek_strategy_transport import _payload
from internal.skills.role_envelope import RoleJob

@dataclass(frozen=True,repr=False)
class Enrollment:
    key: ExecutionKey
    scope: str
    seal: str
    source_tuple: str
    expiry: int
    role_job_sha: str
    projected_authority_sha: str

def plan(enrollment,authority,repo,read_exact,manifest,content,*,clock=time.time,enabled=False):
    if os.getenv("GM_PLAN_FIXTURE_ONLY")!="yes" or enabled is not True or type(enrollment) is not Enrollment or type(authority) is not Authority:return None
    k=enrollment.key
    if (k.tenant,k.subject,k.worker_actor,k.lease_generation)!=("Lale","Okur","gm-worker",1) or authority.key!=k or authority.provider!="deepseek" or authority.model!="deepseek-flash" or authority.role!="GM" or authority.scope_grant_id!=enrollment.scope:return None
    try:
        def proof():
            p=read_preclaim_proof(k,enrollment.scope,repo,clock=clock)
            if p is None or p.seal_sha256!=enrollment.seal or p.source_tuple_sha256!=enrollment.source_tuple or p.expires_at!=enrollment.expiry:return None
            return p
        first=proof()
        if first is None or _digest(authority)!=enrollment.projected_authority_sha or _digest(authority.role_job)!=enrollment.role_job_sha:return None
        refs=authority.role_job.inputs
        if len(refs)!=6 or len({r.id for r in refs})!=6:return None
        tup=tuple((r.kind,r.id,r.digest) for r in sorted(refs,key=lambda r:r.kind))
        if sha256(json.dumps(tup,separators=(", ",": "),ensure_ascii=True).encode("ascii")).hexdigest()!=first.source_tuple_sha256:return None
        def read(key,artifact_id):
            if key!=k:return None
            r=next((r for r in refs if r.id==artifact_id),None)
            if r is None:return None
            raw=read_exact(r)
            if type(raw) is not bytes or sha256(raw).hexdigest()!=r.digest:return None
            return ApprovedEvidence(k.tenant,r.id,r.digest,raw,True,authority.provider,enrollment.scope)
        def never(*_args,**_kwargs):raise RuntimeError("fixture planner cannot execute")
        coordinator=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
            model_routes={"gpt-primary":frozenset({"deepseek-flash"})},current=never,evidence=read,
            claim=never,finish=never,transport=never,audit=lambda _:True,clock=clock,enable_gm_strategy_v2=True,provider="deepseek")
        _,request=coordinator._prepare(k,authority)
        payload_sha=sha256(_payload(request)).hexdigest()
        if proof()!=first:return None
        # Explicit commitment only; projected authority is not issued, reserved or approved.
        return {"request_sha256":request.request_sha256,"payload_sha256":payload_sha,
                "projected_authority_sha256":enrollment.projected_authority_sha,
                "source_tuple_sha256":first.source_tuple_sha256,"seal_sha256":first.seal_sha256,
                "expires_at":first.expires_at,"execution_authorized":False}
    except Exception:return None

def run(admin,db,repo,planned,authority,manifest,content,read_exact,expected_request,expected_payload,accepted):
    assert os.getenv("GM_PLAN_FIXTURE_ONLY")=="yes"
    k=authority.key
    assert (k.tenant,k.subject,k.worker_actor)==("Lale","Okur","gm-worker")
    # Fixture-only offline enrollment, not a production owner approval.
    with admin() as c:
        assert c.execute("SELECT current_database(),session_user").fetchone()==("smarton_w07_service","smarton_ci")
        assert c.execute("SELECT count(*) FROM snapshot_v1.gm_evidence_seal WHERE tenant_id=%s AND subject=%s AND job_id=%s AND bundle_sha256=%s",(k.tenant,k.subject,k.job_id,planned.seal_sha256)).fetchone()==(1,)
    e=Enrollment(k,authority.scope_grant_id,planned.seal_sha256,planned.source_tuple_sha256,planned.expires_at,_digest(authority.role_job),_digest(authority))
    checks=[]
    def check(name,v):
        if v is not True:raise AssertionError(name)
        checks.append(name)
    def counts():
        with admin() as c:return tuple(c.execute(f"SELECT count(*) FROM snapshot_v1.{table} WHERE tenant_id=%s AND "+("request_key=%s" if table in ("reservation","outbox") else "job_id=%s"),(k.tenant,authority.reservation_id if table in ("reservation","outbox") else k.job_id)).fetchone()[0] for table in ("gm_hold_approval","gm_hold_binding","role_attempt_grant","production_provider_approval","production_dispatch","reservation","outbox"))
    before=counts();check("no_gm_execution_or_hold_before",before==(0,)*7)
    apply=lambda enrollment=e,a=authority,reader=read_exact,**kw:plan(enrollment,a,repo,reader,manifest,content,**({"enabled":True}|kw))
    check("default_off",apply(enabled=False) is None)
    check("canonical_preclaim_raw_denied",repo.resolve(k,e.scope)==())
    out=apply()
    check("exact_sealed_commitment",type(out) is dict and out["request_sha256"]==expected_request and out["payload_sha256"]==expected_payload and out["projected_authority_sha256"]==_digest(authority))
    check("hash_only_no_execution",set(out)=={"request_sha256","payload_sha256","projected_authority_sha256","source_tuple_sha256","seal_sha256","expires_at","execution_authorized"} and out["execution_authorized"] is False)
    check("deterministic_recomputation",apply()==out)
    check("wrong_seal_denied",apply(replace(e,seal="0"*64)) is None)
    check("wrong_source_tuple_denied",apply(replace(e,source_tuple="0"*64)) is None)
    check("wrong_scope_denied",apply(replace(e,scope="wrong")) is None)
    check("wrong_job_denied",apply(replace(e,key=replace(k,job_id="wrong"))) is None)
    check("wrong_tenant_denied",apply(replace(e,key=replace(k,tenant="Other"))) is None)
    check("altered_plan_denied",apply(a=replace(authority,max_output_tokens=authority.max_output_tokens-1)) is None)
    check("stale_proof_denied",apply(clock=lambda:e.expiry+1) is None)
    check("missing_bytes_denied",apply(reader=lambda _:None) is None)
    check("mismatched_bytes_denied",apply(reader=lambda _:b"changed") is None)
    # Committed independent source revocation in this disposable database, never restore for this probe.
    with db("production_provider_revoker") as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(k.tenant,))
        check("actual_predecessor_revoked",c.execute("UPDATE snapshot_v1.production_provider_approval SET active=false WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=1",(k.tenant,k.subject,accepted["A02_market_matrix"][0])).rowcount==1)
    check("actual_revoked_proof_denied",apply() is None)
    check("no_gm_execution_or_hold_after",counts()==before)
    print(json.dumps({"gm_fixture_commitment_pg16":True,"passed":len(checks),"checks":checks,"execution_authorized":False,"external_gm_calls":0,"diagnostic_only":True}))
