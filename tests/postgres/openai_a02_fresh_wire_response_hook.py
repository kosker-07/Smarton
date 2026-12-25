"""Disposable same-catalog actual A02 committed admission -> exact response review.

The source fresh admission already proves the canonical dispatch and later
transaction wire witness. This continuation supplies only synthetic response
bytes; no A02 network call and no external model or charge. Each positive and
UNKNOWN scenario starts a fresh disposable PostgreSQL fixture.
"""
from pathlib import Path
from hashlib import sha256
import os,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A02_RESPONSE_DISPOSABLE_ONLY')=='yes'
    assert os.getenv('MANAGED_A02_RESPONSE_CASE') in ('positive','unknown')
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    path=Path(__file__).with_name('openai_managed_a02_fresh_wire_admission_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='e52a7559df13d247821ea02392d0a086744aa3cb41f66c2db08a62d5effe27f7'
    marker="        check('stage_wire_fresh_postcommit_arm_denied',call(c,'stage_a02_arm_dispatch'),(False,));c.commit()"
    extra="""
    from internal.runtime.worker_authority import _reviewed
    from internal.skills.role_execution import ApprovedEvidence,RoleExecutionCoordinator,REVIEWED_MANIFEST,AttemptClaim
    from internal.skills.role_attempts import RoleAttemptRepository
    from internal.skills.openai_transport import DispatchPermit
    from openai_managed_a02_response_case import run as continue_response
    manifest,content=_reviewed()
    evidence={x.artifact_id:ApprovedEvidence(t,x.artifact_id,x.sha256,x.content,True,'openai',a.scope_grant_id) for x in req.evidence}
    coordinator=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:a,evidence=lambda k,aid:evidence.get(aid) if k==key else None,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True,provider='openai')
    coordinator._check(key,a);policy,actual=coordinator._prepare(key,a)
    check('stage_A02_response_exact_actual_request_policy',actual,req)
    with admin() as c:
        attempt_id=c.execute("SELECT attempt_id FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone()[0]
    repo=RoleAttemptRepository(factory(canonical),key,lambda _:a.role_job,expected_database='smarton_w07_service',production_mode=True,provider_mode='openai')
    attempt=AttemptClaim(key,req.request_sha256,a.reservation_id,attempt_id)
    typed_permit=DispatchPermit(req.request_sha256,p['provider']['payload_sha256'],a.model,*permit[0])
    import os
    continue_response(factory,admin,t,s,j,key,a,req,policy,repo,attempt,typed_permit,challenge,ep,check,positive=os.getenv('MANAGED_A02_RESPONSE_CASE')=='positive')
    return
"""
    text=raw.decode();assert text.count(marker)==1;path.write_text(text.replace(marker,marker+extra,1))
    from openai_managed_a02_fresh_wire_admission_case import install as prior
    prior()
if __name__=='__main__':install()
