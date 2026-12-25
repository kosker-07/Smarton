"""Actual A13 canonical admission -> synthetic response/independent reviewer.

Separate disposable lane: prior A01 accepted, A02 metadata only. No A13
provider wire is added; positive and UNKNOWN run in separate fresh databases.
"""
from pathlib import Path
from hashlib import sha256
import os,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A13_RESPONSE_DISPOSABLE_ONLY')=='yes'
    assert os.getenv('A13_STAGE_WIRE_CASE') in ('positive','unknown')
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    path=Path(__file__).with_name('openai_managed_a13_stage_wire_case.py');raw=path.read_bytes();assert sha256(raw).hexdigest()=='9ca7756c21e681e651e7a425a76b7b0959fdef0beed6684603bc14e8e3cd1762'
    marker1="        check('a13_wire_private_isolated_callbacks_exact',c.execute(\"SELECT snapshot_v1.stage_a13_wire_prereqs()\").fetchone(),(True,))"
    extra1="\n        # Install the already verified A02 response profile on this composed\n        # V8 catalog before the A13 response profile. This lane has no A02\n        # provider dispatch or accepted A02 result; only its earlier metadata.\n        pin=c.execute(\"SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.stage_a02_wire_prereqs()')\").fetchone()[0]\n        if pin=='0b838abf330060bfbbf2c5919ed8f5cfbd5c5ba194ab09749496929b57f35d7a':\n            c.execute((migration/'customer_strategy_manifest_openai_a02_stage_wire_private_grants.proposal.sql').read_text(),prepare=False);c.commit()\n        else:assert pin=='664ef18beb8f4f98198ead0bced194fb0e9ddd13f3324d9635d150ceb92e2fe3'\n        c.execute((migration/'customer_strategy_manifest_openai_a02_response_review.proposal.sql').read_text(),prepare=False);c.commit()\n        c.execute((migration/'customer_strategy_manifest_openai_a13_response_review.proposal.sql').read_text(),prepare=False);c.commit()\n        check('stage_A13_response_exact_prior_composed_profiles',c.execute(\"SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.managed_a02_response_prereqs(),snapshot_v1.managed_a13_response_prereqs(),snapshot_v1.stage_a13_wire_prereqs(),snapshot_v1.stage_a02_wire_prereqs()\").fetchone(),(True,)*5)\n        check('stage_A13_response_A02_lane_not_accepted',c.execute(\"SELECT count(*) FROM snapshot_v1.production_usage_receipt u JOIN snapshot_v1.customer_strategy_run_job j ON (u.tenant_id,u.subject,u.job_id)=(j.tenant_id,j.subject,j.job_key) WHERE j.stage='A02'\").fetchone(),(0,))\n"
    marker2="        check('a13_wire_postcommit_restored_current',rpc('committed_wire_current'),True)"
    extra2="\n        from internal.runtime.worker_authority import _reviewed\n        from internal.skills.role_execution import ApprovedEvidence,RoleExecutionCoordinator,REVIEWED_MANIFEST\n        from internal.skills.openai_transport import DispatchPermit\n        from openai_managed_a13_response_case import run as continue_response\n        contract,content=_reviewed()\n        approved={x.artifact_id:ApprovedEvidence(t,x.artifact_id,x.sha256,x.content,True,'openai',a.scope_grant_id) for x in req.evidence}\n        coordinator=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:a,evidence=lambda k,aid:approved.get(aid) if k==key else None,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,provider='openai')\n        coordinator._check(key,a);policy,again=coordinator._prepare(key,a)\n        check('stage_A13_response_actual_exact_policy1_request',again,req)\n        typed_permit=DispatchPermit(req.request_sha256,p['provider']['payload_sha256'],a.model,*dispatch[0])\n        continue_response(factory,admin,t,s,j,key,a,req,policy,repo,attempt,typed_permit,challenge,ep,check,positive=os.getenv('A13_STAGE_WIRE_CASE')=='positive')\n        return\n"
    text=raw.decode();assert text.count(marker1)==text.count(marker2)==1
    path.write_text(text.replace(marker1,marker1+extra1,1).replace(marker2,marker2+extra2,1))
    from openai_managed_a13_stage_wire_case import install as prior
    prior()
if __name__=='__main__':install()
