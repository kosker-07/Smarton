"""Actual protected A13 TLS observation -> distinct reviewer -> A15 acceptance.

Actual A01/A13 lane only; A02 metadata lane is not claimed as accepted.
Disposable synthetic provider bytes, no real external calls or charge.
"""
from pathlib import Path
from hashlib import sha256
import os,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A13_COMPOSED_REVIEWER_PROCESS_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    path=Path(__file__).with_name('openai_managed_a13_stage_positive_case.py');raw=path.read_bytes();assert sha256(raw).hexdigest()=='de5890c43e754fa0cd42267eed9af681823fc4a2fca925c44fddafb9a7ac5556'
    marker="        print(json.dumps({'actual_A01_synthetic_wire_calls':1,'actual_A13_synthetic_wire_calls':1,'actual_external_provider_calls':0,'independent_A13_receipt':False,'A13_output_accepted':False}),flush=True)"
    extra="        from openai_a13_composed_receipt_reviewer_process_hook import exercise as isolated_receipt\n        from openai_a13_response_promotion_case import complete\n        from internal.skills.role_attempts import RoleAttemptRepository\n        from internal.skills.role_execution import AttemptClaim\n        with admin() as c:\n            attempt_id=c.execute(\"SELECT attempt_id FROM snapshot_v1.role_attempt WHERE job_id=%s\",(j,)).fetchone()[0]\n            a02_before=c.execute(\"SELECT count(*) FROM snapshot_v1.production_usage_receipt u JOIN snapshot_v1.customer_strategy_run_job m ON (u.tenant_id,u.subject,u.job_id)=(m.tenant_id,m.subject,m.job_key) WHERE m.stage='A02'\").fetchone()[0]\n        check('stage_A13_dual_A02_separate_lane_no_receipt',a02_before,0)\n        isolated=isolated_receipt(admin,a,req,policy,permit,received,independent,check)\n        check('stage_A13_dual_exact_independent_response',isolated,independent)\n        repo=RoleAttemptRepository(factory(runtime),key,lambda _:a.role_job,expected_database=pg.DB,production_mode=True,provider_mode='openai')\n        attempt=AttemptClaim(key,req.request_sha256,a.reservation_id,attempt_id)\n        digest,proof,verdict,receipt=complete(factory,admin,t,s,key,a,req,repo,attempt,isolated,check)\n        check('stage_A13_dual_exact_accepted_response_digest',digest,isolated.normalized_sha256)\n        with admin() as c:\n            check('stage_A13_dual_actual_A01_receipt_unchanged',c.execute(\"SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.manifest_broker_response_reviewed x\").fetchone()[0],prior)\n            check('stage_A13_dual_actual_one_dispatch_observation_receipt_artifact',c.execute(\"SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.manifest_stage_a13_response_observed WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE job_key=%s AND kind='A13_attribution_evidence')\",(j,j,j,j)).fetchone(),(1,1,1,1))\n            check('stage_A13_dual_A02_separate_lane_unchanged',c.execute(\"SELECT count(*) FROM snapshot_v1.production_usage_receipt u JOIN snapshot_v1.customer_strategy_run_job m ON (u.tenant_id,u.subject,u.job_id)=(m.tenant_id,m.subject,m.job_key) WHERE m.stage='A02'\").fetchone()[0],a02_before)\n        print(json.dumps({'actual_A01_synthetic_wire_calls':1,'actual_A13_synthetic_wire_calls':1,'actual_external_provider_calls':0,'independent_A13_receipt':True,'A13_output_accepted':True,'A02_accepted_same_catalog':False}),flush=True)"
    text=raw.decode();assert text.count(marker)==1;path.write_text(text.replace(marker,extra,1))
    from openai_managed_a13_stage_positive_case import install as prior
    prior()
if __name__=='__main__':install()
