"""Actual disposable A01 two-process accepted -> A02 late source, V4 isolated claim and per-job stage launch.
No A02 provider dispatch, no actual customer or production.
"""
import os,sys
from pathlib import Path
from hashlib import sha256
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_OPENAI_FOUR_LATE_RPC_DISPOSABLE_ONLY')=='yes'
    assert os.getenv('SMARTON_MANAGED_A02_STAGE_LAUNCH_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    here=Path(__file__).resolve().parent;path=here/'openai_managed_a02_late_current_case.py'
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='136e6b50c299fb8533cf8558917945709413417a7cd21689d3e32d08033f2742'
    marker="        check('late_A02_current_A01_exact_release_still_true',c.execute(\"SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.broker_metadata_prerequisites()\").fetchone(),(True,)*3)"
    extra="\n    from openai_managed_a02_stage_launch_case import run as continue_launch\n    continue_launch(factory,admin,t,s,root,key,a,req,p,repo,attempt,check)"
    text=raw.decode();assert text.count(marker)==1
    claim="    attempt=repo.claim(AttemptBinding(a,req.request_sha256));check('late_A02_current_actual_durable_attempt',attempt is not None,True)"
    replacement="    from openai_managed_a02_late_v4_claim_case import isolated_claim\n    attempt=isolated_claim(factory,admin,t,s,root,key,a,req,check);check('late_A02_current_actual_durable_attempt',attempt is not None,True)"
    assert text.count(claim)==1;path.write_text(text.replace(marker,marker+extra,1).replace(claim,replacement,1))
    from openai_a01_dual_process_to_a02_current_hook import install as dual_to_current
    dual_to_current()
    late=here/'openai_managed_a02_late_source_case.py';text=late.read_text()
    assert text.count('clock_timestamp()))::bigint+45')==1 and text.count('ddl,lease,now+50,now+50')==1
    late.write_text(text.replace('clock_timestamp()))::bigint+45','clock_timestamp()))::bigint+55',1).replace('ddl,lease,now+50,now+50','ddl,lease,now+65,now+65',1))
    a01=here/'customer_strategy_manifest_a01_openai_case.py';data=a01.read_text()
    assert data.count('managed_a01_dual_to_a02_current_pg16=True')==1
    a01.write_text(data.replace('managed_a01_dual_to_a02_current_pg16=True','managed_a01_dual_to_a02_v4_pg16=True',1))
if __name__=='__main__':install()
