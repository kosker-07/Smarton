"""Exact same-catalog A01 dual-process accepted -> late A02 CLAIMED -> pure response.

Only disposable fixture injection; no A02 launch, wire admission, dispatch,
receipt or output mutation. Historical-lane downstream response verifier is
reused unchanged, with an explicitly different expected attempt state.
"""
from pathlib import Path
from hashlib import sha256
import os,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg

def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_DOWNSTREAM_LATE_A02_RESPONSE_DISPOSABLE_ONLY')=='yes'
    assert os.getenv('DOWNSTREAM_RESPONSE_ROLE')=='A02' and os.getenv('SMARTON_MANAGED_A02_LATE_CURRENT_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    here=Path(__file__).resolve().parent
    tests=here/'openai_managed_downstream_response_case.py'
    data=tests.read_bytes();assert sha256(data).hexdigest()=='1f692e732eea77aea961b65843bbc6c4c80d961ef90248006af617471c5ecb85'
    old="check('downstream_response_no_target_dispatch_receipt_or_output',before[:6],(0,0,'PRESEND',None,None,None))"
    new="check('downstream_response_no_target_dispatch_receipt_or_output',before[:6],(0,0,'CLAIMED',None,None,None))"
    text=data.decode();assert text.count(old)==1;tests.write_text(text.replace(old,new,1))
    late=here/'openai_managed_a02_late_current_case.py'
    raw=late.read_bytes();assert sha256(raw).hexdigest()=='136e6b50c299fb8533cf8558917945709413417a7cd21689d3e32d08033f2742'
    marker="        check('late_A02_current_A01_exact_release_still_true',c.execute(\"SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.broker_metadata_prerequisites()\").fetchone(),(True,)*3)"
    extra="""
    from openai_managed_downstream_response_case import run as response_review
    response_review(admin,key,a,req,repo,contract,content,plan.current,check)
    with admin() as c:
        check('late_A02_claimed_response_A01_acceptance_unchanged',a01_evidence(c),prev)
        check('late_A02_claimed_response_no_launch_or_dispatch_or_presend',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_launch_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(j,j,j)).fetchone(),(0,0,0))
        check('late_A02_claimed_response_exact_scope_state',c.execute("SELECT state,request_sha256,output_sha256 FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone(),('CLAIMED',req.request_sha256,None))"""
    text=raw.decode();assert text.count(marker)==1;late.write_text(text.replace(marker,marker+extra,1))
    from openai_a01_dual_process_to_a02_current_hook import install as exact_current
    exact_current()
    a01=here/'customer_strategy_manifest_a01_openai_case.py';htext=a01.read_text()
    assert htext.count('managed_a01_dual_to_a02_current_pg16=True')==1
    a01.write_text(htext.replace('managed_a01_dual_to_a02_current_pg16=True','managed_a01_dual_to_a02_claimed_response_pg16=True',1))

if __name__=='__main__':install()
