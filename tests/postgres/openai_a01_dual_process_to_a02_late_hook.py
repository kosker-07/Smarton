"""Actual disposable same managed A01 broker+independent reviewer custody -> A02 append-only source/hold.
No provider except one literal synthetic local A01 TLS request; no live activation.
"""
from pathlib import Path
from hashlib import sha256
import os,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg

def install():
    assert os.getenv('GITHUB_ACTIONS')=='true'
    assert os.getenv('SMARTON_MANAGED_A02_LATE_DISPOSABLE_ONLY')=='yes'
    assert os.getenv('SMARTON_A01_DUAL_PROCESS_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    here=Path(__file__).resolve().parent
    from openai_a01_dual_process_custody_hook import install as dual_install
    dual_install()
    fixture=here/'openai_managed_a01_positive_broker_case.py';text=fixture.read_text()
    marker="            check('managed_response_accepted_role_no_autocharge',budget(),result['before'])"
    extra="\n            from openai_managed_a02_late_source_case import run as continue_a02\n            continue_a02(factory,db,admin,t,s,key,a,derived,digest,verdict,independent.proof_sha256,check)"
    assert text.count(marker)==1
    fixture.write_text(text.replace(marker,marker+extra,1))
    a01=here/'customer_strategy_manifest_a01_openai_case.py';data=a01.read_text()
    line=[x for x in data.splitlines() if x.startswith("    env={stage:dict(provider='openai'")]
    assert len(line)==1 and data.count('managed_a01_dual_process_pg16=True')==1
    patch=line[0]+"\n    with admin() as c:env['A02']['source_version_sha']=c.execute(\"SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',%s::text,%s::text,%s::text,'A02')::text,'UTF8')),'hex')\",(tenant,subject,root)).fetchone()[0]"
    a01.write_text(data.replace(line[0],patch,1).replace('managed_a01_dual_process_pg16=True','managed_a01_dual_to_a02_late_pg16=True',1))
if __name__=='__main__':install()
