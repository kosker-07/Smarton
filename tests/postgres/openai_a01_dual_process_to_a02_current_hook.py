"""Actual disposable A01 isolated broker + reviewer accepted -> late-bound A02 actual claim.
No A02 provider dispatch or live authorization.
"""
from pathlib import Path
from hashlib import sha256
import os,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A02_LATE_CURRENT_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    here=Path(__file__).resolve().parent;path=here/'openai_managed_a02_late_source_case.py'
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='c832caef89b1bade8bbf659c6e794b5692f3a201108480202efa7f7c2ba86831'
    marker="        check('late_A02_prior_A01_receipt_pins_still_exact',c.execute(\"SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()\").fetchone(),(True,True))"
    extra="\n    from openai_managed_a02_late_current_case import run as continue_claim\n    continue_claim(factory,admin,t,s,root,key,a2,req,p,job,plan,base,check)"
    text=raw.decode();assert text.count(marker)==1;path.write_text(text.replace(marker,marker+extra,1))
    from openai_a01_dual_process_to_a02_late_hook import install as dual_to_late
    dual_to_late()
    a01=here/'customer_strategy_manifest_a01_openai_case.py';data=a01.read_text()
    assert data.count('managed_a01_dual_to_a02_late_pg16=True')==1
    a01.write_text(data.replace('managed_a01_dual_to_a02_late_pg16=True','managed_a01_dual_to_a02_current_pg16=True',1))
if __name__=='__main__':install()
