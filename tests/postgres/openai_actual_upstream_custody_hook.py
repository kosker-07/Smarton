"""Retain actual A01/A02/A13 accepted bytes for future exact GM lineage proof."""
from pathlib import Path
import os
from openai_a01_a02_a13_accepted_same_catalog_hook import install as prior
def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes'
    prior()
    folder=Path(__file__).resolve().parent
    patches=(
      ('openai_managed_a01_positive_broker_case.py','managed_response_actual_queue_accept_after_review','A01','raw_output'),
      ('openai_managed_a02_stage_positive_case.py','stage_A02_dual_actual_queue_accept_after_PASS','A02','raw_output'),
      ('openai_managed_a13_stage_positive_case.py','stage_A13_dual_exact_accepted_response_digest','A13','isolated.normalized'),
    )
    for p,label,role,raw in patches:
        path=folder/p;data=path.read_text()
        lines=[x for x in data.splitlines() if "check('"+label+"'" in x];assert len(lines)==1
        line=lines[0];indent=line[:len(line)-len(line.lstrip())]
        extra=indent+"from openai_actual_upstream_custody_case import capture\n"+indent+"capture(admin,key,'"+role+"',digest,"+raw+",check)"
        data=data.replace(line,line+"\n"+extra,1);path.write_text(data)
    path=folder/'openai_managed_a13_stage_positive_case.py';data=path.read_text()
    line=[x for x in data.splitlines() if "same_catalog_all_three_accepted" in x];assert len(line)==1
    # Call outside admin connection context to use fresh independent reads.
    marker="        print(json.dumps({'actual_A01_synthetic_wire_calls':1,'actual_A02_synthetic_wire_calls':1,'actual_A13_synthetic_wire_calls':1,'actual_external_provider_calls':0,'A02_output_accepted':True,'independent_A13_receipt':True,'A13_output_accepted':True}),flush=True)"
    assert data.count(marker)==1
    data=data.replace(marker,"        from openai_actual_upstream_custody_case import verify\n        verify(admin,check)\n"+marker,1)
    path.write_text(data)
if __name__=='__main__':install()
