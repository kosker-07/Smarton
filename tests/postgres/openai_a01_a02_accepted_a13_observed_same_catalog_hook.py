"""Actual same catalog: accepted A01 and A02 then protected A13 observation.
Prior A13 independent plan remains predecessor-free; only this fixture's
assertion changes from A02 RUNNING to actual A02 ACCEPTED. No external calls.
"""
from pathlib import Path
from hashlib import sha256
import os
from unittest.mock import patch
import openai_managed_a13_stage_positive_case as a13
import openai_managed_a02_stage_positive_case as a02
import openai_a02_dual_process_accepted_hook as accepted_a02

def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A13_STAGE_WIRE_DISPOSABLE_ONLY')=='yes'
    folder=Path(__file__).resolve().parent
    p=folder/'openai_managed_a02_stage_positive_case.py';assert sha256(p.read_bytes()).hexdigest()=='e34dc422126347c2f9e4c762727fc852d583b59bdefd1b4c55cc1ea70208d601'
    p=folder/'openai_managed_a13_stage_positive_case.py';assert sha256(p.read_bytes()).hexdigest()=='de5890c43e754fa0cd42267eed9af681823fc4a2fca925c44fddafb9a7ac5556'
    p=folder/'openai_managed_a13_late_source_case.py';assert sha256(p.read_bytes()).hexdigest()=='3156154a50787fced74150106e4e5582491d30a213454f30b8b688d1487426aa'
    # Install A13 fixture wiring, including both immutable initial markers.
    a13.install()
    # The existing A02 dual process hook patches its positive fixture. Replace
    # only its installer tail so A02 stage setup is not applied twice.
    def install_a02_once():
        path=folder/'openai_managed_a02_stage_broker_case.py'
        data=path.read_text()
        marker="        process(True,'consumed')"
        extra="        from openai_managed_a02_stage_positive_case import run as continue_wire\n        continue_wire(factory,admin,t,s,j,ep,key,a,req,p,root,launch,plan,source,check)\n        return\n"
        assert data.count(marker)==1;path.write_text(data.replace(marker,extra+marker,1))
    with patch.object(a02,'install',install_a02_once):
        accepted_a02.install()
    path=folder/'openai_managed_a13_late_source_case.py'
    data=path.read_text()
    marker=[x for x in data.splitlines() if "late_A13_actual_A02_not_accepted" in x];assert len(marker)==1 and marker[0].endswith(",'RUNNING')")
    data=data.replace(marker[0],marker[0].replace("late_A13_actual_A02_not_accepted","late_A13_actual_A02_already_accepted").replace(",'RUNNING')",",'ACCEPTED')"),1);path.write_text(data)
    path=folder/'openai_managed_a13_stage_positive_case.py';data=path.read_text()
    marker="for path in ('customer_strategy_manifest_openai_a02_stage_wire_private_grants.proposal.sql','customer_strategy_manifest_openai_a02_response_review.proposal.sql','customer_strategy_manifest_openai_a13_response_review.proposal.sql'):"
    assert data.count(marker)==1
    data=data.replace(marker,"for path in ('customer_strategy_manifest_openai_a13_response_review.proposal.sql',):",1)
    marker="        prior=c.execute(\"SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.manifest_broker_response_reviewed x\").fetchone()[0]"
    assert data.count(marker)==1
    data=data.replace(marker,marker+"\n        prior_a02=c.execute(\"SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.manifest_stage_a02_response_reviewed x\").fetchone()[0]\n        prior_a02_queue=c.execute(\"SELECT q.state,q.draft_sha256 FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key) WHERE m.request_key=%s AND m.stage='A02'\",(root,)).fetchone()\n        check('same_catalog_A02_accepted_before_A13',(prior_a02 is not None,prior_a02_queue[0]),(True,'ACCEPTED'))",1)
    marker="        print(json.dumps({'actual_A01_synthetic_wire_calls':1,'actual_A13_synthetic_wire_calls':1,'actual_external_provider_calls':0,'independent_A13_receipt':False,'A13_output_accepted':False}),flush=True)"
    extra="        with admin() as c:\n            check('same_catalog_A02_receipt_unchanged_after_A13',c.execute(\"SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.manifest_stage_a02_response_reviewed x\").fetchone()[0],prior_a02)\n            check('same_catalog_A02_accepted_unchanged_after_A13',c.execute(\"SELECT q.state,q.draft_sha256 FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key) WHERE m.request_key=%s AND m.stage='A02'\",(root,)).fetchone(),prior_a02_queue)\n        print(json.dumps({'actual_A01_synthetic_wire_calls':1,'actual_A02_synthetic_wire_calls':1,'actual_A13_synthetic_wire_calls':1,'actual_external_provider_calls':0,'A02_output_accepted':True,'independent_A13_receipt':False,'A13_output_accepted':False}),flush=True)"
    assert data.count(marker)==1;path.write_text(data.replace(marker,extra,1))
if __name__=='__main__':install()
