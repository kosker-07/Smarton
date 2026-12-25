"""Same-catalog actual three accepted output custody + A14 late-source HELD."""
from pathlib import Path
from unittest.mock import patch
import os
import openai_a01_a02_a13_accepted_same_catalog_hook as accepted
import openai_actual_upstream_custody_hook as custody
import openai_managed_a14_late_actual_case as a14
def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes'
    with patch.object(accepted,'install',custody.install):
        a14.install()
    manifest=Path(__file__).with_name('customer_strategy_manifest_a01_openai_case.py')
    raw=manifest.read_text();line=[x for x in raw.splitlines() if "env['A14']['source_version_sha']=c.execute" in x];assert len(line)==1
    seed=line[0].replace("env['A14']","env['GM']").replace("'A14')","'GM')")
    manifest.write_text(raw.replace(line[0],line[0]+'\n'+seed,1))
    path=Path(__file__).with_name('openai_managed_a13_stage_positive_case.py')
    data=path.read_text()
    mark="        continue_a14(factory,admin,t,s,root,key,digest,proof,verdict,receipt,check)"
    assert data.count(mark)==1
    data=data.replace(mark,mark+"\n        from openai_actual_upstream_custody_case import verify\n        verify(admin,lambda n,a,b:check('after_A14_'+n,a,b))\n        from gm_actual_same_catalog_sources import project\n        check('GM_exact_sources_before_A14_accepted_fail_closed',project(admin,t,s,root),None)\n        with admin() as c:\n            check('GM_initial_immutable_late_seed_exact',c.execute(\"SELECT envelope->'GM'->>'source_version_sha'=encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',tenant_id,subject,request_key,'GM')::text,'UTF8')),'hex') FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)\",(t,s,root)).fetchone(),(True,))",1)
    path.write_text(data)
if __name__=='__main__':install()
