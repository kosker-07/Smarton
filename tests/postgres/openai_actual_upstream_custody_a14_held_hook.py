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
    path=Path(__file__).with_name('openai_managed_a13_stage_positive_case.py')
    data=path.read_text()
    mark="        continue_a14(factory,admin,t,s,root,key,digest,proof,verdict,receipt,check)"
    assert data.count(mark)==1
    data=data.replace(mark,mark+"\n        from openai_actual_upstream_custody_case import verify\n        verify(admin,lambda n,a,b:check('after_A14_'+n,a,b))",1)
    path.write_text(data)
if __name__=='__main__':install()
