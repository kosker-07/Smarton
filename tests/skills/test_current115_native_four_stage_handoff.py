"""Fresh115 native prospective envelope and handoff guard; offline only."""
import os,time,unittest
from dataclasses import replace
from unittest.mock import Mock,patch
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from tests.deploy.current115_native_four_stage_handoff import assemble,prepare_manifest,AcceptedUpstreamCustody,STAGES
class NativeChainTests(unittest.TestCase):
    def setUp(self):
        self.now=int(time.time())
        cfg=OpenAIReviewedConfiguration("fixture-tenant","openai","gpt-approved-test","a"*64,"b"*64,2000,1000,1000000,1000000,self.now+600)
        self.cfg={r:cfg for r in STAGES};self.cfg["GM"]=replace(cfg,context_tokens=10000)
        self.a01=dict(provider="openai",model="gpt-approved-test",config_sha=cfg.commitment(),credential_ref="fixture-ref",credential_generation=1,
                      source_version_sha="c"*64,purpose="strategy-draft:A01",cap_micro=10000,execution_plan_sha="d"*64)
        self.args=dict(tenant="fixture-tenant",a01=self.a01,configurations=self.cfg,caps={r:10000 for r in STAGES},
          markers={r:hex(i+1)[2:]*64 for i,r in enumerate(STAGES[1:])},owner_cap=50000,now=self.now)
    def test_exact_immutable_candidate_shape(self):
        e=assemble(**self.args)
        self.assertEqual(e["A01"],self.a01);self.assertEqual(set(e),set(STAGES))
        self.assertEqual(e["GM"]["config_sha"],self.cfg["GM"].commitment())
        for r in STAGES[1:]:
            self.assertEqual(e[r]["source_version_sha"],self.args["markers"][r])
            self.assertNotIn("execution_plan_sha",e[r]);self.assertEqual(e[r]["credential_ref"],"fixture-ref")
    def test_wrong_scope_or_caps_or_profile_rejected(self):
        for changes in ({"owner_cap":49999},{"markers":{"A02":"1"*64}},{"markers":{r:"1"*64 for r in STAGES[1:]}},
                        {"a01":{**self.a01,"credential_ref":"ref-unbound-fixture-A01"}},
                        {"a01":{**self.a01,"config_sha":"0"*64}},
                        {"configurations":{**self.cfg,"GM":self.cfg["A01"]}},
                        {"configurations":{**self.cfg,"A13":replace(self.cfg["A13"],model="gpt-4.1-mini")}},
                        {"configurations":{**self.cfg,"A14":replace(self.cfg["A14"],tenant="other")}},
                        {"configurations":{**self.cfg,"A02":replace(self.cfg["A02"],expires_at=self.now)}}):
            with self.subTest(): 
                with self.assertRaises(ValueError):assemble(**{**self.args,**changes})
    def test_default_off_no_database_or_private_custody(self):
        db=Mock(side_effect=AssertionError("must stay off"))
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(ValueError):
                prepare_manifest(admin=db,tenant="fixture",subject="subject",request="a"*48,request_sha="0"*64,a01={},execution={},configurations={},caps={},owner_cap=1)
            with self.assertRaises(ValueError):
                AcceptedUpstreamCustody(admin=db,tenant="fixture",subject="subject",request="a"*48,request_sha="0"*64,manifest_sha="0"*64)
        db.assert_not_called()
if __name__=="__main__":unittest.main()
