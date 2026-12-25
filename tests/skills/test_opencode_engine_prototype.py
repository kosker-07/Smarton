import json, unittest
from dataclasses import replace
from test_role_execution import reviewed_bytes,NOW
from test_contracts import fixture_policy, raw
from test_seo_aso_draft import fixture_reply
from internal.skills.loader import ReviewedSkillLoader
from internal.skills.role_execution import Authority, ExecutionKey, ApprovedEvidence, REVIEWED_MANIFEST,_sha,_json
from internal.skills.model_output import Usage
from internal.runtime.openai_specialist_shared_review import prepare_specialist_review
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.runtime.opencode_engine_prototype import *

class Gate:
    def __init__(self,a):self.a=a;self.used=False;self.term=[];self.deny=False
    def current(self,k):return self.a if k.tenant==self.a.tenant else None
    def consume(self,a):
        if self.used or self.deny:return False
        self.used=True;return True
    def terminal(self,a,state,digest):self.term.append((state,digest));return True
class TestOptionalEngine(unittest.TestCase):
    def setUp(self):
        m,c=reviewed_bytes();e=next(x for x in json.loads(m)["skills"] if x["roles"]==["A07"])
        contract=ReviewedSkillLoader(m,expected_sha256=REVIEWED_MANIFEST,content=c,audit=lambda _:True).load("A07",e["skill"],e["version"],e["digest"])
        p=fixture_policy(contract);key=ExecutionKey(p.job.tenant,"subject","job",p.job.actor_id,1)
        self.a=Authority(key,"A07",contract.skill,contract.version,contract.digest,contract.envelope.digest,REVIEWED_MANIFEST,p.job,
            "specialist-draft-v1","grant",1,"reserve",1,"operating","USD",40000,"gpt-approved-test","gpt-primary","openai",
            "idem",NOW+100,NOW+100,NOW+100,NOW+100,30000,512,"AUTHORIZED_PILOT",True,True,True,True,1,"model_inference","model_inference")
        def evidence(k,aid):
            x=next(x for x in p.job.inputs if x.id==aid)
            return ApprovedEvidence(k.tenant,x.id,x.digest,x.kind.encode(),True,"openai","grant")
        plan=prepare_specialist_review(authority=self.a,manifest=m,content=c,evidence=evidence,audit=lambda _:True,clock=lambda:NOW)
        self.p=plan.policy;self.r=plan.request
    def fixture(self,engine="opencode_gpt",changes=None,replychange=None):
        a=self.a;k=a.key;prov="openai" if engine=="opencode_gpt" else "anthropic"
        model="gpt-fixture-test" if prov=="openai" else "claude-fixture-test"
        scope=_sha(_json([prov,k.tenant,k.subject,k.job_id,a.scope_grant_id,[e.sha256 for e in self.r.evidence]]))
        v=EngineApproval(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,engine,prov,model,MOCK_VERSION,self.r.request_sha256,
            exact_request_shape_sha256(self.r),"reserve",1,"synthetic_mock_only","grant",True,scope,NOW+90,30000,512,31000,1000000,1000000,40000,True)
        if changes:v=replace(v,**changes)
        rr=fixture_reply(self.p);rr=rr if type(rr) is bytes else raw(rr)
        reply=MockReply(engine,prov,model,self.r.request_sha256,rr,Usage(10,5,15))
        if replychange:reply=replace(reply,**replychange)
        g=Gate(v);b=MockSDKBoundary(reply)
        return g,b
    def run_case(self,g,b,engine="opencode_gpt",enabled=True):
        return OpenCodeEnginePrototype(g,b,enabled=enabled,clock=lambda:NOW).execute(selected=engine,authority=self.a,policy=self.p,request=self.r)
    def test_direct_default_unchanged(self):
        g,b=self.fixture();self.assertEqual(self.run_case(g,b,engine=None).state,"DIRECT_UNCHANGED");self.assertEqual(b.calls,0)
    def test_disabled_default(self):
        g,b=self.fixture();self.assertEqual(self.run_case(g,b,enabled=False).state,"NOT_SENT");self.assertEqual(b.calls,0)
    def test_both_optional_exact_drafts_and_duplicate(self):
        for engine in OPTIONAL:
            g,b=self.fixture(engine);r=self.run_case(g,b,engine)
            self.assertEqual(r.state,"REVIEW_PENDING");self.assertFalse(r.execution_authorized)
            self.assertEqual(r.output_sha,_sha(r.normalized));self.assertEqual(b.calls,1)
            self.assertEqual(self.run_case(g,b,engine).state,"NOT_SENT");self.assertEqual(b.calls,1)
    def test_scope_route_model_version_budget_revocation_denied(self):
        for change in ({"tenant":"other"},{"job_id":"other"},{"worker":"other"},{"generation":2},{"provider":"anthropic"},
                       {"model":"claude-fixture-bad"},{"version":"unreviewed"},{"credential_generation":0},{"auth_mode":"shared_subscription"},
                       {"provider_input_approved":False},{"source_scope_sha":"0"*64},{"budget_microusd":1},{"expires_at":NOW},
                       {"context_limit":1},{"request_sha":"0"*64},{"enabled":False},{"reservation_id":"other"}):
            g,b=self.fixture(changes=change);self.assertEqual(self.run_case(g,b).state,"DENIED",change);self.assertEqual(b.calls,0)
    def test_tools_provider_outage_usage_or_output_rejected_no_fallback(self):
        for change in ({"tools":("bash",)},{"tools":("read",)},{"status":"OUTAGE"},{"provider":"anthropic"},{"model":"other"},
                       {"raw":b'{"execution_authorized":true}'},{"usage":Usage(10,5,14)},{"usage":Usage(30001,5,30006)}):
            g,b=self.fixture(replychange=change);self.assertEqual(self.run_case(g,b).state,"UNKNOWN_EXTERNAL",change)
            self.assertEqual(self.run_case(g,b).state,"NOT_SENT");self.assertEqual(b.calls,1)
    def test_unknown_selector(self):
        g,b=self.fixture();self.assertEqual(self.run_case(g,b,engine="automatic").state,"DENIED");self.assertEqual(b.calls,0)
if __name__=="__main__":unittest.main()
