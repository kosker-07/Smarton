"""GM v2 output checks through exact coordinator, no external provider."""
import copy,json,unittest
from dataclasses import replace
from internal.skills.gm_strategy_output import gm_reply_schema,normalize_gm_reply,POLICY_VERSION
from internal.skills.model_output import Usage
from internal.skills.role_execution import State,TransportReply
from internal.skills.loader import ContractDenied
from test_role_execution import Spy
from test_contracts import raw

def loc(tr,en):return {"tr":tr,"en":en}
def draft(s):
    ids=sorted(s.policy.evidence_ids)
    return {**copy.deepcopy(s.reply),"result_schema_version":2,"strategy":{
      "objective":loc("Organik görünürlüğü değerlendirmek","Evaluate organic visibility"),
      "recommendations":[{"title":loc("Ölçüm kalitesini incele","Review measurement quality"),
        "rationale":loc("Mevcut kanıtı karşılaştır ve ölçüm boşluklarını doğrula","Compare evidence and verify measurement gaps"),
        "channel":"analytics","proposed_work":"improve_measurement","metric":"sessions","horizon":"next_7_days","priority":"high","evidence_ids":ids}],
      "limitations":[loc("Sonuç garantisi veya harcama onayı yoktur","No guaranteed outcome or spending consent")]}}
class GMOutputTests(unittest.TestCase):
    def setUp(self):self.s=Spy();self.s.auth=replace(self.s.auth,policy_version=POLICY_VERSION)
    def test_exact_schema_and_real_coordinator_composition(self):
        doc=draft(self.s)
        self.s.transport_reply=TransportReply("COMPLETE",raw(doc),Usage(10,5,12))
        r=self.s.build(enable_gm_strategy_v2=True).execute(self.s.key)
        self.assertEqual(r.state,State.REVIEW_PENDING)
        out=json.loads(self.s.completions[0][1].output_bytes)
        self.assertEqual(out["result_schema_version"],2);self.assertEqual(out["strategy_state"],"DRAFT_REVIEW_REQUIRED")
        self.assertIs(out["execution_authorized"],False)
        self.assertEqual(out["strategy"]["objective"],doc["strategy"]["objective"])
        self.assertEqual(json.loads(self.s.transports[0].schema_json),gm_reply_schema(self.s.policy))
        self.assertEqual(len(self.s.transports),1)
    def test_distinct_authority_policy_required(self):
        for enabled,policy in ((False,POLICY_VERSION),(True,"policy-1")):
            s=Spy();s.auth=replace(s.auth,policy_version=policy)
            self.assertEqual(s.build(enable_gm_strategy_v2=enabled).execute(s.key).state,State.DENIED)
            self.assertEqual(s.transports,[])
    def test_legacy_role_has_no_v2_schema_change(self):
        s=Spy();self.assertEqual(s.build().execute(s.key).state,State.REVIEW_PENDING)
        self.assertEqual(json.loads(s.completions[0][1].output_bytes)["result_schema_version"],1)
    def test_forged_scope_and_schema_reject(self):
        d=draft(self.s)
        changes=[
         lambda x:x.update(execution_authorized=True),
         lambda x:x["strategy"].update(budget=999),
         lambda x:x["strategy"]["recommendations"][0].update(channel="paid_ad_campaign"),
         lambda x:x["strategy"]["recommendations"][0].update(proposed_work="publish"),
         lambda x:x["strategy"]["recommendations"][0].update(evidence_ids=["untrusted-evidence"]),
         lambda x:x["strategy"]["recommendations"][0].update(evidence_ids=sorted(self.s.policy.evidence_ids)[:-1]),
         lambda x:x["strategy"]["recommendations"][0].update(metric="guaranteed_revenue"),
         lambda x:x["strategy"]["recommendations"][0].update(title={"en":"Missing Turkish"}),
         lambda x:x["strategy"]["objective"].update(en="<script>alert(1)</script>"),
         lambda x:x["strategy"]["objective"].update(en="https://untrusted.example"),
         lambda x:x["strategy"]["objective"].update(en="sk-secret123456789"),
         lambda x:x["strategy"]["objective"].update(en="Bad\x00text"),
         lambda x:x["strategy"]["objective"].update(en="x"*281),
         lambda x:x["strategy"]["recommendations"].append(copy.deepcopy(x["strategy"]["recommendations"][0])),
         lambda x:x.update(proposed_actions=[]),
         lambda x:x.update(confidence=True)]
        for change in changes:
            x=copy.deepcopy(d);change(x)
            with self.subTest(change=change),self.assertRaises(ContractDenied):normalize_gm_reply(raw(x),self.s.policy,route="gpt-primary")
    def test_blocked_cannot_return_strategy(self):
        d=draft(self.s);d.update(status="BLOCKED",proposed_actions=[],next_task_proposals=[],blockers=["MISSING_EVIDENCE"])
        with self.assertRaises(ContractDenied):normalize_gm_reply(raw(d),self.s.policy,route="gpt-primary")
        d["strategy"]=None
        normalized=normalize_gm_reply(raw(d),self.s.policy,route="gpt-primary")
        self.assertEqual(normalized["strategy_state"],"BLOCKED");self.assertIsNone(normalized["strategy"])
    def test_missing_or_wrong_source_denied_before_model(self):
        for change in (lambda a:replace(a,role_job=replace(a.role_job,inputs=a.role_job.inputs[:-1])),
                       lambda a:replace(a,role_job=replace(a.role_job,inputs=(replace(a.role_job.inputs[0],tenant="foreign"),*a.role_job.inputs[1:])))):
            s=Spy();s.auth=change(replace(s.auth,policy_version=POLICY_VERSION))
            self.assertEqual(s.build(enable_gm_strategy_v2=True).execute(s.key).state,State.DENIED)
            self.assertEqual(s.transports,[])
if __name__=="__main__":unittest.main()
