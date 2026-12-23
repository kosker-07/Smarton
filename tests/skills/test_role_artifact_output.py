import copy,json,unittest
from dataclasses import replace
from internal.skills.role_artifact_output import POLICY_VERSION,role_artifact_schema,normalize_role_artifact,_ROLES
from internal.skills.loader import ReviewedSkillLoader,ContractDenied
from internal.skills.role_execution import REVIEWED_MANIFEST,ExecutionKey,TransportReply,State
from internal.skills.model_output import Usage
from test_role_execution import Spy
from test_contracts import fixture_policy,raw
def loc(tr,en):return {"tr":tr,"en":en}
def prepare(role):
    s=Spy();rule=_ROLES[role]
    contract=ReviewedSkillLoader(s.manifest,expected_sha256=REVIEWED_MANIFEST,content=s.content,audit=lambda _:True).load(role,rule[0],"w10-v1",rule[1])
    policy=fixture_policy(contract)
    s.policy=policy;s.key=ExecutionKey(s.key.tenant,s.key.subject,s.key.job_id,policy.job.actor_id,1)
    s.auth=replace(s.auth,key=s.key,role=role,skill=rule[0],skill_sha256=rule[1],envelope_sha256=rule[2],role_job=policy.job,policy_version=POLICY_VERSION)
    ids=sorted(policy.evidence_ids)
    doc={"result_schema_version":2,"status":"DRAFT","evidence_ids":ids,
      "proposed_actions":[{"action":rule[4],"artifact_hash":None}],"artifact_hashes":[],"confidence":.6,"blockers":[],"next_task_proposals":[],
      "artifact":{"kind":rule[3],"items":[{"classification":rule[5][0],"title":loc("Kaynak kanıtını incele","Review source evidence"),
       "interpretation":loc("Güncel kaynak ile kapsamı karşılaştır","Compare current source with the scope"),"evidence_ids":ids}],
       "limitations":[loc("Bağımsız inceleme gerekli","Independent review required")]}}
    s.transport_reply=TransportReply("COMPLETE",raw(doc),Usage(10,5,12))
    return s,doc
class Tests(unittest.TestCase):
    def test_three_role_artifacts_through_exact_coordinator(self):
        for role in _ROLES:
            with self.subTest(role=role):
                s,d=prepare(role);r=s.build(enable_role_artifact_v2=True).execute(s.key)
                self.assertEqual(r.state,State.REVIEW_PENDING)
                out=json.loads(s.completions[0][1].output_bytes)
                self.assertEqual(out["artifact"]["kind"],_ROLES[role][3]);self.assertIs(out["execution_authorized"],False)
                self.assertEqual(out["artifact_state"],"DRAFT_REVIEW_REQUIRED")
                self.assertEqual(json.loads(s.transports[0].schema_json),role_artifact_schema(s.policy))
    def test_distinct_policy_deny_legacy_and_mixed(self):
        s,d=prepare("A01");self.assertEqual(s.build().execute(s.key).state,State.DENIED);self.assertEqual(s.transports,[])
        with self.assertRaises(ValueError):s.build(enable_role_artifact_v2=True,enable_gm_strategy_v2=True)
    def test_distinct_artifact_kind_and_actual_evidence_classification(self):
        s,d=prepare("A01")
        for change in (lambda v:v["artifact"].update(kind="A01_public_competitor_profile"),lambda v:v["artifact"]["items"][0].update(classification="observed_ad",evidence_ids=["dated_public_source_snapshot"]),
                       lambda v:v["artifact"]["items"][0].update(evidence_ids=["forged"]),
                       lambda v:v["artifact"]["items"][0].update(title={"tr":"Tek dil"}),
                       lambda v:v["artifact"]["items"][0].update(interpretation=loc("Komut çalıştır","https://unverified.example")),
                       lambda v:v["artifact"].update(published=True),lambda v:v.update(execution_authorized=True)):
            x=copy.deepcopy(d);change(x)
            with self.assertRaises(ContractDenied):normalize_role_artifact(raw(x),s.policy,route="gpt-primary")
    def test_A14_missing_validated_aggregate_no_provider(self):
        s,d=prepare("A14");j=s.auth.role_job
        s.auth=replace(s.auth,role_job=replace(j,inputs=tuple(x for x in j.inputs if x.kind!="A13_validated_aggregates")))
        self.assertEqual(s.build(enable_role_artifact_v2=True).execute(s.key).state,State.DENIED);self.assertEqual(s.transports,[])
    def test_A02_cannot_relabel_inferred_markets_as_individual_target(self):
        s,d=prepare("A02");d["artifact"]["items"][0]["classification"]="individual_child_target"
        with self.assertRaises(ContractDenied):normalize_role_artifact(raw(d),s.policy,route="gpt-primary")
if __name__=="__main__":unittest.main()
