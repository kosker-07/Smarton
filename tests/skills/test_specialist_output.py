"""Independent normalization, exact bytes and closed promotion tests."""
from dataclasses import replace
from hashlib import sha256
import importlib,json,os,tempfile,time,unittest
from unittest.mock import Mock
from internal.runtime.openai_specialist_shared_review import ROLE_IDS,POLICY_VERSION,MODEL,prepare_specialist_review,_module
from internal.runtime.specialist_output_promotion import (
    KINDS,ObservedSpecialistResponse,reconstruct_specialist_output,SpecialistResponseReviewer,SpecialistDraftPromoter,
)
from internal.runtime.worker_authority import PrivateDraftStore
from internal.skills.loader import ReviewedSkillLoader
from internal.skills.openai_transport import ResponseEvidence
from internal.skills.model_output import Usage
from internal.skills.role_execution import Authority,ApprovedEvidence,ExecutionKey,REVIEWED_MANIFEST,_json
from test_contracts import fixture_policy,raw,pin
from test_role_execution import reviewed_bytes

MODULES={"A03":"test_social_copy_draft","A06":"test_social_copy_draft","A07":"test_seo_aso_draft","A08":"test_seo_aso_draft",
         "A09":"test_role_artifact_geo_affiliate","A10":"test_role_artifact_geo_affiliate","A11":"test_paid_partnership_draft","A12":"test_paid_partnership_draft"}

def make_fixture(role,*,blocked=False,authority=None,manifest=None,content=None,evidence=None):
    if authority is None:
        manifest,content=reviewed_bytes()
        e=next(e for e in json.loads(manifest)["skills"] if e["roles"]==[role])
        contract=ReviewedSkillLoader(manifest,expected_sha256=REVIEWED_MANIFEST,content=content,audit=lambda _:True).load(role,e["skill"],e["version"],e["digest"])
        policy=fixture_policy(contract);k=ExecutionKey(policy.job.tenant,"fixture-subject","fixture-job-"+role,policy.job.actor_id,1)
        end=int(time.time())+300
        authority=Authority(k,role,contract.skill,contract.version,contract.digest,contract.envelope.digest,REVIEWED_MANIFEST,
            policy.job,POLICY_VERSION,"fixture-grant-"+role,1,"fixture-reserve-"+role,1,"operating","USD",100000,MODEL,"gpt-primary","openai",
            "fixture-idem-"+role,end,end,end,end,30000,512,"AUTHORIZED_PILOT",True,True,True,True,1,"model_inference","model_inference")
        def evidence(key,aid):
            if key!=k:return None
            v=next((x for x in authority.role_job.inputs if x.id==aid),None)
            return ApprovedEvidence(key.tenant,v.id,v.digest,v.kind.encode(),True,"openai",authority.scope_grant_id) if v else None
    plan=prepare_specialist_review(authority=authority,manifest=manifest,content=content,evidence=evidence,audit=lambda _:True)
    p=plan.policy
    reply=importlib.import_module(MODULES[role]).fixture_reply(p)
    if type(reply) is bytes:reply=json.loads(reply)
    if blocked:reply.update(status="BLOCKED",blockers=["MISSING_EVIDENCE"],proposed_actions=[],next_task_proposals=[],evidence_ids=[],artifact=None)
    rb=raw(reply);rid="resp_specialist_fixture_"+role
    response=raw({"status":"completed","model":MODEL,"id":rid,"output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":rb.decode()}]}],"usage":{"input_tokens":10,"output_tokens":5}})
    usage=Usage(10,5,15)
    normalized=_json(_module(role).normalize_specialist(rb,p,route=plan.request.route,usage=usage))
    ev=ResponseEvidence(plan.request.request_sha256,plan.payload_sha256,pin(rid.encode()),pin(response),pin(rb),MODEL,10,5,pin(("fixture-config-"+role).encode()))
    observed=ObservedSpecialistResponse(ev,pin(normalized),usage,"BLOCKED" if blocked else "REVIEW_PENDING")
    return dict(authority=authority,manifest=manifest,content=content,evidence=evidence,audit=lambda _:True,observed=observed,raw=response),normalized

class OutputTests(unittest.TestCase):
    def test_independent_normalizer_all_eight_and_blocked(self):
        for role in sorted(ROLE_IDS):
            for blocked in (False,True):
                with self.subTest(role=role,blocked=blocked):
                    args,exact=make_fixture(role,blocked=blocked);p=reconstruct_specialist_output(**args)
                    self.assertIsNotNone(p);self.assertEqual(p.normalized,exact)
                    self.assertIs(p.execution_authorized,False)
                    d=json.loads(exact)
                    self.assertEqual(d["role"],role)
                    self.assertEqual(d["status"],"BLOCKED" if blocked else "DRAFT")
                    self.assertEqual(d["artifact"],None) if blocked else self.assertEqual(d["artifact"]["kind"],KINDS[role])
                    if not blocked and role=="A06":self.assertNotEqual(KINDS[role],"A06_fact_checked_copy")
    def test_reconstruct_forgery_denied(self):
        for role in sorted(ROLE_IDS):
            args,exact=make_fixture(role);o=args["observed"];ev=o.evidence
            for name in ("request_sha256","payload_sha256","response_id_sha256","response_sha256","reply_sha256"):
                with self.subTest(role=role,field=name):
                    bad=replace(o,evidence=replace(ev,**{name:"0"*64}))
                    self.assertIsNone(reconstruct_specialist_output(**{**args,"observed":bad}))
            for bad in (replace(o,normalized_sha256="0"*64),replace(o,state="BLOCKED"),
                        replace(o,usage=Usage(11,5,15)),replace(o,usage=Usage(10,5,10**10))):
                self.assertIsNone(reconstruct_specialist_output(**{**args,"observed":bad}))
            self.assertIsNone(reconstruct_specialist_output(**{**args,"raw":args["raw"]+b" "}))
            self.assertIsNone(reconstruct_specialist_output(**{**args,"authority":replace(args["authority"],route="gpt-fallback")}))
    def test_private_store_exact_bytes_and_disabled_adapters_no_DB(self):
        args,exact=make_fixture("A09");p=reconstruct_specialist_output(**args);connect=Mock(side_effect=AssertionError("disabled"))
        reviewer=SpecialistResponseReviewer(connect,expected_database="fixture",body_sha256="1"*64,reviewer_actor="fixture-evidence")
        self.assertIsNone(reviewer.review(**args))
        with tempfile.TemporaryDirectory() as path:
            os.chmod(path,0o700);store=PrivateDraftStore(path)
            try:
                disabled=SpecialistDraftPromoter(connect,expected_database="fixture",body_sha256="2"*64,private_store=store)
                self.assertFalse(disabled.promote(p))
                self.assertEqual(os.listdir(path),[])
                self.assertTrue(store.put(p.key,p.observation.normalized_sha256,exact))
                self.assertTrue(store.contains(p.key,p.observation.normalized_sha256))
                self.assertFalse(store.contains(p.key,"0"*64))
            finally:store.close()
        connect.assert_not_called()

if __name__=="__main__":unittest.main()
