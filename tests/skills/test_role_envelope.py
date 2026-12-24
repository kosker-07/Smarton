"""Reviewed role envelope, strict typed trusted job refs, no real activation."""
import json
import unittest
from dataclasses import replace
from pathlib import Path
from internal.skills.loader import ContractDenied,ReviewedSkillLoader
from internal.skills.role_envelope import ArtifactInput,Handoff,RoleJob
from internal.skills.model_output import normalize_reply,OutputPolicy
from test_contracts import Harness,raw,pin,fixture_policy

class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.h=Harness();self.entry=self.h.add("fixture");self.contract=self.h.load(self.entry)
        self.policy=fixture_policy(self.contract,next_task=True)
    def role(self,role):
        index=json.loads((Path(__file__).resolve().parents[2]/"internal/skills/candidates/index.json").read_bytes())
        e=next(x for x in index["candidates"] if x["role"]==role)
        path=Path(__file__).resolve().parents[2]/"internal/skills/candidates"/(e["skill"]+".json")
        doc=json.loads(path.read_bytes())
        h=Harness();entry=h.add("fixture-"+role,role=role,steps=tuple(doc["steps"]),actions=tuple(doc["allowed_proposals"]))
        return fixture_policy(h.load(entry,role))
    def test_historical_manifest_v1_never_auto_upgrades(self):
        blob=raw({"schema":1,"skills":self.h.entries})
        with self.assertRaisesRegex(ContractDenied,"historical_manifest_not_runtime"):
            ReviewedSkillLoader(blob,expected_sha256=pin(blob),content=self.h.content,audit=lambda _:True)
    def test_envelope_receipt_cannot_repin_metadata(self):
        e=self.entry
        doc=json.loads(self.h.content[e["role_envelope_sha256"]])
        doc["handoff_roles"].append("outside")
        blob=raw(doc);e["role_envelope_sha256"]=pin(blob);self.h.content[pin(blob)]=blob
        with self.assertRaisesRegex(ContractDenied,"review_receipt"):self.h.load(e)
    def test_even_fresh_fake_receipt_cannot_expand_static_envelope(self):
        e=self.entry
        doc=json.loads(self.h.content[e["role_envelope_sha256"]]);doc["acceptance"]=[]
        blob=raw(doc);e["role_envelope_sha256"]=pin(blob);self.h.content[pin(blob)]=blob
        receipt=json.loads(self.h.content[e["review"]["receipt_sha256"]]);receipt["role_envelope_sha256"]=pin(blob)
        raw_receipt=raw(receipt);e["review"]["receipt_sha256"]=pin(raw_receipt);self.h.content[pin(raw_receipt)]=raw_receipt
        with self.assertRaisesRegex(ContractDenied,"role_envelope"):self.h.load(e)
    def test_missing_or_tampered_envelope_content_denied(self):
        self.h.content[self.entry["role_envelope_sha256"]]=b"{}"
        with self.assertRaisesRegex(ContractDenied,"content_pin"):self.h.load(self.entry)
    def test_required_input_missing_all_roles(self):
        for role in ["GM",*(f"A{i:02}" for i in range(1,16))]:
            with self.subTest(role=role):
                p=self.role(role)
                kind=next(x[0] for x in p.contract.envelope.inputs if x[3])
                inputs=tuple(x for x in p.job.inputs if x.kind!=kind)
                with self.assertRaisesRegex(ContractDenied,"required_artifact"):
                    replace(p,job=replace(p.job,inputs=inputs))
    def test_cold_start_competitor_current_evidence_without_prior_profile(self):
        p=self.role("A01")
        prior=next(x for x in p.job.inputs if x.kind=="prior_competitor_profile")
        cold_inputs=tuple(x for x in p.job.inputs if x is not prior)
        cold=replace(p,job=replace(p.job,inputs=cold_inputs),
            evidence_ids=frozenset(x.id for x in cold_inputs),artifact_hashes=frozenset(x.digest for x in cold_inputs))
        doc=dict(result_schema_version=1,status="DRAFT",evidence_ids=sorted(cold.evidence_ids),
                 proposed_actions=[{"action":"draft_competitor_profile","artifact_hash":cold_inputs[0].digest}],
                 artifact_hashes=[cold_inputs[0].digest],confidence=.6,blockers=[],next_task_proposals=[])
        result=normalize_reply(raw(doc),cold,route="gpt-primary")
        self.assertEqual(result["status"],"DRAFT")
        self.assertNotIn(prior.id,result["evidence_ids"])
        # Missing history cannot be cited as if it existed.
        doc["evidence_ids"].append(prior.id)
        with self.assertRaises(ContractDenied):normalize_reply(raw(doc),cold,route="gpt-primary")
        # A supplied prior profile still requires exact same-tenant A01
        # provenance, authenticated producer and verified artifact status.
        for change,reason in (({"producer_role":"A02"},"artifact_provenance"),
            ({"producer_id":None},"artifact_provenance"),({"provenance":"MODEL_TEXT"},"artifact_provenance"),
            ({"tenant":"different"},"artifact_scope"),({"verified":False},"artifact_scope")):
            inputs=tuple(replace(x,**change) if x is prior else x for x in p.job.inputs)
            with self.subTest(change=change),self.assertRaisesRegex(ContractDenied,reason):
                replace(p,job=replace(p.job,inputs=inputs))
    def test_wrong_type_provenance_tenant_and_unverified_input(self):
        p=self.policy;item=p.job.inputs[0]
        for change,reason in (({"kind":"forged_kind"},"artifact_scope"),({"tenant":"other-tenant"},"artifact_scope"),
                              ({"verified":False},"artifact_scope"),({"provenance":"MODEL_TEXT"},"artifact_provenance"),
                              ({"digest":"not-a-sha"},"artifact_scope")):
            with self.subTest(change=change),self.assertRaisesRegex(ContractDenied,reason):
                replace(p,job=replace(p.job,inputs=(replace(item,**change),*p.job.inputs[1:])))
    def test_wrong_agent_producer_denied(self):
        p=self.policy;a=next(x for x in p.job.inputs if x.kind=="A01_competitor_profile")
        inputs=tuple(replace(x,producer_role="A11") if x is a else x for x in p.job.inputs)
        with self.assertRaisesRegex(ContractDenied,"artifact_provenance"):replace(p,job=replace(p.job,inputs=inputs))
    def test_handoff_id_and_role_must_be_bound(self):
        p=self.role("A06")
        with self.assertRaisesRegex(ContractDenied,"handoff_scope"):
            replace(p,next_task_ids=frozenset({"new-task"}))
        with self.assertRaisesRegex(ContractDenied,"handoff_scope"):
            replace(p,next_task_ids=frozenset({"new-task"}),job=replace(p.job,handoffs=(Handoff("new-task","A10"),)))
        self.assertIsInstance(replace(p,next_task_ids=frozenset({"new-task"}),
                 job=replace(p.job,handoffs=(Handoff("new-task","A15"),))),OutputPolicy)
    def test_model_must_cite_every_required_artifact(self):
        p=self.policy
        doc=dict(result_schema_version=1,status="DRAFT",evidence_ids=[p.job.inputs[0].id],proposed_actions=[],
                 artifact_hashes=[],confidence=.8,blockers=[],next_task_proposals=[])
        with self.assertRaisesRegex(ContractDenied,"draft_evidence"):normalize_reply(raw(doc),p,route="gpt-primary")
    def test_forged_independent_verdict_cannot_enable(self):
        p=self.role("A03")
        a=next(x for x in p.job.inputs if x.kind=="A15_exact_artifact_verdict")
        for change,reason in (({"reviewer_id":a.producer_id},"independent_verdict"),
                              ({"verdict":"DRAFT"},"independent_verdict"),
                              ({"target_sha256":"f"*64},"independent_verdict_target"),
                              ({"target_sha256":p.job.inputs[0].digest},"independent_verdict_target"),
                              ({"producer_role":"A06"},"artifact_provenance")):
            inputs=tuple(replace(x,**change) if x is a else x for x in p.job.inputs)
            with self.subTest(change=change),self.assertRaisesRegex(ContractDenied,reason):
                replace(p,job=replace(p.job,inputs=inputs))
    def test_verdict_must_bind_actual_authenticated_target_producer(self):
        p=self.role("A03")
        target=next(x for x in p.job.inputs if x.kind=="A06_fact_checked_copy")
        verdict=next(x for x in p.job.inputs if x.kind=="A15_exact_artifact_verdict")
        for change,reason in (({"producer_id":"claimed-other-producer"},"independent_verdict_producer"),
            ({"producer_id":"claimed-other-producer","reviewer_id":target.producer_id},"independent_verdict_producer"),
            ({"producer_id":target.producer_id,"reviewer_id":target.producer_id},"independent_verdict")):
            inputs=tuple(replace(x,**change) if x is verdict else x for x in p.job.inputs)
            with self.subTest(change=change),self.assertRaisesRegex(ContractDenied,reason):
                replace(p,job=replace(p.job,inputs=inputs))
        inputs=tuple(replace(x,producer_id=None) if x is target else x for x in p.job.inputs)
        with self.assertRaisesRegex(ContractDenied,"artifact_provenance"):
            replace(p,job=replace(p.job,inputs=inputs))
    def test_social_optional_media_withheld_without_independent_verdict_set(self):
        p=self.role("A03")
        for kind,role in (("A04_approved_image_artifact","A04"),("A05_approved_video_artifact","A05")):
            media=ArtifactInput(kind,p.job.tenant,kind,pin(kind.encode()),"AGENT_ARTIFACT",role,True,producer_id="media-producer")
            with self.subTest(role=role),self.assertRaisesRegex(ContractDenied,"optional_media_review_required"):
                replace(p,job=replace(p.job,inputs=(*p.job.inputs,media)))
    def test_a15_test_evidence_exact_target_and_acting_reviewer_independence(self):
        p=self.role("A15")
        target=next(x for x in p.job.inputs if x.kind=="immutable_artifact_version")
        evidence=next(x for x in p.job.inputs if x.kind=="exact_test_evidence")
        for bad in (None,"b"*64):
            inputs=tuple(replace(x,target_sha256=bad) if x is evidence else x for x in p.job.inputs)
            with self.subTest(bad=bad),self.assertRaisesRegex(ContractDenied,"test_evidence_target"):
                replace(p,job=replace(p.job,inputs=inputs))
        with self.assertRaisesRegex(ContractDenied,"self_review"):
            replace(p,job=replace(p.job,actor_id=target.producer_id))
    def test_a15_review_only_exact_target_and_responsible_producer(self):
        p=self.role("A15");target=next(x for x in p.job.inputs if x.kind=="immutable_artifact_version")
        other=next(x for x in p.job.inputs if x is not target)
        doc=dict(result_schema_version=1,status="DRAFT",evidence_ids=sorted(p.evidence_ids),
                 proposed_actions=[{"action":"review_exact_artifact","artifact_hash":other.digest}],
                 artifact_hashes=[other.digest],confidence=.8,blockers=[],next_task_proposals=[])
        with self.assertRaisesRegex(ContractDenied,"proposal_scope"):normalize_reply(raw(doc),p,route="gpt-primary")
        doc["proposed_actions"][0]["artifact_hash"]=target.digest;doc["artifact_hashes"]=[target.digest]
        self.assertEqual(normalize_reply(raw(doc),p,route="gpt-primary")["status"],"DRAFT")
        doc["status"]="PASS"
        with self.assertRaisesRegex(ContractDenied,"output_status"):normalize_reply(raw(doc),p,route="gpt-primary")
        with self.assertRaisesRegex(ContractDenied,"handoff_scope"):
            replace(p,next_task_ids=frozenset({"rework"}),job=replace(p.job,handoffs=(Handoff("rework","A11"),)))
        self.assertIsInstance(replace(p,next_task_ids=frozenset({"rework"}),
                 job=replace(p.job,handoffs=(Handoff("rework","A06"),))),OutputPolicy)
