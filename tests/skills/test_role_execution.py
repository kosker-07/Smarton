"""Exact independently reviewed inert manifest + synthetic trusted spies only.

No provider credentials or external requests. Fake repository demonstrates
the coordinator contract but does not prove durable production storage.
"""
import json
import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Lock,Barrier
from concurrent.futures import ThreadPoolExecutor
from internal.skills.loader import ReviewedSkillLoader
from internal.skills.model_output import Usage
from internal.skills.role_execution import (
    REVIEWED_MANIFEST,Authority,ApprovedEvidence,AttemptClaim,AuditEvent,ExecutionKey,
    RoleExecutionCoordinator,State,TransportReply,
)
from test_contracts import fixture_policy,raw,pin

ROOT=Path(__file__).resolve().parents[2]/"internal/skills"
NOW=1797000000

def reviewed_bytes():
    directory=ROOT/"static_envelope_review";manifest=(directory/"manifest.json").read_bytes()
    content={}
    for e in json.loads(manifest)["skills"]:
        for path in (ROOT/"candidates"/(e["skill"]+".json"),ROOT/"candidates"/(e["skill"]+".envelope.json"),
                     directory/(e["roles"][0]+".receipt.json")):
            data=path.read_bytes();content[pin(data)]=data
    return manifest,content

class Spy:
    def __init__(self):
        self.lock=Lock();self.claimed=set();self.events=[];self.completions=[];self.transports=[];self.audit_records=[]
        self.audit_fail_stage=None;self.finish_ok=True;self.claim_mode="good";self.now=NOW
        self.manifest,self.content=reviewed_bytes()
        contract=ReviewedSkillLoader(self.manifest,expected_sha256=REVIEWED_MANIFEST,content=self.content,
                    audit=lambda _:True).load("GM","marketing-marketing-plan","w10-v1",
                    "ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30")
        self.policy=fixture_policy(contract,next_task=True)
        self.key=ExecutionKey("fixture-tenant","fixture-subject","job-1",self.policy.job.actor_id,1)
        self.auth=Authority(self.key,contract.role,contract.skill,contract.version,contract.digest,
            contract.envelope.digest,REVIEWED_MANIFEST,self.policy.job,"policy-1","grant-1",1,
            "reserve-1",1,"operating","USD",1000,"gpt-fixture","gpt-primary","openai",
            "idempotency-1",NOW+60,NOW+60,NOW+60,NOW+60,1000,1000,
            "AUTHORIZED_PILOT",True,True,True,True,1,"model_inference","model_inference")
        self.reply=dict(result_schema_version=1,status="DRAFT",evidence_ids=sorted(self.policy.evidence_ids),
            proposed_actions=[{"action":"draft_strategy","artifact_hash":None}],
            artifact_hashes=[],confidence=.8,blockers=[],next_task_proposals=["copy-next"])
        self.transport_reply=TransportReply("COMPLETE",raw(self.reply),Usage(10,5,12))
    def current(self,key):
        self.events.append("current");return self.auth
    def evidence(self,key,artifact_id):
        self.events.append("evidence")
        item=next(x for x in self.auth.role_job.inputs if x.id==artifact_id)
        return ApprovedEvidence(key.tenant,item.id,item.digest,item.kind.encode(),True,"openai",self.auth.scope_grant_id)
    def claim(self,binding):
        self.events.append("claim")
        if self.claim_mode=="error":raise RuntimeError("private")
        if self.claim_mode=="deny":return None
        with self.lock:
            if binding.authority!=self.auth or binding.authority.idempotency_key in self.claimed:return None
            self.claimed.add(binding.authority.idempotency_key)
        claim=AttemptClaim(binding.authority.key,binding.request_sha256,binding.authority.reservation_id,"attempt-1")
        return replace(claim,request_sha256="0"*64) if self.claim_mode=="wrong" else claim
    def finish(self,claim,binding,completion):
        self.events.append("finish")
        if not self.finish_ok:return None
        with self.lock:
            if completion.output_bytes is not None and (binding.authority!=self.auth
                or not any(e.stage=="PRECOMMIT" and e.request_sha256==binding.request_sha256
                           and e.output_sha256==completion.output_sha256 for e in self.audit_records)):
                completion=replace(completion,state=State.AUTHORIZATION_CHANGED,output_bytes=None,output_sha256=None)
            self.completions.append((claim,completion))
        return completion.state
    def transport(self,request):
        self.events.append("transport");self.transports.append(request)
        return self.transport_reply
    def audit(self,event):
        self.events.append("audit:"+event.stage);self.audit_records.append(event)
        return event.stage!=self.audit_fail_stage
    def build(self,**kwargs):
        options=dict(expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={"gpt-primary":frozenset({"gpt-fixture"}),
             "gpt-fallback":frozenset({"gpt-fixture"})},current=self.current,evidence=self.evidence,claim=self.claim,
             finish=self.finish,transport=self.transport,audit=self.audit,clock=lambda:self.now)
        options.update(kwargs)
        return RoleExecutionCoordinator(self.manifest,self.content,**options)

class ExecutionTest(unittest.TestCase):
    def setUp(self):self.s=Spy()
    def execute(self,**kwargs):return self.s.build(**kwargs).execute(self.s.key)
    def test_exact_manifest_and_durable_claim_audit_before_transport(self):
        r=self.execute();self.assertEqual(r.state,State.REVIEW_PENDING)
        self.assertEqual(r.usage,Usage(10,5,12))
        self.assertEqual(self.s.events.count("transport"),1)
        for before in ("audit:SKILL_LOAD","audit:PRECLAIM","claim","audit:PRESEND"):
            self.assertLess(self.s.events.index(before),self.s.events.index("transport"))
        record=self.s.completions[0][1]
        self.assertEqual(record.state,State.REVIEW_PENDING);self.assertEqual(record.output_sha256,pin(record.output_bytes))
        self.assertEqual(record.output_sha256,r.output_sha256)
        self.assertEqual(record.raw_reply_sha256,pin(self.s.transport_reply.raw_reply))
        self.assertEqual(json.loads(record.output_bytes)["status"],"DRAFT")
        self.assertEqual(json.loads(record.output_bytes)["usage"]["cost_microusd"],12)
        audit=next(e for e in self.s.audit_records if e.stage=="SKILL_LOAD")
        self.assertEqual(audit.manifest_sha256,REVIEWED_MANIFEST)
        self.assertEqual(audit.skill_sha256,self.s.auth.skill_sha256)
        self.assertTrue(audit.checked_pins)
    def test_static_clearance_alone_no_provider_permission_or_operating_hold(self):
        for change in ({"provider_authorized":False},{"reservation_active":False},{"phase":"HOLD"},
                       {"kill_switch_clear":False},{"reservation_kind":"ads"},{"reservation_currency":"EUR"},
                       {"reserved_microusd":0},{"inputs_reviewed":False},{"provider":"claude"},
                       {"model":"gpt-unapproved"},{"deadline":NOW},{"lease_until":NOW},
                       {"reservation_expires_at":NOW},{"grant_expires_at":NOW},{"attempt_limit":2},{"scope_action":"publish"},{"reservation_purpose":"media"}):
            with self.subTest(change=change):
                self.s.auth=replace(self.s.auth,**change)
                self.assertEqual(self.execute().state,State.DENIED)
                self.assertEqual(self.s.transports,[])
                self.assertNotIn("claim",self.s.events)
                self.s=Spy()
    def test_wrong_actor_and_scope_denied(self):
        job=replace(self.s.auth.role_job,actor_id="other")
        self.s.auth=replace(self.s.auth,role_job=job)
        self.assertEqual(self.execute().state,State.DENIED);self.assertEqual(self.s.transports,[])
    def test_missing_or_corrupted_evidence_no_claim(self):
        for kind in ("missing","digest","tenant","unapproved","content","provider","scope"):
            with self.subTest(kind=kind):
                self.s=Spy()
                def bad(key,aid):
                    v=self.s.evidence(key,aid)
                    return {"missing":None,"digest":replace(v,sha256="0"*64),"tenant":replace(v,tenant="other"),
                            "unapproved":replace(v,model_input_authorized=False),"content":replace(v,content=b"altered"),
                            "provider":replace(v,approved_provider="other"),"scope":replace(v,scope_grant_id="other")}[kind]
                self.assertEqual(self.execute(evidence=bad).state,State.DENIED)
                self.assertNotIn("claim",self.s.events);self.assertEqual(self.s.transports,[])
    def test_old_or_forged_manifest_denied(self):
        with self.assertRaises(ValueError):self.s.build(expected_manifest_sha256="0"*64)
        self.s.content[self.s.auth.skill_sha256]=b"{}"
        self.assertEqual(self.execute().state,State.DENIED);self.assertEqual(self.s.transports,[])
    def test_audit_before_claim_and_send_blocks(self):
        for stage,expected in (("SKILL_LOAD",State.DENIED),("PRECLAIM",State.DENIED),("PRESEND",State.NOT_SENT)):
            self.s=Spy();self.s.audit_fail_stage=stage
            self.assertEqual(self.execute().state,expected)
            self.assertEqual(self.s.transports,[])
    def test_durable_claim_denied_error_and_wrong_ack_no_send(self):
        for mode,expected in (("deny",State.DENIED),("error",State.UNKNOWN_EXTERNAL),("wrong",State.UNKNOWN_EXTERNAL)):
            self.s=Spy();self.s.claim_mode=mode
            self.assertEqual(self.execute().state,expected);self.assertEqual(self.s.transports,[])
    def test_revocation_before_claim_and_after_claim_never_sends(self):
        for change_at,expected in ((2,State.DENIED),(3,State.NOT_SENT)):
            self.s=Spy()
            count=0
            def current(key):
                nonlocal count
                count+=1;a=self.s.current(key)
                return replace(a,provider_authorized=False) if count>=change_at else a
            self.assertEqual(self.execute(current=current).state,expected)
            self.assertEqual(self.s.transports,[])
    def test_unknown_external_attempt_burned_no_retry(self):
        self.s.transport_reply=TransportReply("UNKNOWN")
        coordinator=self.s.build()
        self.assertEqual(coordinator.execute(self.s.key).state,State.UNKNOWN_EXTERNAL)
        self.assertEqual(coordinator.execute(self.s.key).state,State.DENIED)
        self.assertEqual(len(self.s.transports),1)
        self.assertIsNone(self.s.completions[0][1].output_bytes)
    def test_unknown_effect_preserved_even_if_final_audit_fails(self):
        self.s.transport_reply=TransportReply("UNKNOWN",usage=Usage(1,0,3))
        self.s.audit_fail_stage="PRECOMMIT"
        result=self.execute()
        self.assertEqual(result.state,State.UNKNOWN_EXTERNAL)
        self.assertEqual(self.s.completions[0][1].state,State.UNKNOWN_EXTERNAL)
        self.assertEqual(self.s.completions[0][1].usage,Usage(1,0,3))
    def test_transport_exception_unknown_not_retried(self):
        def failed(request):
            self.s.transports.append(request);raise RuntimeError("private")
        self.assertEqual(self.execute(transport=failed).state,State.UNKNOWN_EXTERNAL)
        self.assertEqual(len(self.s.transports),1)
    def test_invalid_model_output_not_pass_and_usage_still_recorded(self):
        for output in (dict(self.s.reply,status="PASS"),dict(self.s.reply,usage={"cost":0}),
                       dict(self.s.reply,proposed_actions=[{"action":"publish_campaign","artifact_hash":None}])):
            self.s=Spy();self.s.transport_reply=TransportReply("COMPLETE",raw(output),Usage(10,5,12))
            self.assertEqual(self.execute().state,State.INVALID_OUTPUT)
            record=self.s.completions[0][1];self.assertEqual(record.usage,Usage(10,5,12))
            self.assertIsNone(record.output_bytes);self.assertIsNone(record.output_sha256)
    def test_untrusted_or_over_limit_usage_no_deliver(self):
        self.s.transport_reply=TransportReply("COMPLETE",raw(self.s.reply),None)
        self.assertEqual(self.execute().state,State.UNKNOWN_EXTERNAL)
        self.s=Spy();self.s.transport_reply=TransportReply("COMPLETE",raw(self.s.reply),Usage(10,5,1001))
        self.assertEqual(self.execute().state,State.BUDGET_EXCEEDED)
        self.assertEqual(self.s.completions[0][1].usage.cost_microusd,1001)
        self.assertIsNone(self.s.completions[0][1].output_bytes)
    def test_revocation_after_transport_drops_output_but_preserves_usage(self):
        def transport(request):
            reply=self.s.transport(request)
            self.s.auth=replace(self.s.auth,provider_authorized=False)
            return reply
        self.assertEqual(self.execute(transport=transport).state,State.AUTHORIZATION_CHANGED)
        self.assertEqual(self.s.completions[0][1].usage,Usage(10,5,12))
        self.assertIsNone(self.s.completions[0][1].output_bytes)
    def test_commit_or_output_audit_failure_no_delivery(self):
        self.s.finish_ok=False
        self.assertEqual(self.execute().state,State.UNKNOWN_EXTERNAL)
        self.s=Spy();self.s.audit_fail_stage="PRECOMMIT"
        r=self.execute();self.assertEqual(r.state,State.AUDIT_BLOCKED)
        self.assertIsNone(r.output_sha256)
        self.assertIsNone(self.s.completions[0][1].output_bytes)
        self.s=Spy();self.s.audit_fail_stage="FINAL"
        r=self.execute();self.assertEqual(r.state,State.REVIEW_PENDING)
        self.assertEqual(r.output_sha256,self.s.completions[0][1].output_sha256)
    def test_presend_audit_fencing_no_transport(self):
        for change in ({"kill_switch_clear":False},{"scope_generation":2},{"key":replace(self.s.key,worker_actor="other")}):
            self.s=Spy()
            def audit(event):
                if event.stage=="PRESEND":self.s.auth=replace(self.s.auth,**change)
                return self.s.audit(event)
            self.assertEqual(self.execute(audit=audit).state,State.NOT_SENT)
            self.assertEqual(self.s.transports,[])
    def test_precommit_audit_fencing_preserves_measured_usage(self):
        for change in ({"kill_switch_clear":False},{"scope_generation":2},{"provider_authorized":False}):
            self.s=Spy()
            def audit(event):
                if event.stage=="PRECOMMIT":self.s.auth=replace(self.s.auth,**change)
                return self.s.audit(event)
            r=self.execute(audit=audit)
            self.assertEqual(r.state,State.AUTHORIZATION_CHANGED)
            self.assertEqual(r.usage,Usage(10,5,12))
            record=self.s.completions[0][1]
            self.assertIsNone(record.output_bytes);self.assertIsNone(record.output_sha256)
            self.assertEqual(record.usage,r.usage)
    def test_atomic_finish_fences_race_after_local_recheck(self):
        def finish(claim,binding,completion):
            self.s.auth=replace(self.s.auth,scope_generation=2)
            return self.s.finish(claim,binding,completion)
        r=self.execute(finish=finish)
        self.assertEqual(r.state,State.AUTHORIZATION_CHANGED)
        self.assertIsNone(r.output_sha256)
        record=self.s.completions[0][1]
        self.assertIsNone(record.output_bytes);self.assertEqual(record.usage,Usage(10,5,12))
    def test_explicit_authorized_fallback_single_route_no_automatic_retry(self):
        self.s.auth=replace(self.s.auth,route="gpt-fallback")
        self.assertEqual(self.execute().state,State.REVIEW_PENDING)
        self.assertEqual([r.route for r in self.s.transports],["gpt-fallback"])
    def test_concurrent_only_one_claim_winner_transport(self):
        barrier=Barrier(2);coordinator=self.s.build()
        def one():
            barrier.wait(timeout=2);return coordinator.execute(self.s.key).state
        with ThreadPoolExecutor(max_workers=2) as pool:
            fs=[pool.submit(one),pool.submit(one)];states=[f.result(timeout=5) for f in fs]
        self.assertEqual(states.count(State.REVIEW_PENDING),1)
        self.assertEqual(states.count(State.DENIED),1)
        self.assertEqual(len(self.s.transports),1)
    def test_blocked_valid_model_output_not_accepted(self):
        reply=dict(self.s.reply,status="BLOCKED",blockers=["MISSING_EVIDENCE"],proposed_actions=[],next_task_proposals=[])
        self.s.transport_reply=TransportReply("COMPLETE",raw(reply),Usage(4,2,5))
        self.assertEqual(self.execute().state,State.BLOCKED)
        self.assertEqual(json.loads(self.s.completions[0][1].output_bytes)["status"],"BLOCKED")
