import json
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import unittest
from pathlib import Path
from internal.skills.loader import ReviewedSkillLoader,ContractDenied,LoadedContract
from internal.skills.model_output import OutputPolicy,Usage,normalize_reply,reply_schema
from internal.skills.role_envelope import envelope_document,ArtifactInput,RoleJob,Handoff

def raw(doc): return json.dumps(doc,sort_keys=True,separators=(",",":")).encode()
def pin(data): return sha256(data).hexdigest()

class Harness:
    """Only test-approved fixtures; NOT release reviews or real provider routes."""
    def __init__(self):
        self.entries=[];self.content={};self.audit=[]
    def add(self,name,role="GM",dep=(),*,actions=("draft_strategy",),steps=("inspect_authorized_evidence","draft_strategy")):
        document=raw({"schema":1,"skill":name,"version":"test-v1","steps":list(steps),"allowed_proposals":list(actions)})
        e={"skill":name,"version":"test-v1","digest":pin(document),"roles":[role],
           "dependencies":[{"skill":d["skill"],"digest":d["digest"]} for d in dep],
           "source":{"repository":"test-only/fixtures","commit":"a"*40,"blob":"b"*40,
                     "path":"test-only/contract.json","license":"SMARTon-original"},
           "review":{"author":"fixture-author","reviewer":"fixture-reviewer","status":"CLEARED","receipt_sha256":""}}
        self.content[e["digest"]]=document
        self.receipt(e);self.entries.append(e);return e
    def receipt(self,e):
        envelope=raw(envelope_document(e["roles"][0],e["skill"],e["version"],e["digest"]))
        e["role_envelope_sha256"]=pin(envelope);self.content[pin(envelope)]=envelope
        receipt={k:e[k] for k in ("skill","version","digest","roles","dependencies","source","role_envelope_sha256")}
        receipt.update(author=e["review"]["author"],reviewer=e["review"]["reviewer"],status="CLEARED",
                       checks={"dependency_graph":True,"rights":True,"privacy":True,"injection":True,"no_executables":True,"role_envelope":True})
        blob=raw(receipt);e["review"]["receipt_sha256"]=pin(blob);self.content[pin(blob)]=blob
    def loader(self,*,audit=None):
        manifest=raw({"schema":2,"skills":self.entries})
        return ReviewedSkillLoader(manifest,expected_sha256=pin(manifest),content=self.content,
                                  audit=audit or (lambda r:self.audit.append(r) is None))
    def load(self,e,role="GM"):
        return self.loader().load(role,e["skill"],e["version"],e["digest"])

def fixture_policy(contract, *, next_task=False):
    """Synthetic typed refs only; no real evidence or clearance."""
    inputs=[]
    target=None
    for kind,provenance,role,required in contract.envelope.inputs:
        if contract.role=="A03" and kind in {"A04_approved_image_artifact","A05_approved_video_artifact"}:
            continue # narrower gate withholds optional media
        digest=pin(kind.encode())
        extras={}
        if kind=="immutable_artifact_version":role="A06"
        if provenance in ("AGENT_ARTIFACT","IMMUTABLE_ARTIFACT"):extras["producer_id"]="fixture-producer-"+role
        if kind=="exact_test_evidence":extras["target_sha256"]=pin(b"immutable_artifact_version")
        if provenance=="INDEPENDENT_VERDICT":
            verdict_target={"A03":"A06_fact_checked_copy","A11":"GM_strategy"}[contract.role]
            extras=dict(target_sha256=pin(verdict_target.encode()),reviewer_id="fixture-reviewer",producer_id="fixture-producer-"+{"A03":"A06","A11":"GM"}[contract.role],verdict="PASS")
        elif target is None:
            target=digest
        inputs.append(ArtifactInput(kind,"fixture-tenant",kind,digest,provenance,role,True,**extras))
    handoffs=(Handoff("copy-next","A06"),) if next_task else ()
    job=RoleJob("fixture-tenant",tuple(inputs),handoffs,"fixture-actor-"+contract.role)
    return OutputPolicy(contract,frozenset(x.id for x in inputs),frozenset(x.digest for x in inputs),
                        frozenset(x.id for x in handoffs),frozenset({"gpt-primary","gpt-fallback","gpt-repair"}),job)

class LoaderTest(unittest.TestCase):
    def test_verified_dependencies_and_audit_ack(self):
        h=Harness();child=h.add("child");root=h.add("root",dep=(child,))
        loaded=h.load(root);self.assertEqual(loaded.dependency_digests,(child["digest"],))
        self.assertEqual(h.audit[-1]["decision"],"ALLOW");self.assertEqual(h.audit[-1]["reviewer"],"fixture-reviewer")
        self.assertEqual(h.audit[-1]["digest"],root["digest"])
        self.assertEqual([p["digest"] for p in h.audit[-1]["checked_pins"]],[root["digest"],child["digest"]])
    def test_tampered_content_denied(self):
        h=Harness();e=h.add("root");h.content[e["digest"]]=b"{}"
        with self.assertRaisesRegex(ContractDenied,"content_pin"):h.load(e)
        self.assertEqual(h.audit[-1]["decision"],"DENY")
    def test_unapproved_dependency_denied(self):
        h=Harness();child=h.add("child");root=h.add("root",dep=(child,));h.entries.remove(child)
        with self.assertRaisesRegex(ContractDenied,"dependency_missing"):h.load(root)
    def test_dependency_digest_mismatch_denied(self):
        h=Harness();child=h.add("child");root=h.add("root",dep=(child,));root["dependencies"][0]["digest"]="0"*64;h.receipt(root)
        with self.assertRaisesRegex(ContractDenied,"skill_scope"):h.load(root)
    def test_dependency_cycle(self):
        h=Harness();root=h.add("root");root["dependencies"]=[{"skill":"root","digest":root["digest"]}];h.receipt(root)
        with self.assertRaisesRegex(ContractDenied,"dependency_cycle"):h.load(root)
    def test_missing_review_not_enabled(self):
        h=Harness();e=h.add("root");e["review"]["status"]="PENDING"
        with self.assertRaisesRegex(ContractDenied,"review_not_cleared"):h.load(e)
    def test_self_review_denied(self):
        h=Harness();e=h.add("root");e["review"]["reviewer"]=e["review"]["author"]
        with self.assertRaisesRegex(ContractDenied,"review_not_cleared"):h.load(e)
    def test_receipt_mismatch_denied(self):
        h=Harness();e=h.add("root");e["source"]["blob"]="c"*40
        with self.assertRaisesRegex(ContractDenied,"review_receipt"):h.load(e)
    def test_role_mismatch_and_cross_scope(self):
        h=Harness();e=h.add("root",role="A06")
        with self.assertRaisesRegex(ContractDenied,"skill_scope"):h.load(e)
        with self.assertRaisesRegex(ContractDenied,"role_proposal_scope"):h.load(e,"A06")
    def test_arbitrary_step_denied(self):
        h=Harness();e=h.add("root",steps=("run_shell",))
        with self.assertRaisesRegex(ContractDenied,"invalid_list"):h.load(e)
    def test_no_audit_no_disclosure(self):
        h=Harness();e=h.add("root")
        with self.assertRaisesRegex(ContractDenied,"audit_unavailable"):h.loader(audit=lambda _:False).load("GM",e["skill"],e["version"],e["digest"])
    def test_version_exact_type(self):
        h=Harness();e=h.add("root")
        class PretendString(str): pass
        with self.assertRaisesRegex(ContractDenied,"skill_scope"):
            h.loader().load("GM",e["skill"],PretendString(e["version"]),e["digest"])
    def test_manifest_pin(self):
        with self.assertRaisesRegex(ContractDenied,"manifest_pin"):
            ReviewedSkillLoader(b"{}",expected_sha256="0"*64,content={},audit=lambda _:True)
    def test_pending_candidates_are_inert(self):
        directory=Path(__file__).resolve().parents[2]/"internal/skills/candidates"
        index=json.loads((directory/"index.json").read_bytes())
        self.assertFalse(index["activated"]);self.assertEqual(index["review"],"PENDING")
        for e in index["candidates"]:
            self.assertEqual(pin((directory/(e["skill"]+".json")).read_bytes()),e["candidate_sha256"])
            self.assertEqual(e["review"],"PENDING");self.assertFalse(e["activated"])
        blob=(directory/"index.json").read_bytes()
        with self.assertRaises(ContractDenied): ReviewedSkillLoader(blob,expected_sha256=pin(blob),content={},audit=lambda _:True)

class ModelTest(unittest.TestCase):
    def setUp(self):
        h=Harness();self.contract=h.load(h.add("root"))
        self.policy=fixture_policy(self.contract,next_task=True)
        self.artifact=self.policy.job.inputs[0].digest
        self.reply={"result_schema_version":1,"status":"DRAFT","evidence_ids":sorted(self.policy.evidence_ids),
          "proposed_actions":[{"action":"draft_strategy","artifact_hash":self.artifact}],
          "artifact_hashes":[self.artifact],"confidence":.7,"blockers":[],"next_task_proposals":["copy-next"]}
    def normalize(self,d=None,**kwargs):
        return normalize_reply(raw(self.reply if d is None else d),self.policy,route=kwargs.pop("route","gpt-primary"),**kwargs)
    def test_same_versioned_contract_gpt_routes(self):
        a=self.normalize(usage=Usage(10,5,12));b=self.normalize(route="gpt-fallback",usage=Usage(11,5,13))
        self.assertEqual(a["skill_sha256"],b["skill_sha256"]);self.assertEqual(a["role"],b["role"])
        self.assertEqual(a["usage"]["input_tokens"],10);self.assertEqual(b["route"],"gpt-fallback")
        self.assertIsNone(self.normalize()["usage"]);self.assertEqual(reply_schema(self.policy)["additionalProperties"],False)
    def test_manually_forged_loaded_contract_does_not_expand_authority(self):
        for role,proposals in (("GM",{"publish_campaign"}),("A06",{"draft_strategy"}),("A15",{"draft_copy"})):
            with self.subTest(role=role,proposals=proposals):
                forged=LoadedContract("manual","v1","a"*64,role,("inspect_authorized_evidence",),
                                      frozenset(proposals),(),"manual-reviewer")
                with self.assertRaisesRegex(ContractDenied,"output_policy"):
                    replace(self.policy,contract=forged)
    def test_corrupted_policy_cannot_normalize_or_generate_schema(self):
        # Defense in depth even if an internal caller bypasses the frozen
        # dataclass API, not a claim that arbitrary Python is sandboxed.
        corrupted=replace(self.policy)
        object.__setattr__(corrupted,"contract",replace(self.contract,allowed_proposals=frozenset({"publish_campaign"})))
        with self.assertRaisesRegex(ContractDenied,"output_policy"):
            normalize_reply(raw(self.reply),corrupted,route="gpt-primary")
        with self.assertRaisesRegex(ContractDenied,"output_policy"):reply_schema(corrupted)
    def test_disallowed_route(self):
        with self.assertRaisesRegex(ContractDenied,"route_or_usage"):self.normalize(route="claude")
    def test_untrusted_usage_rejected(self):
        self.reply["usage"]={"cost":0}
        with self.assertRaises(ContractDenied):self.normalize()
    def test_extra_tool_field_and_duplicate(self):
        self.reply["tool"]="shell"
        with self.assertRaises(ContractDenied):self.normalize()
        with self.assertRaisesRegex(ContractDenied,"duplicate_key"):
            normalize_reply(b'{"status":"DRAFT","status":"PASS"}',self.policy,route="gpt-primary")
    def test_unverified_evidence_rejected(self):
        self.reply["evidence_ids"]=["other-tenant"]
        with self.assertRaises(ContractDenied):self.normalize()
    def test_no_accepted_or_executed_claim(self):
        for status in ("PASS","READY","ACCEPTED","COMPLETED"):
            with self.subTest(status=status):
                self.reply["status"]=status
                with self.assertRaisesRegex(ContractDenied,"output_status"):self.normalize()
    def test_missing_evidence_draft_rejected(self):
        self.reply["evidence_ids"]=[]
        with self.assertRaisesRegex(ContractDenied,"draft_evidence"):self.normalize()
    def test_invalid_action_rejected(self):
        self.reply["proposed_actions"][0]["action"]="publish_campaign"
        with self.assertRaisesRegex(ContractDenied,"proposal_scope"):self.normalize()
    def test_unregistered_artifact_rejected(self):
        self.reply["proposed_actions"][0]["artifact_hash"]="b"*64
        with self.assertRaisesRegex(ContractDenied,"proposal_scope"):self.normalize()
    def test_unknown_next_task_rejected(self):
        self.reply["next_task_proposals"]=["arbitrary-job"]
        with self.assertRaises(ContractDenied):self.normalize()
    def test_blocked_cannot_propose(self):
        self.reply["status"]="BLOCKED";self.reply["blockers"]=["MISSING_EVIDENCE"]
        with self.assertRaisesRegex(ContractDenied,"blocked_output"):self.normalize()
        self.reply["proposed_actions"]=[];self.reply["next_task_proposals"]=[]
        self.assertEqual(self.normalize()["status"],"BLOCKED")
    def test_invalid_confidence(self):
        for confidence in (True,-1,2,float("nan"),10**100):
            with self.subTest(confidence=confidence):
                self.reply["confidence"]=confidence
                with self.assertRaises(ContractDenied):self.normalize()
    def test_huge_or_trailing_output_rejected(self):
        for blob in (b" "*65537,raw(self.reply)+b"{}"):
            with self.assertRaises(ContractDenied):
                normalize_reply(blob,self.policy,route="gpt-primary")
