"""W10 role coverage: declarations only; no real review, skill or model run."""
from pathlib import Path
from hashlib import sha256
import json
import subprocess
import unittest
from dataclasses import replace

from internal.skills.loader import ContractDenied, _ROLE_ACTIONS, _ROLE_STEPS
from internal.skills.model_output import OutputPolicy, normalize_reply
from test_contracts import Harness, raw, pin, fixture_policy

ROOT=Path(__file__).resolve().parents[2]
CANDIDATES=ROOT/"internal/skills/candidates"
P05_COMMIT="11cd3087b2640a27bccc4608ed41dab376896860"
P05_PIN="2cd9347075ecf319aaa5504738a1b5a7effdd0dc23a3b170cd30b14218e9a6e5"
ROLES={"GM",*(f"A{i:02}" for i in range(1,16))}
FORBIDDEN=("publish_campaign","send_message","spend_budget","generate_media","edit_ad","payout","execute_shell")

class RolePackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index=json.loads((CANDIDATES/"index.json").read_bytes())
        cls.entries=cls.index["candidates"]
        cls.by_role={e["role"]:e for e in cls.entries}
    def source(self,path):
        return subprocess.check_output(["git","show",f"{P05_COMMIT}:{path}"],cwd=ROOT)
    def test_full_unique_pending_roles_and_candidate_pins(self):
        self.assertEqual(len(self.entries),16)
        self.assertEqual(set(self.by_role),ROLES)
        self.assertEqual(len({e["skill"] for e in self.entries}),16)
        self.assertFalse(self.index["activated"])
        self.assertEqual(self.index["review"],"PENDING")
        self.assertEqual(set(_ROLE_ACTIONS),ROLES);self.assertEqual(set(_ROLE_STEPS),ROLES)
        step_sets=set()
        for e in self.entries:
            with self.subTest(role=e["role"]):
                blob=(CANDIDATES/(e["skill"]+".json")).read_bytes()
                d=json.loads(blob)
                self.assertEqual(pin(blob),e["candidate_sha256"])
                envelope=(CANDIDATES/(e["skill"]+".envelope.json")).read_bytes()
                self.assertEqual(pin(envelope),e["role_envelope_sha256"])
                env=json.loads(envelope)
                self.assertEqual([x["kind"] for x in env["inputs"]],e["required_input_kinds"])
                self.assertEqual([x["kind"] for x in env["inputs"] if not x["required"]],e["optional_input_kinds"])
                self.assertEqual(env["handoff_roles"],e["handoff_roles"])
                self.assertEqual(env["acceptance"],e["acceptance"])
                self.assertEqual(d["skill"],e["skill"]);self.assertEqual(d["version"],e["version"])
                self.assertEqual(set(d["steps"]),_ROLE_STEPS[e["role"]])
                self.assertEqual(set(d["allowed_proposals"]),_ROLE_ACTIONS[e["role"]])
                self.assertTrue(set(d["allowed_proposals"]).isdisjoint(FORBIDDEN))
                self.assertEqual(len(set(d["steps"])),len(d["steps"]))
                self.assertEqual(e["review"],"PENDING")
                self.assertFalse(e["activated"])
                self.assertIn("independent_skill_review",e["blocked_on"])
                self.assertTrue(e["required_input_kinds"])
                self.assertTrue(e["handoff_roles"])
                self.assertTrue(set(e["handoff_roles"])<=ROLES|{"responsible_producer"})
                self.assertTrue(e["acceptance"])
                step_sets.add(tuple(d["steps"]))
        self.assertEqual(len(step_sets),16)
    def test_exact_isolated_p05_sources_and_role_assignments(self):
        blob=self.source("prep/skill-library/manifest.json")
        self.assertEqual(sha256(blob).hexdigest(),P05_PIN)
        manifest=json.loads(blob)
        self.assertFalse(manifest["approvedForRuntime"]);self.assertFalse(manifest["activated"])
        role_skills={r["id"]:r["skills"] for r in manifest["roles"]}
        source_skills={s["name"]:s for s in manifest["skills"]}
        for e in self.entries:
            with self.subTest(role=e["role"]):
                self.assertIn(e["skill"],role_skills[e["role"]])
                self.assertEqual(source_skills[e["skill"]]["review"],"pending")
                source=e["source"];self.assertEqual(source["commit"],P05_COMMIT)
                self.assertEqual(source["repository"],"kosker-07/Smarton")
                self.assertEqual(source["path"],"prep/skill-library/skills/"+e["skill"]+"/SKILL.md")
                doc=self.source(source["path"])
                # Git current SHA-1 object id, not SHA-256 content digest.
                from hashlib import sha1
                self.assertEqual(sha1(b"blob "+str(len(doc)).encode()+b"\0"+doc).hexdigest(),source["blob"])
                self.assertIn(b"PREPARED / DISABLED FOR LIVE EXECUTION",doc)
    def fixture(self,entry):
        """Fake receipt only for code tests; candidate files remain PENDING."""
        blob=(CANDIDATES/(entry["skill"]+".json")).read_bytes()
        d=json.loads(blob)
        h=Harness();e=h.add(d["skill"],role=entry["role"],actions=tuple(d["allowed_proposals"]),steps=tuple(d["steps"]))
        # Exact candidate bytes/version/digest in a synthetic test-only receipt.
        e.update(version=entry["version"],digest=entry["candidate_sha256"],source=entry["source"])
        h.content[e["digest"]]=blob
        h.receipt(e)
        return h,e
    def test_each_role_declared_outputs_and_negative_cross_role(self):
        for e in self.entries:
            with self.subTest(role=e["role"]):
                h,fixture=self.fixture(e)
                contract=h.load(fixture,e["role"])
                policy=fixture_policy(contract)
                artifact=policy.job.inputs[0].digest
                d=json.loads((CANDIDATES/(e["skill"]+".json")).read_bytes())
                action=d["allowed_proposals"][0]
                reply={"result_schema_version":1,"status":"DRAFT","evidence_ids":sorted(policy.evidence_ids),
                       "proposed_actions":[{"action":action,"artifact_hash":artifact}],"artifact_hashes":[artifact],
                       "confidence":.7,"blockers":[],"next_task_proposals":[]}
                a=normalize_reply(raw(reply),policy,route="gpt-primary")
                b=normalize_reply(raw(reply),policy,route="gpt-fallback")
                self.assertEqual(a["skill_sha256"],b["skill_sha256"])
                self.assertEqual(a["skill_sha256"],e["candidate_sha256"])
                self.assertEqual(a["role_envelope_sha256"],e["role_envelope_sha256"])
                self.assertIsNone(a["usage"])
                wrong=next(r for r in ROLES if r!=e["role"])
                with self.assertRaisesRegex(ContractDenied,"skill_scope"):h.load(fixture,wrong)
                for forbidden in FORBIDDEN:
                    reply["proposed_actions"][0]["action"]=forbidden
                    with self.assertRaisesRegex(ContractDenied,"proposal_scope"):
                        normalize_reply(raw(reply),policy,route="gpt-primary")
                forged=replace(contract,steps=("draft_paid_acquisition_plan",)) if e["role"]!="A11" else replace(contract,steps=("draft_social_calendar",))
                with self.assertRaisesRegex(ContractDenied,"output_policy"):replace(policy,contract=forged)
    def test_cross_role_step_even_with_valid_action_and_fake_review_denied(self):
        h=Harness()
        e=h.add("cross-step",role="A04",actions=("draft_image_brief",),steps=("draft_paid_acquisition_plan",))
        with self.assertRaisesRegex(ContractDenied,"role_step_scope"):h.load(e,"A04")
