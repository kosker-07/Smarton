"""A09/A10 role-specific tests using exact reviewed inert skill bytes and fake refs."""
from copy import deepcopy
from dataclasses import replace
import unittest
from internal.skills.loader import ReviewedSkillLoader, ContractDenied
from internal.skills.model_output import Usage
from internal.skills.role_execution import REVIEWED_MANIFEST
from internal.skills.role_artifact_geo_affiliate import ROLE_IDS, _RULES, specialist_schema, normalize_specialist
from test_contracts import fixture_policy, raw
from test_role_execution import reviewed_bytes


def prepare(role):
    manifest, content = reviewed_bytes()
    rule = _RULES[role]
    contract = ReviewedSkillLoader(manifest, expected_sha256=REVIEWED_MANIFEST,
                                   content=content, audit=lambda _: True).load(role, rule[0], "w10-v1", rule[1])
    return fixture_policy(contract)


def loc(tr="Kaynakları incele", en="Review sources"):
    return {"tr": tr, "en": en}


def fixture_reply(policy):
    rule = _RULES[policy.contract.role]
    ids = sorted(policy.evidence_ids)
    return {"result_schema_version": 2, "status": "DRAFT", "evidence_ids": ids,
            "proposed_actions": [{"action": rule[4], "artifact_hash": None}],
            "artifact_hashes": [], "confidence": .6, "blockers": [], "next_task_proposals": [],
            "artifact": {"kind": rule[3], "items": [{"classification": next(iter(rule[5])),
                "title": loc(), "interpretation": loc("Taslak öneri", "Draft recommendation"), "evidence_ids": ids}],
                "limitations": [loc("Bağımsız inceleme gerekli", "Independent review required")]}}


class GeoAffiliateTest(unittest.TestCase):
    def test_exact_schema_and_normalized_customer_draft(self):
        for role in ROLE_IDS:
            with self.subTest(role=role):
                policy = prepare(role)
                doc = fixture_reply(policy)
                schema = specialist_schema(policy)
                self.assertFalse(schema["additionalProperties"])
                self.assertEqual(schema["properties"]["result_schema_version"]["const"], 2)
                kind = schema["properties"]["artifact"]["anyOf"][1]["properties"]["kind"]["const"]
                self.assertEqual(kind, _RULES[role][3])
                self.assertEqual(schema["properties"]["artifact"]["anyOf"][1]["properties"]["items"]["items"]["properties"]["classification"]["enum"], list(_RULES[role][5]))
                out = normalize_specialist(raw(doc), policy, route="gpt-primary", usage=Usage(10, 5, 12))
                self.assertEqual(out["artifact"]["kind"], kind)
                self.assertEqual(out["artifact_state"], "DRAFT_REVIEW_REQUIRED")
                self.assertIs(out["execution_authorized"], False)
                self.assertEqual(out["usage"]["cost_microusd"], 12)
                self.assertEqual(out["artifact"]["items"][0]["evidence_ids"], sorted(policy.evidence_ids))
                self.assertEqual(out["role_envelope_sha256"], _RULES[role][2])

    def test_every_classification_uses_specific_source_kinds(self):
        for role in ROLE_IDS:
            p = prepare(role); refs_by_kind = {a.kind: a.id for a in p.job.inputs}
            for kind, required in _RULES[role][5].items():
                with self.subTest(role=role, kind=kind):
                    doc = fixture_reply(p)
                    item = doc["artifact"]["items"][0]
                    item["classification"] = kind
                    normalize_specialist(raw(doc), p, route="gpt-primary")
                    # Keep complete overall evidence, remove only required per-item source.
                    bad = deepcopy(doc); missing = refs_by_kind[required[0]]
                    bad["artifact"]["items"][0]["evidence_ids"].remove(missing)
                    bad["artifact"]["items"].append({**deepcopy(item), "title": loc("Farklı başlık", "Different heading")})
                    with self.assertRaises(ContractDenied):
                        normalize_specialist(raw(bad), p, route="gpt-primary")

    def test_exact_dependencies_scope_and_handoff_denial(self):
        for role in ROLE_IDS:
            p = prepare(role)
            for missing in p.job.inputs:
                with self.subTest(role=role, missing=missing.kind):
                    with self.assertRaises(ContractDenied):
                        replace(p, job=replace(p.job, inputs=tuple(a for a in p.job.inputs if a != missing)),
                                evidence_ids=p.evidence_ids-{missing.id}, artifact_hashes=p.artifact_hashes-{missing.digest})
            for change in ({"tenant": "other-tenant"}, {"verified": False}, {"provenance": "AGENT_ARTIFACT"}):
                with self.assertRaises(ContractDenied):
                    j = replace(p.job, inputs=(replace(p.job.inputs[0], **change), *p.job.inputs[1:]))
                    replace(p, job=j)
            doc = fixture_reply(p); doc["next_task_proposals"] = ["invented-task"]
            with self.assertRaises(ContractDenied):
                normalize_specialist(raw(doc), p, route="gpt-primary")

    def test_no_cross_role_or_unapproved_actions(self):
        for role in ROLE_IDS:
            p = prepare(role); other = prepare("A10" if role == "A09" else "A09")
            doc = fixture_reply(p)
            with self.assertRaises(ContractDenied):
                normalize_specialist(raw(doc), other, route="gpt-primary")
            for action in ("publish", "pay_affiliate", "contact_partner", "guarantee_rank", "approve_spend"):
                bad = deepcopy(doc); bad["proposed_actions"] = [{"action": action, "artifact_hash": None}]
                with self.assertRaises(ContractDenied):
                    normalize_specialist(raw(bad), p, route="gpt-primary")
            for field in ("executed", "payment_id", "published", "contact_email", "rank_guaranteed"):
                bad = deepcopy(doc); bad["artifact"][field] = True
                with self.assertRaises(ContractDenied):
                    normalize_specialist(raw(bad), p, route="gpt-primary")

    def test_reject_bad_content_and_evidence(self):
        for role in ROLE_IDS:
            p = prepare(role); doc = fixture_reply(p)
            changes = (
                lambda v: v["artifact"]["items"][0].update(evidence_ids=["forged-id"]),
                lambda v: v["artifact"]["items"][0].update(classification="individual_child_target"),
                lambda v: v["artifact"]["items"][0].update(title={"tr": "Tek dil"}),
                lambda v: v["artifact"]["items"][0].update(interpretation=loc("İletişim", "person@example.com")),
                lambda v: v["artifact"]["items"][0].update(interpretation=loc("Sahte", "https://fake.invalid")),
                lambda v: v["artifact"]["items"].append(deepcopy(v["artifact"]["items"][0])),
                lambda v: v.update(execution_authorized=True),
                lambda v: v.update(result_schema_version=True),
                lambda v: v["artifact"].update(limitations=[]),
            )
            for change in changes:
                with self.subTest(role=role, mutation=change):
                    bad = deepcopy(doc); change(bad)
                    with self.assertRaises(ContractDenied):
                        normalize_specialist(raw(bad), p, route="gpt-primary")
            with self.assertRaises(ContractDenied):
                normalize_specialist(raw(doc), p, route="claude")
            with self.assertRaises(ContractDenied):
                normalize_specialist(raw(doc), p, route="gpt-primary", usage={"cost_microusd":0})

    def test_blocked_draft_cannot_contain_artifact(self):
        for role in ROLE_IDS:
            p = prepare(role); doc = fixture_reply(p)
            doc.update(status="BLOCKED", blockers=["MISSING_EVIDENCE"], proposed_actions=[], evidence_ids=[])
            with self.assertRaises(ContractDenied):
                normalize_specialist(raw(doc), p, route="gpt-primary")
            doc["artifact"] = None
            out = normalize_specialist(raw(doc), p, route="gpt-primary")
            self.assertEqual(out["artifact_state"], "BLOCKED")
            self.assertIsNone(out["artifact"])
            self.assertIs(out["execution_authorized"], False)


if __name__ == "__main__":
    unittest.main()
