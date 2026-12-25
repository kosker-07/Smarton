"""A11/A12 exact reviewed contracts and synthetic private draft fixtures.

No actual provider, account, partner/outreach data, ad action or spend.
"""
from copy import deepcopy
from dataclasses import replace
import unittest

from internal.skills.loader import ContractDenied, ReviewedSkillLoader
from internal.skills.model_output import OutputPolicy, Usage
from internal.skills.paid_partnership_draft import ROLE_IDS, specialist_schema, normalize_specialist
from internal.skills.role_execution import REVIEWED_MANIFEST
from test_contracts import fixture_policy, raw
from test_role_execution import reviewed_bytes

PINS = {
    "A11": ("marketing-ads", "6aa3feee58c3bebb502614987f36a897c95805e0cfe07bccbdbd085c59273010"),
    "A12": ("marketing-co-marketing", "c8329c476e8f42156062653eeaf4ea633db3f3bc109effa1aeb806d67b03d39d"),
}

def policy_for(role):
    manifest, content = reviewed_bytes()
    skill, digest = PINS[role]
    contract = ReviewedSkillLoader(manifest, expected_sha256=REVIEWED_MANIFEST, content=content,
                                    audit=lambda _: True).load(role, skill, "w10-v1", digest)
    return fixture_policy(contract)

def loc(tr, en):
    return {"tr": tr, "en": en}

def fixture_reply(policy):
    role = policy.contract.role
    refs = {item.kind: item.id for item in policy.job.inputs}
    def ids(*kinds):
        return [refs[k] for k in kinds]
    if role == "A11":
        def item(classification, title, rationale, metric, evidence):
            return {"classification": classification, "title": title, "rationale": rationale,
                    "metric": metric, "evidence_ids": evidence}
        artifact = {
            "kind": "draft_apple_ads_media_plan", "channel": "apple_ads", "initial_ad_spend_minor": 0,
            "approval_status": "REVIEW_REQUIRED", "items": [
                item("cost_conversion_window", loc("Maliyet incelemesi", "Cost review"),
                     loc("Aynı dönem karşılaştırması", "Compare matching periods"), "cost_per_conversion",
                     ids("authorized_apple_ads_aggregate", "A13_budget_evidence")),
                item("ad_group_keyword_hypothesis", loc("Grup taslağı", "Group draft"),
                     loc("Yalnızca taslak öneri", "Draft proposal only"), "not_available",
                     ids("GM_strategy", "A15_exact_artifact_verdict")),
                item("budget_request_hypothesis", loc("Bütçe incelemesi", "Budget review"),
                     loc("Ayrı izin gerekli", "Separate approval required"), "not_available",
                     ids("A13_budget_evidence", "GM_strategy", "A15_exact_artifact_verdict")),
            ], "limitations": [loc("Harcama kapalı", "Spend disabled")],
        }
        action = "draft_paid_acquisition_plan"
    elif role == "A12":
        artifact = {
            "kind": "draft_adult_facing_partnership_shortlist", "adult_facing_only": True,
            "outreach_authorized": False, "contract_authorized": False, "approval_status": "REVIEW_REQUIRED",
            "items": [{"partner_label": loc("Sentetik marka", "Synthetic brand"), "fit_rating": "medium",
                       "risk_rating": "unknown", "collaboration_brief": loc("Ortak içerik taslağı", "Joint content draft"),
                       "rights_disclosure": loc("Haklar ayrıca doğrulanmalı", "Rights require separate verification"),
                       "measurement": loc("Toplu ölçüm", "Aggregate measurement"),
                       "evidence_ids": ids("public_adult_facing_partner_evidence", "approved_brand_policy")}],
            "limitations": [loc("İletişim yok", "No outreach")],
        }
        action = "draft_partnership_brief"
    else:
        raise AssertionError("synthetic role scope")
    return {"result_schema_version": 2, "status": "DRAFT", "evidence_ids": sorted(policy.evidence_ids),
            "proposed_actions": [{"action": action, "artifact_hash": None}], "artifact_hashes": [],
            "confidence": .5, "blockers": [], "next_task_proposals": [], "artifact": artifact}

class PaidPartnershipDraftTest(unittest.TestCase):
    def normalize(self, role, mutation=None, *, route="gpt-primary", usage=None, policy=None):
        policy = policy or policy_for(role)
        doc = fixture_reply(policy)
        if mutation:
            mutation(doc)
        return normalize_specialist(raw(doc), policy, route=route, usage=usage)

    def denied(self, role, mutation):
        with self.assertRaises(ContractDenied):
            self.normalize(role, mutation)

    def test_exact_a11_draft_and_usage(self):
        result = self.normalize("A11", usage=Usage(3, 4, 5))
        self.assertEqual(result["role"], "A11")
        self.assertEqual(result["artifact_state"], "DRAFT_REVIEW_REQUIRED")
        self.assertEqual(result["artifact"]["initial_ad_spend_minor"], 0)
        self.assertEqual(result["usage"]["cost_microusd"], 5)
        self.assertIs(result["execution_authorized"], False)

    def test_exact_a12_draft_and_no_outreach(self):
        result = self.normalize("A12")
        self.assertEqual(result["role"], "A12")
        self.assertEqual(result["artifact_state"], "DRAFT_REVIEW_REQUIRED")
        self.assertIs(result["artifact"]["outreach_authorized"], False)
        self.assertIs(result["artifact"]["contract_authorized"], False)
        self.assertIs(result["execution_authorized"], False)

    def test_schema_is_closed_and_fixed(self):
        self.assertEqual(ROLE_IDS, frozenset(PINS))
        for role in ROLE_IDS:
            with self.subTest(role=role):
                schema = specialist_schema(policy_for(role))
                self.assertIs(schema["additionalProperties"], False)
                self.assertEqual(schema["properties"]["result_schema_version"]["const"], 2)
                body = schema["properties"]["artifact"]["anyOf"][1]
                self.assertIs(body["additionalProperties"], False)
                self.assertIs(body["properties"]["items"]["items"]["additionalProperties"], False)
                self.assertEqual(body["properties"]["approval_status"]["const"], "REVIEW_REQUIRED")

    def test_blocked_outputs_do_not_create_draft(self):
        for role in ROLE_IDS:
            def blocked(doc):
                doc.update(status="BLOCKED", blockers=["MISSING_EVIDENCE"], proposed_actions=[], artifact=None)
            result = self.normalize(role, blocked)
            self.assertEqual(result["artifact_state"], "BLOCKED")
            self.assertIsNone(result["artifact"])
            self.assertIs(result["execution_authorized"], False)

    def test_blocked_with_artifact_denied(self):
        self.denied("A11", lambda d: d.update(status="BLOCKED", blockers=["MISSING_EVIDENCE"], proposed_actions=[]))

    def test_legacy_mixed_envelope_denied(self):
        self.denied("A12", lambda d: d.update(result_schema_version=1))

    def test_not_draft_status_denied(self):
        self.denied("A11", lambda d: d.update(status="PASS"))

    def test_spend_nonzero_and_bool_denied(self):
        for value in (1, -1, True, False, "0"):
            with self.subTest(value=value):
                self.denied("A11", lambda d: d["artifact"].update(initial_ad_spend_minor=value))

    def test_no_channel_substitution(self):
        self.denied("A11", lambda d: d["artifact"].update(channel="google_ads"))

    def test_no_ad_write_proposals(self):
        for action in ("publish_campaign", "change_bid", "buy_ad", "transfer_budget"):
            with self.subTest(action=action):
                self.denied("A11", lambda d: d.update(proposed_actions=[{"action": action, "artifact_hash": None}]))

    def test_no_outreach_authority(self):
        self.denied("A12", lambda d: d["artifact"].update(outreach_authorized=True))
        self.denied("A12", lambda d: d.update(proposed_actions=[{"action":"email_partner","artifact_hash":None}]))

    def test_no_contract_adults_or_approval_escalation(self):
        for patch in ({"contract_authorized": True}, {"adult_facing_only": False}, {"approval_status": "APPROVED"}):
            with self.subTest(patch=patch):
                self.denied("A12", lambda d: d["artifact"].update(patch))

    def test_no_hidden_action_fields(self):
        self.denied("A11", lambda d: d["artifact"].update(bid_microusd=100))
        self.denied("A12", lambda d: d["artifact"]["items"][0].update(contact="private-fixture"))

    def test_no_cross_role_artifact(self):
        self.denied("A11", lambda d: d.update(artifact=fixture_reply(policy_for("A12"))["artifact"]))

    def test_required_draft_action(self):
        self.denied("A11", lambda d: d.update(proposed_actions=[{"action":"read_authorized_aggregate","artifact_hash":None}]))
        self.denied("A12", lambda d: d.update(proposed_actions=[]))

    def test_a11_class_evidence_denied_even_plausible_id(self):
        self.denied("A11", lambda d: d["artifact"]["items"][0].update(evidence_ids=["GM_strategy","A15_exact_artifact_verdict"]))
        self.denied("A11", lambda d: d["artifact"]["items"][1].update(evidence_ids=["GM_strategy"]))

    def test_a11_incomplete_media_plan(self):
        self.denied("A11", lambda d: d["artifact"]["items"].pop())
        self.denied("A11", lambda d: d["artifact"]["items"].pop(0))

    def test_a11_wrong_metric_type(self):
        self.denied("A11", lambda d: d["artifact"]["items"][0].update(metric="impressions"))
        self.denied("A11", lambda d: d["artifact"]["items"][0].update(classification="measurement_gap"))

    def test_a12_both_public_evidence_and_brand_policy_required_per_partner(self):
        for refs in (["approved_brand_policy"], ["public_adult_facing_partner_evidence"], ["unknown"]):
            with self.subTest(refs=refs):
                self.denied("A12", lambda d: d["artifact"]["items"][0].update(evidence_ids=refs))

    def test_a12_no_unbounded_ratings(self):
        self.denied("A12", lambda d: d["artifact"]["items"][0].update(fit_rating=100))
        self.denied("A12", lambda d: d["artifact"]["items"][0].update(risk_rating="approved"))

    def test_duplicate_items_denied(self):
        for role in ROLE_IDS:
            self.denied(role, lambda d: d["artifact"]["items"].append(deepcopy(d["artifact"]["items"][0])))

    def test_no_raw_urls_or_contacts_or_control_chars(self):
        for value in ("https://example.invalid", "contact@example.invalid", "Hidden\u0000text"):
            self.denied("A12", lambda d: d["artifact"]["items"][0].update(collaboration_brief=loc("Taslak", value)))

    def test_non_current_a11_verdict_denies_before_request_schema(self):
        p = policy_for("A11")
        vals = tuple(replace(x, target_sha256="0"*64) if x.kind=="A15_exact_artifact_verdict" else x for x in p.job.inputs)
        with self.assertRaises(ContractDenied):
            replace(p, job=replace(p.job, inputs=vals))

    def test_a11_missing_authorized_aggregate_denies_before_request(self):
        p = policy_for("A11")
        vals = tuple(x for x in p.job.inputs if x.kind!="authorized_apple_ads_aggregate")
        with self.assertRaises(ContractDenied):
            replace(p, job=replace(p.job, inputs=vals))

    def test_a12_cross_tenant_input_denies_before_request(self):
        p = policy_for("A12")
        vals = tuple(replace(x, tenant="wrong-tenant") if x.kind=="public_adult_facing_partner_evidence" else x for x in p.job.inputs)
        with self.assertRaises(ContractDenied):
            replace(p, job=replace(p.job, inputs=vals))

    def test_route_disallows_external_provider(self):
        with self.assertRaises(ContractDenied):
            self.normalize("A12", route="unapproved-provider")

if __name__ == "__main__":
    unittest.main()
