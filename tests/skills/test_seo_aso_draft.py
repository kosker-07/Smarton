"""A07/A08 controlled synthetic artifact validation via independently pinned role loader."""
import json
import unittest
from copy import deepcopy
from dataclasses import replace

from internal.skills.loader import ReviewedSkillLoader, ContractDenied
from internal.skills.model_output import Usage
from internal.skills.role_execution import REVIEWED_MANIFEST
from internal.skills.seo_aso_draft import (
    ROLE_IDS, specialist_schema, normalize_specialist, _policy,
)
from test_contracts import fixture_policy, raw
from test_role_execution import reviewed_bytes

def fixture_reply(policy):
    """Synthetic deterministic local test reply; never use as a provider fallback."""
    role, rule, required, source_by_kind, allowed = _policy(policy)
    # This response has no access to public/store data. It exercises evidence
    # references only using the explicitly supplied synthetic policy.
    def item(classification, label, note):
        work, sources = allowed[classification]
        value = {"classification":classification,"priority":"medium","proposed_work":work,
                 "title":{"tr":label,"en":label},"interpretation":{"tr":note,"en":note},
                 "evidence_ids":[source_by_kind[k] for k in sources]}
        return value
    if role == "A07":
        items = [item("page_metadata", "Synthetic H1 audit", "Fixture only, recommend an editorial review.")]
        if "observed_search_aggregate" in allowed:
            items.append(item("observed_search_aggregate", "Synthetic search evidence","Fixture only, compare approved totals."))
    else:
        items = [item("metadata_variant", "Synthetic listing draft","Fixture only, no listing update."),
                 item("observed_conversion_aggregate", "Synthetic funnel","Fixture only, no conversion claim.")]
        items[0].update(platform="apple",variant={"locale":"tr","title":"Üç renk","short_text":"Kurmaca taslak"})
        items[1].update(platform="both",variant=None)
    value = {"result_schema_version":2, "status":"DRAFT","evidence_ids":sorted(policy.evidence_ids),
             "proposed_actions":[{"action":rule[4],"artifact_hash":None}],"artifact_hashes":[],"confidence":0.2,
             "blockers":[],"next_task_proposals":[],"artifact":{"kind":rule[3],"items":items,
             "limitations":[{"tr":"Yalnızca sentetik test.","en":"Synthetic fixture only."}]}}
    return json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")

class SeoAsoTests(unittest.TestCase):
    def setUp(self):
        manifest, content = reviewed_bytes()
        self.loader = ReviewedSkillLoader(manifest, expected_sha256=REVIEWED_MANIFEST,
                                          content=content, audit=lambda _: True)
        self.policies = {}
        for entry in json.loads(manifest)["skills"]:
            role = entry["roles"][0]
            if role in ROLE_IDS:
                contract = self.loader.load(role, entry["skill"], entry["version"], entry["digest"])
                self.policies[role] = fixture_policy(contract)
        self.assertEqual(set(self.policies), ROLE_IDS)

    def example(self, role):
        return json.loads(fixture_reply(self.policies[role]))

    def normalize(self, role, doc=None, *, policy=None, route="gpt-primary", usage=None):
        policy = self.policies[role] if policy is None else policy
        if doc is None:
            doc = fixture_reply(policy)
        return normalize_specialist(doc if type(doc) is bytes else raw(doc), policy, route=route, usage=usage)

    def denied(self, role, doc, **kwargs):
        with self.assertRaises(ContractDenied):
            self.normalize(role, doc, **kwargs)

    def without(self, role, kind):
        p = self.policies[role]
        inputs = tuple(x for x in p.job.inputs if x.kind != kind)
        return replace(p, job=replace(p.job, inputs=inputs),
                       evidence_ids=frozenset(x.id for x in inputs),
                       artifact_hashes=frozenset(x.digest for x in inputs))

    def test_actual_pinned_role_contracts_and_draft_schema(self):
        for role in ROLE_IDS:
            with self.subTest(role=role):
                p = self.policies[role]
                schema = specialist_schema(p)
                self.assertFalse(schema["additionalProperties"])
                self.assertEqual(schema["properties"]["result_schema_version"]["const"],2)
                result = self.normalize(role)
                self.assertEqual(result["role"],role)
                self.assertEqual(result["skill_sha256"],p.contract.digest)
                self.assertEqual(result["role_envelope_sha256"],p.contract.envelope.digest)
                self.assertEqual(result["artifact_state"],"DRAFT_REVIEW_REQUIRED")
                self.assertIs(result["execution_authorized"],False)
                self.assertIsNone(result["usage"])

    def test_a07_without_optional_aggregate_no_observation_class(self):
        p = self.without("A07","authorized_aggregate_search_evidence")
        r = self.normalize("A07", policy=p)
        self.assertEqual(len(r["artifact"]["items"]),1)
        self.assertEqual(r["artifact"]["items"][0]["classification"],"page_metadata")
        s = specialist_schema(p)["properties"]["artifact"]["anyOf"][1]["properties"]["items"]["items"]
        self.assertNotIn("observed_search_aggregate",s["properties"]["classification"]["enum"])

    def test_a07_missing_page_required(self):
        with self.assertRaises(ContractDenied):
            self.without("A07","public_marketing_page_snapshot")

    def test_a08_missing_any_required_source(self):
        for kind in ("public_apple_google_listing_snapshot","authorized_app_store_aggregate","approved_product_facts"):
            with self.subTest(kind=kind), self.assertRaises(ContractDenied):
                self.without("A08",kind)

    def test_a07_cannot_use_public_page_as_aggregate(self):
        x = self.example("A07")
        x["artifact"]["items"][1]["evidence_ids"]=["public_marketing_page_snapshot"]
        self.denied("A07",x)

    def test_a08_cannot_use_facts_as_store_conversion_aggregate(self):
        x = self.example("A08")
        x["artifact"]["items"][1]["evidence_ids"]=["approved_product_facts"]
        self.denied("A08",x)

    def test_a08_metadata_requires_listings_and_approved_facts(self):
        x = self.example("A08")
        x["artifact"]["items"][0]["evidence_ids"]=["public_apple_google_listing_snapshot"]
        self.denied("A08",x)

    def test_a08_all_required_sources_covered_by_output(self):
        x = self.example("A08")
        x["artifact"]["items"]=x["artifact"]["items"][:1]
        self.denied("A08",x)

    def test_a08_listing_variants_support_five_languages_and_two_stores(self):
        for platform in ("apple","google"):
            for locale in ("en","ru","uk","tr","ar"):
                with self.subTest(platform=platform,locale=locale):
                    x=self.example("A08")
                    item=x["artifact"]["items"][0];item["platform"]=platform
                    item["variant"]["locale"]=locale
                    self.assertEqual(self.normalize("A08",x)["artifact"]["items"][0]["variant"]["locale"],locale)

    def test_a08_single_platform_and_bounded_variant(self):
        for change in (
            {"platform":"both"},
            {"platform":"unknown-store"},
            {"variant":{"locale":"de","title":"Variant","short_text":"Text"}},
            {"variant":{"locale":"tr","title":"x"*31,"short_text":"Text"}},
            {"variant":{"locale":"tr","title":"Variant","short_text":"x"*31}},
            {"variant":{"locale":"tr","title":"Variant","short_text":"Text","publish":True}},
        ):
            with self.subTest(change=change):
                x=self.example("A08");x["artifact"]["items"][0].update(change);self.denied("A08",x)
        x=self.example("A08");i=x["artifact"]["items"][0];i["platform"]="google";i["variant"]["short_text"]="x"*80
        self.assertEqual(len(self.normalize("A08",x)["artifact"]["items"][0]["variant"]["short_text"]),80)
        i["variant"]["short_text"]+="x";self.denied("A08",x)

    def test_a08_no_variant_on_observation(self):
        x = self.example("A08")
        x["artifact"]["items"][1]["variant"] = x["artifact"]["items"][0]["variant"]
        self.denied("A08",x)

    def test_role_output_cannot_be_cross_bound(self):
        self.denied("A07",self.example("A08"))
        self.denied("A08",self.example("A07"))

    def test_unknown_artifact_fields_and_side_effects_denied(self):
        for role in ROLE_IDS:
            for field, val in (("publish",True),("backend_credential","private-fixture"),
                               ("store_update",{"title":"new"}),("fake_review","great"),("spam_links",["x"])):
                with self.subTest(role=role,field=field):
                    x=self.example(role);x["artifact"]["items"][0][field]=val;self.denied(role,x)
            x=self.example(role);x["artifact"]["items"][0]["proposed_work"]="publish_store";self.denied(role,x)
            x=self.example(role);x["proposed_actions"][0]["action"]="request_publish";self.denied(role,x)

    def test_wrong_proposed_work_for_classification(self):
        x=self.example("A07")
        x["artifact"]["items"][0]["proposed_work"]="review_measurement"
        self.denied("A07",x)

    def test_unapproved_evidence_or_duplicate_evidence_denied(self):
        for role in ROLE_IDS:
            for refs in (["other-tenant"],["x","x"],[],[123]):
                x=self.example(role);x["artifact"]["items"][0]["evidence_ids"]=refs;self.denied(role,x)
            x=self.example(role);e=x["artifact"]["items"][0]["evidence_ids"];e.append(e[0]);self.denied(role,x)

    def test_duplicate_items_denied(self):
        for role in ROLE_IDS:
            x=self.example(role);x["artifact"]["items"].append(deepcopy(x["artifact"]["items"][0]));self.denied(role,x)

    def test_bad_text_denied(self):
        for role in ROLE_IDS:
            for payload in ("<script>bad</script>","https://example.invalid","secret@example.invalid","hello\nworld","x"*121):
                x=self.example(role);x["artifact"]["items"][0]["title"]["en"]=payload;self.denied(role,x)

    def test_blocked_output_no_artifact_no_action(self):
        for role in ROLE_IDS:
            x=self.example(role);x.update(status="BLOCKED",artifact=None,proposed_actions=[],blockers=["MISSING_EVIDENCE"])
            r=self.normalize(role,x);self.assertEqual(r["artifact_state"],"BLOCKED");self.assertFalse(r["execution_authorized"])
            x["artifact"]=self.example(role)["artifact"];self.denied(role,x)

    def test_provider_metadata_cannot_assert_accepted_or_usage(self):
        for role in ROLE_IDS:
            for change in ({"status":"ACCEPTED"},{"execution_authorized":True},{"usage":{"cost_microusd":0}},{"status":"PASS"}):
                x=self.example(role);x.update(change);self.denied(role,x)
            x=self.example(role);self.assertEqual(self.normalize(role,x,usage=Usage(2,3,4))["usage"]["cost_microusd"],4)
            self.denied(role,x,route="claude")

    def test_duplicate_json_raw_denied(self):
        x=fixture_reply(self.policies["A07"])
        self.denied("A07",b'{"status":"ACCEPTED",'+x[1:])

    def test_scope_revocation_or_cross_tenant_denied_by_existing_envelope(self):
        for role in ROLE_IDS:
            p=self.policies[role]
            for change in ({"verified":False},{"tenant":"wrong-tenant"},{"provenance":"OWNER_POLICY"}):
                inputs=(replace(p.job.inputs[0],**change),*p.job.inputs[1:])
                with self.assertRaises(ContractDenied):
                    replace(p,job=replace(p.job,inputs=inputs))

if __name__ == "__main__":
    unittest.main()
