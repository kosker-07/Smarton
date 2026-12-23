"""Authored deterministic independent fixtures, no real model/network/provider."""
import json
import unittest
from dataclasses import replace
from hashlib import sha256

from internal.runtime.gm_review_skill_loader import _reviewed
from internal.skills.loader import ReviewedSkillLoader, ContractDenied
from internal.skills.role_execution import REVIEWED_MANIFEST
from internal.skills.role_envelope import ArtifactInput, RoleJob
from internal.skills.model_output import OutputPolicy, normalize_reply
from internal.skills.role_artifact_output import role_artifact_schema
from internal.skills.role_copy_geo_output import (
    SOURCE_SCHEMA, role_copy_geo_schema, normalize_role_copy_geo
)

def raw(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

TENANT = "isolated-held-82"
def pdocs(role, *, held=False):
    locale = ("uk-UA" if role == "A06" else "ar-AE") if held else "tr-TR"
    if role == "A06":
        headline = "Günlük etkinlikleri keşfedin" if not held else "Перегляньте щоденні вправи"
        body = "Yetişkinler için etkinlik açıklamasını inceleyin" if not held else "Перегляньте опис вправ для дорослих"
        offer = "Mevcut seçenekleri inceleyin" if not held else "Перегляньте доступні варіанти"
        return {
            "versioned_product_facts": [
                {"id":"h-new" if held else "h","locale":locale,"slot":"headline","approved_copy_fragment":headline},
                {"id":"b-new" if held else "b","locale":locale,"slot":"body","approved_copy_fragment":body},
                {"id":"foreign-head","locale":"en-US","slot":"headline","approved_copy_fragment":"Review adult resources"}],
            "approved_offer":[{"id":"o","locale":locale,"approved_copy_fragment":offer}],
            "adult_audience_brief":[{"id":"adults","audience":"adult_guardians"}],
            "campaign_locale":[{"id":"loc","locale":locale}]
        }
    return {
        "public_page_snapshot":[{"id":"page-new" if held else "page","locale":locale,
             "capture_date":"2026-11-02","observed_excerpt":"موارد للبالغين" if held else "Yetişkinlere yönelik kaynaklar"}],
        "authorized_dated_answer_engine_sample":[{"id":"sample","locale":locale,"capture_date":"2026-11-04",
             "prompt_excerpt":"أين أجد الموارد؟" if held else "Kaynakları nerede bulabilirim?",
             "answer_excerpt":"راجع الموارد المتاحة" if held else "Mevcut kaynakları inceleyin",
             "citation_page_ids":["unverified-external"] if held else ["page", "unknown-other"],
             "citations_complete":not held}],
        "approved_brand_facts":[{"id":"fact","locale":locale,
              "approved_fact":"الموارد للبالغين فقط" if held else "Kaynaklar yetişkinlere yöneliktir"}],
    }

class CopyGeoContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        manifest,content = _reviewed()
        cls.loader = ReviewedSkillLoader(manifest, expected_sha256=REVIEWED_MANIFEST,
            content=content, audit=lambda _:True)
        cls.contracts={}
        for row in json.loads(manifest)["skills"]:
            role=row["roles"][0]
            if role in ("A06","A09"):
                cls.contracts[role]=cls.loader.load(role,row["skill"],row["version"],row["digest"])

    def fixture(self, role, docs=None, *, held=False):
        contract=self.contracts[role]
        docs=pdocs(role,held=held) if docs is None else docs
        inputs=[]; payloads={}
        for kind, provenance, producer, required in contract.envelope.inputs:
            if kind not in docs: continue
            body=raw({"schema":SOURCE_SCHEMA,"kind":kind,"records":docs[kind]})
            evidence_id="e-"+kind
            payloads[evidence_id]=body
            inputs.append(ArtifactInput(evidence_id,TENANT,kind,sha256(body).hexdigest(),provenance,producer,True))
        policy=OutputPolicy(contract,frozenset(payloads),frozenset(x.digest for x in inputs),
             frozenset(),frozenset(["gpt-primary"]),RoleJob(TENANT,tuple(inputs),(),"review-worker"))
        if role=="A06":
            artifact={"kind":"A06_copy_draft","headline_id":"h-new" if held else "h",
                     "body_id":"b-new" if held else "b","offer_id":"o","audience_id":"adults","locale_id":"loc"}
            action="draft_copy"
        else:
            artifact={"kind":"A09_answer_engine_audit","page_id":"page-new" if held else "page",
                     "sample_id":"sample","brand_fact_id":"fact","review_work":"review_page_alignment"}
            action="draft_geo_audit"
        output={"result_schema_version":2,"status":"DRAFT","evidence_ids":sorted(payloads),
                "proposed_actions":[{"action":action,"artifact_hash":None}],"artifact_hashes":[],
                "confidence":0.2,"blockers":[],"next_task_proposals":[],"artifact":artifact}
        return policy,payloads,output

    def normal(self,p,b,d):
        return normalize_role_copy_geo(raw(d),p,b,route="gpt-primary")

    def test_copy_exact_existing_contract_and_actual_source_words(self):
        p,b,d=self.fixture("A06")
        schema=role_copy_geo_schema(p,b)
        self.assertEqual(schema["properties"]["artifact"]["anyOf"][1]["properties"]["headline_id"]["enum"],["h"])
        out=self.normal(p,b,d)
        a=out["artifact"]
        self.assertEqual(a["headline"]["approved_copy_fragment"], "Günlük etkinlikleri keşfedin")
        self.assertEqual(a["offer"]["approved_copy_fragment"], "Mevcut seçenekleri inceleyin")
        self.assertEqual(a["headline"]["source_sha256"],sha256(b[a["headline"]["evidence_id"]]).hexdigest())
        self.assertEqual(a["audience"]["audience"],"adult_guardians")
        self.assertEqual(out["artifact_state"],"DRAFT_REVIEW_REQUIRED")
        self.assertFalse(out["execution_authorized"]);self.assertIsNone(out["usage"])

    def test_held_copy_distinct_locale_and_source(self):
        p,b,d=self.fixture("A06",held=True)
        o=self.normal(p,b,d)["artifact"]
        self.assertEqual(o["campaign_locale"]["locale"],"uk-UA")
        self.assertEqual(o["headline"]["record_id"],"h-new")
        d["artifact"]["headline_id"]="h"
        with self.assertRaises(ContractDenied):self.normal(p,b,d)

    def test_copy_wrong_locale_or_swapped_slot(self):
        p,b,d=self.fixture("A06")
        for bad in ("foreign-head","b","not-found"):
            d["artifact"]["headline_id"]=bad
            with self.subTest(bad=bad),self.assertRaises(ContractDenied):self.normal(p,b,d)

    def test_model_cannot_add_new_facts_prices_or_publication(self):
        p,b,d=self.fixture("A06")
        for key,value in (("headline","Guaranteed benefit"),("price",1),("publish",True)):
            d["artifact"][key]=value
            with self.subTest(key=key),self.assertRaises(ContractDenied):self.normal(p,b,d)
            del d["artifact"][key]
        d["proposed_actions"][0]["action"]="publish_campaign"
        with self.assertRaises(ContractDenied):self.normal(p,b,d)

    def test_hash_bound_source_mutation_denied(self):
        p,b,d=self.fixture("A06")
        k="e-versioned_product_facts";m=json.loads(b[k])
        m["records"][0]["approved_copy_fragment"]="Altered phrase"
        b[k]=raw(m)
        with self.assertRaises(ContractDenied):role_copy_geo_schema(p,b)
        with self.assertRaises(ContractDenied):self.normal(p,b,d)

    def test_unreviewed_source_bytes_and_wrong_schema_denied(self):
        p,b,d=self.fixture("A06")
        k="e-versioned_product_facts"
        untyped=raw({"features":["Not approved as a copy fragment"]})
        refs=tuple(replace(x,digest=sha256(untyped).hexdigest()) if x.id==k else x for x in p.job.inputs)
        p=replace(p, job=replace(p.job,inputs=refs),artifact_hashes=frozenset(x.digest for x in refs))
        b[k]=untyped
        with self.assertRaises(ContractDenied):role_copy_geo_schema(p,b)

    def test_no_unknown_offer_or_wrong_audience(self):
        docs=pdocs("A06");docs["adult_audience_brief"][0]["audience"]="children"
        p,b,d=self.fixture("A06",docs)
        with self.assertRaises(ContractDenied):role_copy_geo_schema(p,b)
        docs=pdocs("A06");docs["approved_offer"][0]["locale"]="en-US"
        p,b,d=self.fixture("A06",docs)
        with self.assertRaises(ContractDenied):role_copy_geo_schema(p,b)

    def test_a06_preflight_no_distinct_copy_combination_denies(self):
        docs=pdocs("A06")
        docs["versioned_product_facts"][1]["approved_copy_fragment"]=docs["versioned_product_facts"][0]["approved_copy_fragment"]
        p,b,d=self.fixture("A06",docs)
        with self.assertRaises(ContractDenied):role_copy_geo_schema(p,b)

    def test_a09_preflight_no_coherent_dated_locale_triple_denies(self):
        docs=pdocs("A09")
        docs["approved_brand_facts"][0]["locale"]="en-US"
        p,b,d=self.fixture("A09",docs)
        with self.assertRaises(ContractDenied):role_copy_geo_schema(p,b)

    def test_missing_required_reply_evidence_blocks(self):
        p,b,d=self.fixture("A06");d["evidence_ids"].remove("e-approved_offer")
        with self.assertRaises(ContractDenied):self.normal(p,b,d)

    def test_a09_derived_observed_citation_not_generated(self):
        p,b,d=self.fixture("A09")
        out=self.normal(p,b,d);a=out["artifact"]
        self.assertEqual(a["citation_state"],"PAGE_CITED_IN_SAMPLE")
        self.assertEqual(a["sample"]["capture_date"],"2026-11-04")
        self.assertEqual(a["brand_fact"]["approved_fact"],"Kaynaklar yetişkinlere yöneliktir")
        self.assertNotIn("citation_page_ids",a["sample"])
        self.assertNotIn("unknown-other",json.dumps(a))
        self.assertFalse(out["execution_authorized"])

    def test_held_a09_unknown_not_false_negative(self):
        p,b,d=self.fixture("A09",held=True)
        a=self.normal(p,b,d)["artifact"]
        self.assertEqual(a["page"]["locale"],"ar-AE")
        self.assertEqual(a["citation_state"],"CITATION_UNKNOWN")
        self.assertEqual(a["page"]["record_id"],"page-new")
        self.assertNotIn("unverified-external", json.dumps(a))

    def test_complete_absence_only_qualified(self):
        docs=pdocs("A09");docs["authorized_dated_answer_engine_sample"][0]["citation_page_ids"]=[]
        p,b,d=self.fixture("A09",docs)
        a=self.normal(p,b,d)["artifact"]
        self.assertEqual(a["citation_state"],"PAGE_NOT_IN_COMPLETE_RECORDED_CITATIONS")
        self.assertIn("NO_RANKING_OR_CAUSAL_INFERENCE",a["limitations"])

    def test_a09_fabricated_links_claims_or_visibility_scores_denied(self):
        p,b,d=self.fixture("A09")
        for key,value in (("citation_state","PAGE_CITED_IN_SAMPLE"),("source_url","https://wrong.invalid"),("rank",1)):
            d["artifact"][key]=value
            with self.subTest(key=key),self.assertRaises(ContractDenied):self.normal(p,b,d)
            del d["artifact"][key]
        d["artifact"]["page_id"]="invented"
        with self.assertRaises(ContractDenied):self.normal(p,b,d)

    def test_a09_date_and_locale_fences(self):
        docs=pdocs("A09");docs["public_page_snapshot"][0]["capture_date"]="2026-11-05"
        p,b,d=self.fixture("A09",docs)
        with self.assertRaises(ContractDenied):self.normal(p,b,d)
        docs=pdocs("A09");docs["approved_brand_facts"][0]["locale"]="en-US"
        p,b,d=self.fixture("A09",docs)
        with self.assertRaises(ContractDenied):self.normal(p,b,d)
        docs=pdocs("A09");docs["authorized_dated_answer_engine_sample"][0]["capture_date"]="2026-02-30"
        p,b,d=self.fixture("A09",docs)
        with self.assertRaises(ContractDenied):role_copy_geo_schema(p,b)

    def test_raw_evidence_no_markup_urls_or_duplicate_keys(self):
        docs=pdocs("A06");docs["approved_offer"][0]["approved_copy_fragment"]="https://unknown.invalid"
        p,b,d=self.fixture("A06",docs)
        with self.assertRaises(ContractDenied):role_copy_geo_schema(p,b)
        docs=pdocs("A09");docs["public_page_snapshot"].append(docs["public_page_snapshot"][0].copy())
        p,b,d=self.fixture("A09",docs)
        with self.assertRaises(ContractDenied):role_copy_geo_schema(p,b)

    def test_blocked_and_legacy_v1_unchanged(self):
        for role in ("A06","A09"):
            p,b,d=self.fixture(role)
            legacy={k:v for k,v in d.items() if k!="artifact"};legacy["result_schema_version"]=1
            self.assertEqual(normalize_reply(raw(legacy),p,route="gpt-primary")["status"],"DRAFT")
            with self.assertRaises(ContractDenied):role_artifact_schema(p)
            d.update(status="BLOCKED",blockers=["MISSING_EVIDENCE"],proposed_actions=[],artifact=None)
            self.assertEqual(self.normal(p,b,d)["artifact_state"],"BLOCKED")
            d["artifact"]={"forged":True}
            with self.assertRaises(ContractDenied):self.normal(p,b,d)

if __name__ == "__main__":
    unittest.main(verbosity=2)

