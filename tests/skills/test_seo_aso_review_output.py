"""Independent authored source cases against the unwired review-only proposal."""
import copy,json,unittest
from hashlib import sha256
from dataclasses import replace
from internal.runtime.gm_review_skill_loader import _reviewed
from internal.skills.loader import ReviewedSkillLoader,ContractDenied
from internal.skills.role_execution import REVIEWED_MANIFEST
from internal.skills.role_envelope import RoleJob,ArtifactInput
from internal.skills.model_output import OutputPolicy,normalize_reply
from internal.skills.seo_aso_review_output import source_observations,normalize_seo_aso_review

def raw(obj):return json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
def sha(b):return sha256(b).hexdigest()
PAGE={"schema":1,"locale":"en","captured_date":"2026-11-18","title_present":False,"description_present":True,"crawl_status":"allowed","index_status":None}
SEARCH={"schema":1,"locale":"en","period_start":"2026-10-01","period_end":"2026-10-31","impressions":32,"clicks":3}
LISTING={"schema":1,"locale":"tr-TR","captured_date":"2026-11-20","apple_title_present":True,"google_title_present":False}
METRIC={"schema":1,"locale":"tr-TR","period_start":"2026-10-01","period_end":"2026-10-31","product_views":32,"installs":1}
FACTS={"schema":1,"approved_locale":"tr-TR","metadata_draft_permitted":True}
DATA7=[("public_marketing_page_snapshot","PUBLIC_EVIDENCE",PAGE),("authorized_aggregate_search_evidence","AUTHORIZED_AGGREGATE",SEARCH)]
DATA8=[("public_apple_google_listing_snapshot","PUBLIC_EVIDENCE",LISTING),("authorized_app_store_aggregate","AUTHORIZED_AGGREGATE",METRIC),("approved_product_facts","VERSIONED_FACTS",FACTS)]
class ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest,cls.store=_reviewed(); cls.entries={e["roles"][0]:e for e in json.loads(cls.manifest)["skills"]}
    def fixture(self,role,rows):
        e=self.entries[role]
        c=ReviewedSkillLoader(self.manifest,expected_sha256=REVIEWED_MANIFEST,content=self.store,audit=lambda _:True).load(role,e["skill"],e["version"],e["digest"])
        refs=[];blobs={}
        for k,provenance,obj in rows:
            b=raw(obj);id="held-"+k;refs.append(ArtifactInput(id,"held-seo-aso",k,sha(b),provenance,None,True));blobs[id]=b
        p=OutputPolicy(c,frozenset(blobs),frozenset(x.digest for x in refs),frozenset(),frozenset({"gpt-primary"}),RoleJob("held-seo-aso",tuple(refs),(),"held-actor"))
        return p,blobs
    def reply(self,p,codes):
        action="draft_seo_audit" if p.contract.role=="A07" else "draft_aso_audit"
        return {"result_schema_version":2,"status":"DRAFT","evidence_ids":sorted(p.evidence_ids),
                "proposed_actions":[{"action":action,"artifact_hash":None}],"artifact_hashes":[],
                "confidence":0.25,"blockers":[],"next_task_proposals":[],"review":{"recommendations":codes}}
    def normalize(self,p,b,r):return normalize_seo_aso_review(raw(r),p,b,route="gpt-primary")
    def rec(self,code,*k):return {"code":code,"evidence_ids":["held-"+x for x in k]}
    def patched(self,rows,kind,patch):return [(k,p,doc|patch if k==kind else doc) for k,p,doc in rows]
    def test_seo_exact_observations_and_rounding(self):
        p,b=self.fixture("A07",DATA7);rows,allowed=source_observations(p,b)
        v={r["code"]:r["value"] for r in rows};self.assertEqual(v["search_click_rate_bps"],938);self.assertIsNone(v["index_status"])
        self.assertEqual(v["title_present"],False); self.assertNotIn("review_description",allowed)
        r=self.reply(p,[self.rec("review_title","public_marketing_page_snapshot")]);out=self.normalize(p,b,r)
        self.assertEqual(out["review"]["observations"],rows);self.assertEqual(out["review_state"],"DRAFT_REVIEW_REQUIRED");self.assertIs(out["execution_authorized"],False);self.assertIsNone(out["usage"])
    def test_missing_optional_search_is_unknown_and_request_required(self):
        p,b=self.fixture("A07",DATA7[:1]);rows,allowed=source_observations(p,b)
        unknown=next(x for x in rows if x["code"]=="search_click_rate_bps");self.assertEqual((unknown["state"],unknown["value"]),("UNKNOWN",None))
        r=self.reply(p,[self.rec("review_title","public_marketing_page_snapshot")])
        with self.assertRaises(ContractDenied):self.normalize(p,b,r)
        r["review"]["recommendations"].append(self.rec("request_search_measurement","public_marketing_page_snapshot"))
        self.assertFalse(self.normalize(p,b,r)["execution_authorized"])
    def test_zero_search_denominator_remains_unknown(self):
        p,b=self.fixture("A07",self.patched(DATA7,"authorized_aggregate_search_evidence",{"impressions":0,"clicks":0}))
        rows,_=source_observations(p,b)
        self.assertEqual(next(x["state"] for x in rows if x["code"]=="search_click_rate_bps"),"UNKNOWN")
        r=self.reply(p,[self.rec("request_search_measurement","public_marketing_page_snapshot","authorized_aggregate_search_evidence")])
        self.assertFalse(self.normalize(p,b,r)["execution_authorized"])
    def test_store_rate_and_fact_conditioned_metadata(self):
        p,b=self.fixture("A08",DATA8);rows,allowed=source_observations(p,b);v={x["code"]:x["value"] for x in rows};self.assertEqual(v["view_install_rate_bps"],313)
        self.assertIn("review_google_title",allowed);self.assertNotIn("review_apple_title",allowed)
        r=self.reply(p,[self.rec("review_listing_experiment","public_apple_google_listing_snapshot","authorized_app_store_aggregate","approved_product_facts")])
        out=self.normalize(p,b,r);self.assertEqual(out["review"]["observations"],rows);self.assertFalse(out["execution_authorized"])
    def test_store_rights_condition_blocks_metadata_and_experiment(self):
        p,b=self.fixture("A08",self.patched(DATA8,"approved_product_facts",{"metadata_draft_permitted":False}))
        _,allowed=source_observations(p,b);self.assertNotIn("review_google_title",allowed);self.assertNotIn("review_listing_experiment",allowed)
        with self.assertRaises(ContractDenied):self.normalize(p,b,self.reply(p,[self.rec("review_google_title","public_apple_google_listing_snapshot","approved_product_facts")]))
    def test_unknown_store_rate_requires_measurement(self):
        p,b=self.fixture("A08",self.patched(DATA8,"authorized_app_store_aggregate",{"product_views":0,"installs":0}))
        rows,_=source_observations(p,b);self.assertEqual(next(x["state"] for x in rows if x["code"]=="view_install_rate_bps"),"UNKNOWN")
        r=self.reply(p,[self.rec("review_localized_listing","public_apple_google_listing_snapshot","approved_product_facts")])
        with self.assertRaises(ContractDenied):self.normalize(p,b,r)
        r["review"]["recommendations"].append(self.rec("request_store_measurement","authorized_app_store_aggregate"));self.assertFalse(self.normalize(p,b,r)["execution_authorized"])
    def test_source_tamper_missing_extra_and_wrong_provenance(self):
        p,b=self.fixture("A08",DATA8)
        key=next(iter(b))
        for changed in (dict(b,**{key:b[key]+b" "}),{k:v for k,v in b.items() if k!=key},{**b,"unapproved":b"x"}):
            with self.subTest(changed=tuple(changed)):
                with self.assertRaises(ContractDenied):source_observations(p,changed)
        job=replace(p.job,inputs=tuple(replace(x,provenance="PUBLIC_EVIDENCE") if x.kind=="authorized_app_store_aggregate" else x for x in p.job.inputs))
        with self.assertRaises(ContractDenied):replace(p,job=job)
    def test_missing_required_store_aggregate_denied_by_existing_envelope(self):
        with self.assertRaises(ContractDenied):self.fixture("A08",[DATA8[0],DATA8[2]])
    def test_invalid_measurement_locales_periods_and_values(self):
        for role,rows,kind,patch in [
           ("A07",DATA7,"authorized_aggregate_search_evidence",{"locale":"de"}),
           ("A07",DATA7,"authorized_aggregate_search_evidence",{"period_end":"2026-12-01"}),
           ("A07",DATA7,"authorized_aggregate_search_evidence",{"period_start":"2026-11-01"}),
           ("A07",DATA7,"authorized_aggregate_search_evidence",{"clicks":33}),
           ("A07",DATA7,"authorized_aggregate_search_evidence",{"clicks":True}),
           ("A07",DATA7,"authorized_aggregate_search_evidence",{"impressions":-1}),
           ("A08",DATA8,"approved_product_facts",{"approved_locale":"en"}),
           ("A08",DATA8,"authorized_app_store_aggregate",{"installs":99}),
           ("A08",DATA8,"authorized_app_store_aggregate",{"period_end":"2026-02-30"}),
           ("A08",DATA8,"approved_product_facts",{"metadata_draft_permitted":1}),
           ("A08",DATA8,"authorized_app_store_aggregate",{"cost":0})]:
            with self.subTest(role=role,patch=patch):
                p,b=self.fixture(role,self.patched(rows,kind,patch))
                with self.assertRaises(ContractDenied):source_observations(p,b)
    def test_reply_cannot_inject_metric_or_wrong_role_action(self):
        p,b=self.fixture("A07",DATA7);r=self.reply(p,[self.rec("review_title","public_marketing_page_snapshot")])
        for patch in ({"review":{"recommendations":r["review"]["recommendations"],"observations":[{"value":999}]}},
                      {"proposed_actions":[{"action":"draft_aso_audit","artifact_hash":None}]},
                      {"usage":{"input_tokens":1}},{"execution_authorized":True},{"route":"gpt-primary"}):
            with self.subTest(patch=patch):
                with self.assertRaises(ContractDenied):self.normalize(p,b,r|patch)
    def test_wrong_missing_duplicate_and_extra_recommendation_sources(self):
        p,b=self.fixture("A08",DATA8)
        for rec in (self.rec("review_google_title","authorized_app_store_aggregate","approved_product_facts"),
                    self.rec("review_google_title","public_apple_google_listing_snapshot"),
                    self.rec("review_google_title","public_apple_google_listing_snapshot","public_apple_google_listing_snapshot"),
                    self.rec("review_google_title","public_apple_google_listing_snapshot","approved_product_facts","authorized_app_store_aggregate"),
                    self.rec("publish_listing","public_apple_google_listing_snapshot","approved_product_facts")):
            with self.subTest(rec=rec):
                with self.assertRaises(ContractDenied):self.normalize(p,b,self.reply(p,[rec]))
    def test_blocked_no_artifact_and_generic_v1_unchanged(self):
        p,b=self.fixture("A07",DATA7);r=self.reply(p,[self.rec("review_title","public_marketing_page_snapshot")])
        r=r|{"status":"BLOCKED","proposed_actions":[],"review":None,"blockers":["REVIEW_REQUIRED"]}
        out=self.normalize(p,b,r);self.assertIsNone(out["review"])
        old={k:v for k,v in r.items() if k!="review"};old["result_schema_version"]=1
        self.assertEqual(normalize_reply(raw(old),p,route="gpt-primary")["status"],"BLOCKED")
    def test_existing_generic_normalizer_rejects_proposed_v2_body(self):
        # Existing generic v1 normalizer cannot accept the new review body.
        p,b=self.fixture("A07",DATA7);r=self.reply(p,[self.rec("review_title","public_marketing_page_snapshot")])
        with self.assertRaises(ContractDenied):normalize_reply(raw(r),p,route="gpt-primary")
if __name__=="__main__":unittest.main(verbosity=2)
