import copy,json,unittest
from dataclasses import replace
from hashlib import sha256
from internal.skills.social_copy_draft import (ROLE_IDS,_PINS,specialist_schema,normalize_specialist,assemble_selected_copy)
from internal.skills.loader import ReviewedSkillLoader,ContractDenied
from internal.skills.role_execution import REVIEWED_MANIFEST
from internal.skills.localized_content import ApprovedFragment,LocalizedCopyAuthority,_canonical,_LOCALES
from internal.skills.model_output import Usage
from test_role_execution import Spy
from test_contracts import fixture_policy,raw

def reviewed_policy(role):
    s=Spy();rule=_PINS[role]
    contract=ReviewedSkillLoader(s.manifest,expected_sha256=REVIEWED_MANIFEST,content=s.content,audit=lambda _:True).load(role,rule[0],"w10-v1",rule[1])
    return fixture_policy(contract)
def fixture_reply(policy):
    p=_PINS[policy.contract.role];refs={x.kind:x for x in policy.job.inputs}
    base={"result_schema_version":2,"status":"DRAFT","evidence_ids":sorted(policy.evidence_ids),
        "proposed_actions":[{"action":p[3],"artifact_hash":None}],"artifact_hashes":[],
        "confidence":.5,"blockers":[],"next_task_proposals":[]}
    if policy.contract.role=="A03":
        body={"calendar":[{"day_offset":i,"slot":"morning","channel":"facebook","locale":locale,
             "format":"caption_draft","copy_ref":refs["A06_fact_checked_copy"].id,"brief_ref":refs["GM_strategy_brief"].id,
             "review_ref":refs["A15_exact_artifact_verdict"].id,"measurement_hypothesis":"engagement_rate"}
             for i,locale in enumerate(_LOCALES)]}
    else:
        body={"variants":[{"locale":locale,"headline":locale+"-headline","body":[locale+"-body"],"cta":locale+"-cta"} for locale in _LOCALES]}
    return {**base,"artifact":{"kind":p[4],"audience":"adult_guardians",**body}}

WORDS={
 "en":("Explore colors","A colorful practice page","Learn more"),
 "ru":("Изучайте цвета","Красочная страница для практики","Узнать больше"),
 "uk":("Вивчайте кольори","Кольорова сторінка для практики","Дізнатися більше"),
 "tr":("Renkleri keşfedin","Renkli bir alıştırma sayfası","Daha fazlasını öğrenin"),
 "ar":("استكشف الألوان","صفحة تدريب ملونة","اعرف المزيد"),
}
def registry(policy,*,tenant=None,wrong_ref=None,wrong_source=False,wrong_approval=False,expires=200,clock=lambda:100,current=None,audit=None):
    refs={x.kind:x for x in policy.job.inputs};tenant=policy.job.tenant if tenant is None else tenant
    fact=refs["versioned_product_facts"].digest;offer=refs["approved_offer"].digest
    records=[]
    for locale in _LOCALES:
        for i,kind in enumerate(("headline","body","cta")):
            ref=locale+"-"+kind
            source=("f"*64 if wrong_source and ref==wrong_ref else fact)
            approval=("e"*64 if wrong_approval and ref==wrong_ref else offer)
            records.append(ApprovedFragment(ref,tenant,locale,kind,"approved_nonclaim",WORDS[locale][i],source,approval,expires,True))
    records=tuple(records)
    pin=sha256(_canonical({"tenant":tenant,"campaign":"copy-fixture","policy":offer,
                "fragments":sorted((r.fragment_id,r.digest) for r in records)})).hexdigest()
    return LocalizedCopyAuthority(tenant=tenant,campaign="copy-fixture",approved_policy_sha256=offer,fragments=records,
          expected_manifest_sha256=pin,clock=clock,current_manifest=current or (lambda:pin),audit=audit or (lambda _:True))
class SpecialistTests(unittest.TestCase):
    def test_exact_reviewed_policy_schema_both(self):
        for role in ROLE_IDS:
            with self.subTest(role=role):
                p=reviewed_policy(role);s=specialist_schema(p)
                self.assertFalse(s["additionalProperties"])
                self.assertEqual(s["properties"]["result_schema_version"]["const"],2)
                d=fixture_reply(p);out=normalize_specialist(raw(d),p,route="gpt-primary",usage=Usage(10,5,11))
                self.assertEqual(out["role"],role)
                self.assertEqual(out["artifact"]["kind"],_PINS[role][4])
                self.assertFalse(out["execution_authorized"])
                self.assertEqual(out["usage"]["cost_microusd"],11)
    def test_A03_exact_copy_review_and_draft_only(self):
        p=reviewed_policy("A03");d=fixture_reply(p)
        out=normalize_specialist(raw(d),p,route="gpt-primary")
        self.assertEqual(out["artifact_state"],"DRAFT_REVIEW_REQUIRED")
        self.assertEqual([x["locale"] for x in out["artifact"]["calendar"]],list(_LOCALES))
        changes=(
          lambda v:v["artifact"]["calendar"][0].update(copy_ref="forged"),
          lambda v:v["artifact"]["calendar"][0].update(review_ref="forged"),
          lambda v:v["artifact"]["calendar"][0].update(brief_ref="forged"),
          lambda v:v["artifact"]["calendar"][0].update(day_offset=True),
          lambda v:v["artifact"]["calendar"][0].update(format="video"),
          lambda v:v["artifact"]["calendar"][0].update(publish_at="tomorrow"),
          lambda v:v["artifact"]["calendar"][0].update(measurement_hypothesis="actual_100000_views"),
          lambda v:v["artifact"]["calendar"][0].update(locale="de"),
          lambda v:v["artifact"]["calendar"][0].update(caption="invented text"),
          lambda v:v["artifact"].update(audience="children"),
          lambda v:v["artifact"]["calendar"].append(v["artifact"]["calendar"][0]),
          lambda v:v["artifact"]["calendar"].pop(),
          lambda v:v.update(execution_authorized=True),
          lambda v:v.update(proposed_actions=[{"action":"publish","artifact_hash":None}]),
        )
        for change in changes:
            x=copy.deepcopy(d);change(x)
            with self.assertRaises(ContractDenied):normalize_specialist(raw(x),p,route="gpt-primary")
    def test_A03_canonical_input_rejects_forged_verdict(self):
        p=reviewed_policy("A03");j=p.job
        refs=tuple(replace(x,target_sha256="a"*64) if x.kind=="A15_exact_artifact_verdict" else x for x in j.inputs)
        with self.assertRaises(ContractDenied):replace(p,job=replace(j,inputs=refs))
    def test_A06_reference_candidate_no_claims(self):
        p=reviewed_policy("A06");d=fixture_reply(p)
        out=normalize_specialist(raw(d),p,route="gpt-primary")
        self.assertEqual(out["artifact_state"],"REFERENCE_PLAN_REVIEW_REQUIRED")
        self.assertFalse(out["execution_authorized"])
        changes=(
          lambda v:v["artifact"]["variants"][0].update(headline="Guaranteed success"),
          lambda v:v["artifact"]["variants"][0].update(body=["https://not-approved.invalid"]),
          lambda v:v["artifact"]["variants"][0].update(cta="Call now!"),
          lambda v:v["artifact"]["variants"][0].update(text="Invented offer"),
          lambda v:v["artifact"]["variants"][0].update(locale="de"),
          lambda v:v["artifact"]["variants"][0].update(locale="ru"),
          lambda v:v["artifact"]["variants"][0].update(body=["en-body","en-body"]),
          lambda v:v["artifact"]["variants"][1].update(headline="en-headline"),
          lambda v:v["artifact"]["variants"].pop(),
          lambda v:v["artifact"].update(audience="children"),
          lambda v:v.update(proposed_actions=[{"action":"draft_copy","artifact_hash":next(iter(p.artifact_hashes))}]),
        )
        for change in changes:
            x=copy.deepcopy(d);change(x)
            with self.assertRaises(ContractDenied):normalize_specialist(raw(x),p,route="gpt-primary")
    def test_A06_materializes_exact_existing_five_language_registry(self):
        p=reviewed_policy("A06");d=fixture_reply(p);audits=[]
        a=registry(p,audit=lambda rec:audits.append(rec) or True)
        draft=assemble_selected_copy(raw(d),p,route="gpt-primary",authority=a,campaign="copy-fixture")
        doc=json.loads(draft.content)
        self.assertEqual(draft.state,"REVIEW_PENDING")
        self.assertEqual(doc["brand_slogan"],"PLAY, ENJOY & LEARN")
        self.assertEqual([x["locale"] for x in doc["variants"]],list(_LOCALES))
        self.assertEqual([x["headline"] for x in doc["variants"]],[WORDS[l][0] for l in _LOCALES])
        self.assertEqual(len(audits),1)
        self.assertEqual(audits[0]["draft_sha256"],sha256(draft.content).hexdigest())
        self.assertEqual(len(audits[0]["references"]),15)
    def test_A06_materialization_rechecks_scope_registry_and_audit(self):
        p=reviewed_policy("A06");d=fixture_reply(p)
        for a in (registry(p,tenant="different-tenant"),registry(p,wrong_ref="en-headline",wrong_source=True),
                  registry(p,wrong_ref="en-headline",wrong_approval=True),registry(p,expires=99),registry(p,current=lambda:"revoked"),
                  registry(p,audit=lambda _:False)):
            with self.assertRaises(ContractDenied):assemble_selected_copy(raw(d),p,route="gpt-primary",authority=a,campaign="copy-fixture")
        bad=copy.deepcopy(d);bad["artifact"]["variants"][0]["headline"]="unregistered"
        with self.assertRaises(ContractDenied):assemble_selected_copy(raw(bad),p,route="gpt-primary",authority=registry(p),campaign="copy-fixture")
        with self.assertRaises(ContractDenied):assemble_selected_copy(raw(d),p,route="gpt-primary",authority=registry(p),campaign="wrong")
    def test_blocked_cannot_return_artifact_or_execute(self):
        for role in ROLE_IDS:
            p=reviewed_policy(role);d=fixture_reply(p)
            d.update(status="BLOCKED",proposed_actions=[],blockers=["MISSING_EVIDENCE"],artifact=None)
            self.assertEqual(normalize_specialist(raw(d),p,route="gpt-primary")["artifact_state"],"BLOCKED")
            d["artifact"]=fixture_reply(p)["artifact"]
            with self.assertRaises(ContractDenied):normalize_specialist(raw(d),p,route="gpt-primary")
if __name__=="__main__":unittest.main()
