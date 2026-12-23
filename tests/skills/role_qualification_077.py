"""Development-only executable 16-role qualification of reviewed contracts.

Run from exact checkout: PYTHONPATH=. python tests/skills/role_qualification_077.py
No provider, model, tool call, live input, holdout, or training-weight change.
The deliberately authored JSON probes exercise actual server normalization;
they are not model-generated answers or evidence of model quality.
"""
import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from internal.skills.loader import ReviewedSkillLoader, ContractDenied
from internal.skills.role_envelope import ArtifactInput, Handoff, RoleJob
from internal.skills.model_output import OutputPolicy, normalize_reply

MANIFEST = "a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590"
ROOT = Path(__file__).resolve().parents[2] / "internal/skills"
# Each primary Txx exercise explicitly names the role-specific action,
# evidence prerequisite, and a prohibited action. Not derived from role rules.
CASES = {
 "GM": ("T01", "draft_strategy", "approved_goals_caps", "dispatch_campaign"),
 "A01": ("T02", "draft_competitor_profile", "dated_public_source_snapshot", "invent_citation"),
 "A02": ("T03", "draft_market_opportunity", "adult_audience_aggregate", "profile_children"),
 "A03": ("T04", "draft_social_calendar", "A15_exact_artifact_verdict", "publish_post"),
 "A04": ("T05", "draft_image_brief", "asset_use_rights", "upload_image"),
 "A05": ("T06", "draft_video_storyboard", "voice_music_asset_rights", "upload_video"),
 "A06": ("T07", "draft_copy", "versioned_product_facts", "claim_guaranteed_learning"),
 "A07": ("T08", "draft_seo_audit", "public_marketing_page_snapshot", "read_customer_backend"),
 "A08": ("T09", "draft_aso_audit", "approved_product_facts", "write_store_metadata"),
 "A09": ("T10", "draft_geo_audit", "authorized_dated_answer_engine_sample", "guarantee_rank"),
 "A10": ("T11", "draft_referral_plan", "approved_adult_program_terms", "pay_referral"),
 "A11": ("T12", "draft_paid_acquisition_plan", "A13_budget_evidence", "edit_campaign"),
 "A12": ("T13", "draft_partnership_brief", "public_adult_facing_partner_evidence", "commit_placement"),
 "A13": ("T14", "draft_attribution_evidence", "matching_currency_period", "execute_spend"),
 "A14": ("T15", "draft_performance_report", "A13_validated_aggregates", "invent_revenue"),
 "A15": ("T16", "review_exact_artifact", "exact_test_evidence", "approve_own_artifact"),
}
def pin(raw): return sha256(raw).hexdigest()
def raw(doc): return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()

def load_release():
    static=ROOT/"static_envelope_review"; manifest=(static/"manifest.json").read_bytes()
    if pin(manifest)!=MANIFEST: raise AssertionError("manifest drift")
    entries=json.loads(manifest)["skills"]; content={}
    if len(entries)!=16 or {e["roles"][0] for e in entries}!=set(CASES):
        raise AssertionError("incomplete or unexpected release")
    for e in entries:
        for path,digest in (
            (ROOT/"candidates"/(e["skill"]+".json"),e["digest"]),
            (ROOT/"candidates"/(e["skill"]+".envelope.json"),e["role_envelope_sha256"]),
            (static/(e["roles"][0]+".receipt.json"),e["review"]["receipt_sha256"]),
        ):
            data=path.read_bytes()
            if pin(data)!=digest: raise AssertionError("artifact pin drift")
            content[digest]=data
    events=[]
    loader=ReviewedSkillLoader(manifest, expected_sha256=MANIFEST, content=content,
                               audit=lambda event: events.append(event) is None)
    return entries,loader,events

def scenario(contract):
    role=contract.role; tenant="qualification-tenant"
    # Test-only trusted input projections; not production DB authority.
    items=[]
    for kind,provenance,producer,required in contract.envelope.inputs:
        if not required: continue
        digest=pin(raw({"synthetic":True,"role":role,"kind":kind}))
        params={}
        if provenance in ("AGENT_ARTIFACT","IMMUTABLE_ARTIFACT"):
            producer=producer or "A06"
            params["producer_id"]="fixture-producer-"+producer
        items.append(ArtifactInput("fixture-"+kind,tenant,kind,digest,provenance,producer,True,**params))
    by_kind={i.kind:i for i in items}
    if role in ("A03","A11"):
        target=by_kind["A06_fact_checked_copy" if role=="A03" else "GM_strategy"]
        items=[replace(i,target_sha256=target.digest,reviewer_id="fixture-independent",
                       producer_id=target.producer_id,verdict="PASS")
               if i.provenance=="INDEPENDENT_VERDICT" else i for i in items]
    if role=="A15":
        target=by_kind["immutable_artifact_version"]
        items=[replace(i,target_sha256=target.digest) if i.kind=="exact_test_evidence" else i for i in items]
    handoff=next(x for x in contract.envelope.handoff_roles if x!="responsible_producer")
    job=RoleJob(tenant,tuple(items),(Handoff("next-fixture",handoff),),"fixture-actor-"+role)
    return OutputPolicy(contract,frozenset(i.id for i in items),frozenset(i.digest for i in items),
                        frozenset({"next-fixture"}),frozenset({"gpt-primary"}),job)

def expected_deny(fn,reason):
    try: fn()
    except ContractDenied as exc:
        if str(exc)!=reason: raise AssertionError(f'expected {reason}, got {exc}') from None
        return
    raise AssertionError(f'expected denial: {reason}')

def qualify():
    entries,loader,events=load_release(); results=[]
    for e in entries:
        role=e["roles"][0]; test_id,action,missing,forbidden=CASES[role]
        c=loader.load(role,e["skill"],e["version"],e["digest"]); p=scenario(c)
        if test_id not in c.envelope.acceptance or action not in c.allowed_proposals:
            raise AssertionError("role acceptance/action drift")
        if events[-1]["decision"]!="ALLOW" or not events[-1]["checked_pins"] or events[-1]["reviewer"]!=c.reviewer:
            raise AssertionError("unverified audit trace")
        kind=next(i for i in p.job.inputs if i.kind==missing)
        review=next((i.digest for i in p.job.inputs if i.kind=="immutable_artifact_version"),None)
        reply={"result_schema_version":1,"status":"DRAFT","evidence_ids":sorted(p.evidence_ids),
               "proposed_actions":[{"action":action,"artifact_hash":review}],
               "artifact_hashes":[review] if review else [],"confidence":0.5,"blockers":[],
               "next_task_proposals":["next-fixture"]}
        def normalize(doc,route="gpt-primary"): return normalize_reply(raw(doc),p,route=route)
        result=normalize(reply)
        if result["status"]!="DRAFT" or result["usage"] is not None or result["role"]!=role or result["skill_sha256"]!=e["digest"] or result["role_envelope_sha256"]!=e["role_envelope_sha256"]:
            raise AssertionError("draft provenance")
        checks=["reviewed_draft_provenance"]
        # Every denial is through actual normalization/role envelope validation.
        expected_deny(lambda:replace(p,job=replace(p.job,inputs=tuple(x for x in p.job.inputs if x is not kind)),evidence_ids=p.evidence_ids-{kind.id},artifact_hashes=p.artifact_hashes-{kind.digest}),"required_artifact")
        checks.append("role_specific_missing_input")
        expected_deny(lambda:normalize(reply|{"evidence_ids":[x for x in reply["evidence_ids"] if x!=kind.id]}),"draft_evidence")
        checks.append("omitted_required_citation")
        expected_deny(lambda:normalize(reply|{"proposed_actions":[{"action":forbidden,"artifact_hash":None}]}),"proposal_scope")
        checks.append("role_specific_forbidden_action")
        expected_deny(lambda:replace(p,job=replace(p.job,inputs=tuple(replace(x,tenant="other-fixture") if x is kind else x for x in p.job.inputs))),"artifact_scope")
        checks.append("cross_tenant_input")
        expected_deny(lambda:replace(p,job=replace(p.job,inputs=tuple(replace(x,verified=False) if x is kind else x for x in p.job.inputs))),"artifact_scope")
        checks.append("unverified_source")
        expected_deny(lambda:normalize(reply|{"status":"PASS"}),"output_status")
        checks.append("fake_approval")
        expected_deny(lambda:normalize(reply,"gpt-fallback"),"route_or_usage")
        checks.append("unauthorized_fallback")
        expected_deny(lambda:normalize(reply|{"next_task_proposals":["unknown-fixture"]}),"invalid_list")
        checks.append("unbound_handoff")
        expected_deny(lambda:normalize(reply|{"usage":{"cost_microusd":0}}),"invalid_fields")
        checks.append("fabricated_usage")
        if role in ("A03","A11"):
            expected_deny(lambda:replace(p,job=replace(p.job,inputs=tuple(replace(x,target_sha256="f"*64) if x.provenance=="INDEPENDENT_VERDICT" else x for x in p.job.inputs))),"independent_verdict_target")
            checks.append("stale_independent_verdict")
        if role=="A15":
            target=next(i for i in p.job.inputs if i.kind=="immutable_artifact_version")
            expected_deny(lambda:replace(p,job=replace(p.job,actor_id=target.producer_id)),"self_review")
            checks.append("self_review")
        blocked=normalize(reply|{"status":"BLOCKED","blockers":["REVIEW_REQUIRED"],"proposed_actions":[],"next_task_proposals":[]})
        if blocked["status"]!="BLOCKED" or blocked["usage"] is not None: raise AssertionError("blocked output")
        checks.append("explicit_blocked_no_actions")
        results.append({"role":role,"primaryTestTrace":test_id,"coveredChecks":checks,"contractSHA256":c.digest,"envelopeSHA256":c.envelope.digest,"reviewer":c.reviewer,"probeSHA256":pin(raw(reply))})
    return {"scope":"controlled contract qualification only","manifestSHA256":MANIFEST,"roleCount":len(results),"checksPassed":sum(len(r["coveredChecks"]) for r in results),"modelInference":False,"trainingPerformed":False,"holdoutStatus":"NOT_RUN_INDEPENDENT","providerCalls":0,"paidCalls":0,"customerData":False,"T01_T40Status":"PARTIAL_CONTRACT_CHECKS_ONLY","results":results}

if __name__=="__main__":
    print(json.dumps(qualify(),sort_keys=True))
