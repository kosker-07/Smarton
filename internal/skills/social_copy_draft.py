"""A03/A06 reviewed OpenAI draft contracts. No publishing, dispatch or authority.

A03 only plans text/caption slots against a fact-checked copy and its exact
independent A15 PASS. Media remains withheld by the canonical role envelope.
A06 selects approved private localized fragments, never model-written claims.
Selection is a candidate; existing LocalizedCopyAuthority must materialize
its exact text and independent A15 must separately review the result.
"""
from copy import deepcopy
import json
from types import MappingProxyType

from .loader import ContractDenied, checked_json, _id
from .model_output import OutputPolicy, reply_schema, normalize_reply
from .role_envelope import validate_job
from .localized_content import LocalizedCopyAuthority, _LOCALES, _canonical

ROLE_IDS=frozenset({"A03","A06"})
_PINS=MappingProxyType({
    "A03":("marketing-social","12737abae7a82312d9c96d892e7dcbb2f019c01680ea4517a92bb897a22477ad",
           "846a934e070b736ecd245e141d7116bfb8fe00cbb6eeb9fd2cedd2ed4e575cc2","draft_social_calendar","A03_social_calendar"),
    "A06":("marketing-copywriting","dbe0691666329f85137c0d88d4e9070145ce41cd5fd7267ab4114bfe723c5288",
           "43310b068e50b61760ef2e637f94df06dd3285b7fda382f82dd8c7567a6a624c","draft_copy","A06_copy_reference_plan"),
})
_CHANNELS=("facebook","instagram","tiktok","youtube","linkedin")
_SLOTS=("morning","afternoon","evening")
_METRICS=("organic_reach","engagement_rate","click_through_rate","not_available")
_CALENDAR_KEYS={"day_offset","slot","channel","locale","format","copy_ref","brief_ref","review_ref","measurement_hypothesis"}
_VARIANT_KEYS={"locale","headline","body","cta"}

def _deny():
    raise ContractDenied("social_copy_draft")

def _refs(policy):
    if type(policy) is not OutputPolicy or policy.contract.role not in ROLE_IDS:
        _deny()
    p=_PINS[policy.contract.role]
    if (policy.contract.skill,policy.contract.version,policy.contract.digest,policy.contract.envelope.digest)!=(p[0],"w10-v1",p[1],p[2]):
        _deny()
    policy.__post_init__()
    try:
        required,_=validate_job(policy.contract.envelope,policy.job,policy.evidence_ids,policy.artifact_hashes,policy.next_task_ids)
    except (ValueError,TypeError):
        _deny()
    refs={x.kind:x for x in policy.job.inputs}
    if set(required)!=set(policy.evidence_ids) or len(refs)!=len(required):
        # No optional media or other evidence expansion in these two roles.
        _deny()
    return p,refs

def _enum(values):
    return {"type":"string","enum":list(values)}

def _object(props):
    return {"type":"object","additionalProperties":False,"required":sorted(props),"properties":props}

def _choice(value,options):
    if type(value) is not str or value not in options:_deny()
    return value

def specialist_schema(policy):
    p,refs=_refs(policy)
    base=deepcopy(reply_schema(policy))
    base["properties"]["result_schema_version"]={"type":"integer","const":2}
    base["required"].append("artifact")
    if policy.contract.role=="A03":
        row=_object({"day_offset":{"type":"integer","minimum":0,"maximum":30},"slot":_enum(_SLOTS),
            "channel":_enum(_CHANNELS),"locale":_enum(_LOCALES),"format":{"type":"string","const":"caption_draft"},
            "copy_ref":{"type":"string","const":refs["A06_fact_checked_copy"].id},
            "brief_ref":{"type":"string","const":refs["GM_strategy_brief"].id},
            "review_ref":{"type":"string","const":refs["A15_exact_artifact_verdict"].id},
            "measurement_hypothesis":_enum(_METRICS)})
        content=_object({"kind":{"type":"string","const":p[4]},
            "audience":{"type":"string","const":"adult_guardians"},
            "calendar":{"type":"array","minItems":5,"maxItems":20,"items":row}})
    else:
        fragment={"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$"}
        row=_object({"locale":_enum(_LOCALES),"headline":fragment,
            "body":{"type":"array","minItems":1,"maxItems":4,"uniqueItems":True,"items":fragment},"cta":fragment})
        content=_object({"kind":{"type":"string","const":p[4]},
            "audience":{"type":"string","const":"adult_guardians"},
            "variants":{"type":"array","minItems":5,"maxItems":5,"items":row}})
    base["properties"]["artifact"]={"anyOf":[{"type":"null"},content]}
    return base

def normalize_specialist(raw,policy,*,route,usage=None):
    p,refs=_refs(policy)
    doc=checked_json(raw)
    if type(doc) is not dict or "artifact" not in doc or type(doc.get("result_schema_version")) is not int or doc["result_schema_version"]!=2:_deny()
    artifact=doc["artifact"]
    base={k:v for k,v in doc.items() if k!="artifact"}
    base["result_schema_version"]=1
    canonical=normalize_reply(json.dumps(base,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii"),policy,route=route,usage=usage)
    if canonical["status"]=="BLOCKED":
        if artifact is not None:_deny()
        return {**canonical,"result_schema_version":2,"artifact":None,"artifact_state":"BLOCKED","execution_authorized":False}
    if canonical["proposed_actions"]!=[{"action":p[3],"artifact_hash":None}] or canonical["artifact_hashes"]!=[]:
        _deny() # Never approve, edit or publish an existing artifact here.
    is_social=policy.contract.role=="A03"
    name="calendar" if is_social else "variants"
    if type(artifact) is not dict or set(artifact)!={"kind","audience",name} or artifact["kind"]!=p[4] or artifact["audience"]!="adult_guardians":
        _deny()
    rows=artifact[name]
    if type(rows) is not list or not (5<=len(rows)<=20 if is_social else len(rows)==5):_deny()
    seen=set();selected_refs=set();locales=set();output=[]
    for row in rows:
        if type(row) is not dict or set(row)!=(_CALENDAR_KEYS if is_social else _VARIANT_KEYS):_deny()
        locale=_choice(row["locale"],_LOCALES);locales.add(locale)
        if is_social:
            if type(row["day_offset"]) is not int or not 0<=row["day_offset"]<=30:_deny()
            slot=_choice(row["slot"],_SLOTS);channel=_choice(row["channel"],_CHANNELS)
            _choice(row["measurement_hypothesis"],_METRICS)
            if (row["format"]!="caption_draft" or row["copy_ref"]!=refs["A06_fact_checked_copy"].id
                or row["brief_ref"]!=refs["GM_strategy_brief"].id or row["review_ref"]!=refs["A15_exact_artifact_verdict"].id):_deny()
            identity=(row["day_offset"],slot,channel,locale)
            if identity in seen:_deny()
            seen.add(identity)
            output.append(dict(row))
        else:
            if locale in seen or not _id(row["headline"]) or not _id(row["cta"]) or type(row["body"]) is not list or not 1<=len(row["body"])<=4 or any(not _id(x) for x in row["body"]):_deny()
            selected=[row["headline"],*row["body"],row["cta"]]
            if len(set(selected))!=len(selected):_deny()
            if any(x in selected_refs for x in selected):_deny()
            selected_refs.update(selected);seen.add(locale)
            output.append({"locale":locale,"headline":row["headline"],"body":list(row["body"]),"cta":row["cta"]})
    if locales!=set(_LOCALES):_deny()
    if is_social:
        output.sort(key=lambda x:(x["day_offset"],_SLOTS.index(x["slot"]),x["channel"],_LOCALES.index(x["locale"])))
    else:
        output.sort(key=lambda x:_LOCALES.index(x["locale"]))
    return {**canonical,"result_schema_version":2,"artifact":{"kind":p[4],"audience":"adult_guardians",name:output},
        "artifact_state":"DRAFT_REVIEW_REQUIRED" if is_social else "REFERENCE_PLAN_REVIEW_REQUIRED",
        "execution_authorized":False}

def assemble_selected_copy(raw,policy,*,route,authority,campaign,usage=None):
    """Trusted composition only. Candidate selection != materialized copy.

    Verify exact tenant, approved offer, current reviewed fragment registry
    and source binding before delegating to its existing audit/current/expiry
    checks. This returns a private draft, never an independent A15 verdict.
    The registry object is supplied only by the trusted server, not the model.
    """
    p,refs=_refs(policy)
    if policy.contract.role!="A06" or type(authority) is not LocalizedCopyAuthority or not _id(campaign):_deny()
    candidate=normalize_specialist(raw,policy,route=route,usage=usage)
    if candidate["status"]!="DRAFT":_deny()
    facts=refs["versioned_product_facts"].digest;offer=refs["approved_offer"].digest
    if (authority._tenant,authority._campaign,authority._policy)!=(policy.job.tenant,campaign,offer):_deny()
    variants=candidate["artifact"]["variants"]
    for row in variants:
        for name in (row["headline"],*row["body"],row["cta"]):
            fragment=authority._fragments.get(name)
            if fragment is None or fragment.approval_sha256!=offer or fragment.source_sha256 not in (facts,offer):_deny()
            if fragment.classification=="approved_product_fact" and fragment.source_sha256!=facts:_deny()
            if fragment.classification=="approved_offer" and fragment.source_sha256!=offer:_deny()
    return authority.assemble(_canonical({"schema":1,"campaign":campaign,"variants":variants}))
