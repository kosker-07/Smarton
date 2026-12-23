"""Reviewed role-specific draft content. Output text is never execution authority."""
from copy import deepcopy
import json
from .loader import ContractDenied,checked_json
from .model_output import OutputPolicy,reply_schema,normalize_reply
from .role_envelope import validate_job
from .gm_strategy_output import _localized,_loc_schema

POLICY_VERSION="role-artifact-v2"
_ROLES={
 "A01":("marketing-competitor-profiling","29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2","e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853","A01_competitor_profile","draft_competitor_profile",("public_offer","public_positioning","public_content","observed_ad","inference")),
 "A02":("marketing-customer-research","afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0","d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c","A02_market_matrix","draft_market_opportunity",("aggregate_adult_need","market_opportunity","seasonality","uncertainty")),
 "A14":("marketing-analytics","2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7","ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169","A14_performance_report","draft_performance_report",("observed_metric","measurement_gap","matched_period_interpretation","experiment_hypothesis"))
}
_COMMON={"kind","items","limitations"}
_ITEM={"classification","title","interpretation","evidence_ids"}
def _deny():raise ContractDenied("role_artifact_v2")
def _policy(policy):
    if type(policy) is not OutputPolicy or policy.contract.role not in _ROLES:_deny()
    policy.__post_init__()
    rule=_ROLES[policy.contract.role]
    if (policy.contract.skill,policy.contract.version,policy.contract.digest,policy.contract.envelope.digest)!=(rule[0],"w10-v1",rule[1],rule[2]):_deny()
    required,_=validate_job(policy.contract.envelope,policy.job,policy.evidence_ids,policy.artifact_hashes,policy.next_task_ids)
    return rule,required

def role_artifact_schema(policy):
    rule,_=_policy(policy)
    base=deepcopy(reply_schema(policy));base["properties"]["result_schema_version"]={"type":"integer","const":2};base["required"].append("artifact")
    item={"type":"object","additionalProperties":False,"required":sorted(_ITEM),"properties":{
       "classification":{"type":"string","enum":list(rule[5])},"title":_loc_schema(120),"interpretation":_loc_schema(480),
       "evidence_ids":{"type":"array","minItems":1,"maxItems":8,"uniqueItems":True,"items":{"type":"string","enum":sorted(policy.evidence_ids)}}}}
    body={"type":"object","additionalProperties":False,"required":sorted(_COMMON),"properties":{
       "kind":{"type":"string","const":rule[3]},"items":{"type":"array","minItems":1,"maxItems":8,"items":item},
       "limitations":{"type":"array","minItems":1,"maxItems":4,"items":_loc_schema(240)}}}
    base["properties"]["artifact"]={"anyOf":[{"type":"null"},body]};return base

def normalize_role_artifact(raw,policy,*,route,usage=None):
    rule,required=_policy(policy);doc=checked_json(raw)
    if type(doc) is not dict or "artifact" not in doc or type(doc.get("result_schema_version")) is not int or doc["result_schema_version"]!=2:_deny()
    artifact=doc["artifact"];base={k:v for k,v in doc.items() if k!="artifact"};base["result_schema_version"]=1
    canonical=normalize_reply(json.dumps(base,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii"),policy,route=route,usage=usage)
    if canonical["status"]=="BLOCKED":
        if artifact is not None:_deny()
        return {**canonical,"result_schema_version":2,"artifact":None,"artifact_state":"BLOCKED","execution_authorized":False}
    if type(artifact) is not dict or set(artifact)!=_COMMON or artifact["kind"]!=rule[3] or not any(x["action"]==rule[4] for x in canonical["proposed_actions"]):_deny()
    items=artifact["items"];limitations=artifact["limitations"]
    if type(items) is not list or not 1<=len(items)<=8 or type(limitations) is not list or not 1<=len(limitations)<=4:_deny()
    out=[];seen=set();covered=set()
    source_by_kind={x.kind:x.id for x in policy.job.inputs}
    for item in items:
        if type(item) is not dict or set(item)!=_ITEM or type(item["classification"]) is not str or item["classification"] not in rule[5]:_deny()
        refs=item["evidence_ids"]
        if type(refs) is not list or not 1<=len(refs)<=8 or any(type(x) is not str or x not in policy.evidence_ids or x not in canonical["evidence_ids"] for x in refs) or len(set(refs))!=len(refs):_deny()
        # Require role-specific evidence for observed claims. Inference isn't
        # declared as an observation, adult aggregate only for A02.
        must={
         "public_offer":"dated_public_source_snapshot","public_positioning":"dated_public_source_snapshot",
         "public_content":"dated_public_source_snapshot","observed_ad":"lawful_ad_library_observations",
         "aggregate_adult_need":"adult_audience_aggregate","observed_metric":"A13_validated_aggregates",
         "experiment_hypothesis":"experiment_definitions","matched_period_interpretation":"campaign_receipts",
        }.get(item["classification"])
        if must and source_by_kind.get(must) not in refs:_deny()
        title=_localized(item["title"],120);interpretation=_localized(item["interpretation"],480)
        ident=(item["classification"],title["tr"].casefold(),title["en"].casefold())
        if ident in seen:_deny()
        seen.add(ident);covered.update(refs);out.append({"classification":item["classification"],"title":title,
            "interpretation":interpretation,"evidence_ids":sorted(refs)})
    if not required<=covered:_deny()
    return {**canonical,"result_schema_version":2,"artifact":{"kind":rule[3],"items":out,"limitations":[_localized(x,240) for x in limitations]},
        "artifact_state":"DRAFT_REVIEW_REQUIRED","execution_authorized":False}
