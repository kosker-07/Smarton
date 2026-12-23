"""Review-only GM strategy v2: meaningful bounded draft, never an action executor."""
from copy import deepcopy
import json,re,unicodedata
from .loader import ContractDenied,checked_json
from .model_output import OutputPolicy,reply_schema,normalize_reply
from .role_envelope import validate_job

POLICY_VERSION="gm-strategy-v2"
_SKILL="marketing-marketing-plan"
_SKILL_SHA="ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30"
_ENVELOPE_SHA="50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca"
_CHANNELS=("website","organic_search","email","organic_social","app_store","research","analytics")
_ACTIONS=("research","draft_content","improve_measurement","review_experiment","review_existing_asset")
_METRICS=("sessions","qualified_leads","conversion_rate","engagement_rate","organic_visibility","retention","not_available")
_HORIZONS=("next_7_days","next_30_days","next_90_days")
_PRIORITY=("high","medium","low")
_STRATEGY_KEYS={"objective","recommendations","limitations"}
_REC_KEYS={"title","rationale","channel","proposed_work","metric","horizon","priority","evidence_ids"}
_LOCALIZED={"tr","en"}
# Both languages required so the customer can switch without a second model
# request. No commands/URLs/HTML, never use generated text as authority.
_DISALLOWED=re.compile(r"(<|>|https?://|www\.|[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|\b(?:sk|Bearer)-[A-Za-z0-9_-]{8,})",re.IGNORECASE)

def _reject():raise ContractDenied("gm_strategy_output")
def _check(policy):
    if type(policy) is not OutputPolicy or (policy.contract.role,policy.contract.skill,policy.contract.version,
        policy.contract.digest,policy.contract.envelope.digest)!=("GM",_SKILL,"w10-v1",_SKILL_SHA,_ENVELOPE_SHA):_reject()
    policy.__post_init__()
    required,_=validate_job(policy.contract.envelope,policy.job,policy.evidence_ids,policy.artifact_hashes,policy.next_task_ids)
    if len(required)!=6 or len(policy.evidence_ids)!=6 or required!=policy.evidence_ids:_reject()
    return required

def _loc_schema(maxlen):
    return {"type":"object","additionalProperties":False,"required":["tr","en"],
            "properties":{k:{"type":"string","minLength":1,"maxLength":maxlen} for k in ("tr","en")}}

def gm_reply_schema(policy):
    evidence=_check(policy)
    base=deepcopy(reply_schema(policy))
    base["properties"]["result_schema_version"]={"type":"integer","const":2}
    base["required"].append("strategy")
    rec={"type":"object","additionalProperties":False,"required":sorted(_REC_KEYS),"properties":{
      "title":_loc_schema(120),"rationale":_loc_schema(480),"channel":{"type":"string","enum":list(_CHANNELS)},
      "proposed_work":{"type":"string","enum":list(_ACTIONS)},"metric":{"type":"string","enum":list(_METRICS)},
      "horizon":{"type":"string","enum":list(_HORIZONS)},"priority":{"type":"string","enum":list(_PRIORITY)},
      "evidence_ids":{"type":"array","minItems":1,"maxItems":6,"uniqueItems":True,"items":{"type":"string","enum":sorted(evidence)}}}}
    base["properties"]["strategy"]={"anyOf":[{"type":"null"},{"type":"object","additionalProperties":False,
      "required":sorted(_STRATEGY_KEYS),"properties":{"objective":_loc_schema(280),
      "recommendations":{"type":"array","minItems":1,"maxItems":6,"items":rec},
      "limitations":{"type":"array","minItems":1,"maxItems":4,"items":_loc_schema(240)}}}]}
    return base

def _localized(x,maxlen):
    if type(x) is not dict or set(x)!=_LOCALIZED:_reject()
    out={}
    for lang,v in x.items():
        if type(v) is not str or not 1<=len(v)<=maxlen or v.strip()!=v or not v.strip() or unicodedata.normalize("NFC",v)!=v:_reject()
        if any(unicodedata.category(c) in ("Cc","Cf","Cs","Co","Cn") for c in v) or _DISALLOWED.search(v):_reject()
        out[lang]=v
    return out

def _choice(value,choices):
    if type(value) is not str or value not in choices:_reject()
    return value

def normalize_gm_reply(raw,policy,*,route,usage=None):
    required=_check(policy)
    doc=checked_json(raw)
    if type(doc) is not dict or "strategy" not in doc or type(doc.get("result_schema_version")) is not int or doc["result_schema_version"]!=2:_reject()
    # Validate all existing v1 protections as well. Unknown fields, forged
    # telemetry, unapproved actions, claims and evidence remain rejected.
    strategy=doc["strategy"]
    base={k:v for k,v in doc.items() if k!="strategy"};base["result_schema_version"]=1
    canonical=normalize_reply(json.dumps(base,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii"),policy,route=route,usage=usage)
    if canonical["status"]=="BLOCKED":
        if strategy is not None:_reject()
        return {**canonical,"result_schema_version":2,"strategy":None,"strategy_state":"BLOCKED","execution_authorized":False}
    if type(strategy) is not dict or set(strategy)!=_STRATEGY_KEYS:_reject()
    if not any(x["action"]=="draft_strategy" for x in canonical["proposed_actions"]):_reject()
    recs=strategy["recommendations"];limits=strategy["limitations"]
    if type(recs) is not list or not 1<=len(recs)<=6 or type(limits) is not list or not 1<=len(limits)<=4:_reject()
    result=[];seen=set();covered=set()
    # No invented evidence IDs or claims that the model approved a campaign.
    for rec in recs:
        if type(rec) is not dict or set(rec)!=_REC_KEYS:_reject()
        refs=rec["evidence_ids"]
        if type(refs) is not list or not 1<=len(refs)<=6 or any(type(x) is not str or x not in required for x in refs) or len(set(refs))!=len(refs):_reject()
        title=_localized(rec["title"],120)
        choice=(_choice(rec["channel"],_CHANNELS),_choice(rec["proposed_work"],_ACTIONS),_choice(rec["metric"],_METRICS),
                _choice(rec["horizon"],_HORIZONS),_choice(rec["priority"],_PRIORITY))
        identity=(title["tr"].casefold(),title["en"].casefold(),choice[0],choice[1])
        if identity in seen:_reject()
        seen.add(identity);covered.update(refs)
        result.append({"title":title,"rationale":_localized(rec["rationale"],480),"channel":choice[0],"proposed_work":choice[1],
            "metric":choice[2],"horizon":choice[3],"priority":choice[4],"evidence_ids":sorted(refs)})
    if covered!=required:_reject()
    return {**canonical,"result_schema_version":2,"strategy":{"objective":_localized(strategy["objective"],280),
      "recommendations":result,"limitations":[_localized(x,240) for x in limits]},
      "strategy_state":"DRAFT_REVIEW_REQUIRED","execution_authorized":False}
