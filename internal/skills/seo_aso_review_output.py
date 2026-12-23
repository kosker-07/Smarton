"""Unwired proposal: exact source-conditioned A07/A08 draft observations.

No provider, broker, repository, process registration or execution changes.
The narrow typed source adapter below is a proposed review fixture format,
not an assertion that real source records already implement this schema.
No output is publication authority.
"""
from datetime import date
from hashlib import sha256
from types import MappingProxyType
import json,re
from .loader import ContractDenied,checked_json
from .model_output import OutputPolicy,normalize_reply

POLICY_VERSION="seo-aso-review-v1"
_PINS=MappingProxyType({
 "A07":("marketing-seo-audit","5ec0893f676e98ae4e877236d53b858b4bc385e5a65d01c7cfaafdb8b5521fba","b7274628a81a59a7d4b499880f0660a65e77c1260b82aa616445e229215bea40","draft_seo_audit"),
 "A08":("marketing-aso","78862870da726c04bd5df37c1aa05c18c76ca62c2077f41489dad493ad65454d","47a6874adb84a5d42b42a1379ce131fdb290ece8c636b2309be777275b726053","draft_aso_audit"),
})
_LOCALE=re.compile(r"[a-z]{2}(?:-[A-Z]{2})?",re.ASCII)
_DATE=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",re.ASCII)
_MAX_COUNT=10**12
def _deny():raise ContractDenied("seo_aso_review")
def _need(ok):
    if not ok:_deny()
def _fields(doc,names):_need(type(doc) is dict and set(doc)==set(names))
def _locale(v):_need(type(v) is str and _LOCALE.fullmatch(v) is not None);return v
def _date(v):
    _need(type(v) is str and _DATE.fullmatch(v) is not None)
    try:return date.fromisoformat(v)
    except ValueError:_deny()
def _choice(v,choices):_need(type(v) is str and v in choices);return v
def _int_or_unknown(v):
    _need(v is None or type(v) is int and 0<=v<=_MAX_COUNT);return v
def _flag(v):_need(v is None or type(v) is bool);return v
def _period(doc,cutoff):
    start,end=_date(doc["period_start"]),_date(doc["period_end"])
    _need(start<=end<=cutoff and (end-start).days<=366)
def _ratio(n,d):
    # Integer basis points, half-up, zero denominator remains UNKNOWN.
    if n is None or d is None or d==0:return None
    _need(n<=d)
    return (2*n*10000+d)//(2*d)
def _policy(policy):
    _need(type(policy) is OutputPolicy)
    c=policy.contract
    _need(c.role in _PINS)
    skill,digest,envelope,action=_PINS[c.role]
    _need((c.skill,c.version,c.digest,c.envelope.digest)==(skill,"w10-v1",digest,envelope))
    _need(c.allowed_proposals==frozenset({action}))
    policy.__post_init__()
    _need(policy.evidence_ids==frozenset(x.id for x in policy.job.inputs))
    return c.role,action

def _sources(policy,source_bytes):
    role,_=_policy(policy)
    _need(type(source_bytes) is dict and set(source_bytes)==set(policy.evidence_ids))
    docs={}
    for ref in policy.job.inputs:
        b=source_bytes[ref.id]
        _need(type(b) is bytes and 0<len(b)<=16384 and sha256(b).hexdigest()==ref.digest)
        item=checked_json(b,16384)
        _need(type(item) is dict and type(item.get("schema")) is int and item["schema"]==1)
        docs[ref.kind]=(ref.id,item)
    return role,docs

def source_observations(policy,source_bytes):
    """Deterministic observations and eligible review-only work, exact bytes."""
    role,docs=_sources(policy,source_bytes)
    rows=[];eligible={}
    def row(code,value,*ids):
        rows.append({"code":code,"state":"UNKNOWN" if value is None else "OBSERVED",
                     "value":value,"evidence_ids":sorted(ids)})
    def task(code,*ids):eligible[code]=sorted(ids)
    if role=="A07":
        page_id,page=docs["public_marketing_page_snapshot"]
        _fields(page,("schema","locale","captured_date","title_present","description_present","crawl_status","index_status"))
        locale=_locale(page["locale"]);captured=_date(page["captured_date"])
        for field in ("title_present","description_present"):
            value=_flag(page[field]);row(field,value,page_id)
            if value is False:task("review_"+field.removesuffix("_present"),page_id)
        for field,allowed in (("crawl_status",("allowed","blocked")),("index_status",("indexed","not_indexed"))):
            value=page[field]
            if value is not None:_choice(value,allowed)
            row(field,value,page_id)
            if value in ("blocked","not_indexed"):task("investigate_"+field,page_id)
        sr=docs.get("authorized_aggregate_search_evidence")
        if sr is None:
            # Missing optional search data is never invented or labelled zero.
            row("search_click_rate_bps",None,page_id)
            task("request_search_measurement",page_id)
        else:
            sid,search=sr
            _fields(search,("schema","locale","period_start","period_end","impressions","clicks"))
            _need(_locale(search["locale"])==locale);_period(search,captured)
            impressions,clicks=map(_int_or_unknown,(search["impressions"],search["clicks"]))
            rate=_ratio(clicks,impressions)
            if impressions is not None and clicks is not None:_need(clicks<=impressions)
            row("search_impressions",impressions,sid);row("search_clicks",clicks,sid);row("search_click_rate_bps",rate,sid)
            if rate is None:task("request_search_measurement",page_id,sid)
        task("review_search_intent",page_id)
    else:
        listing_id,listing=docs["public_apple_google_listing_snapshot"]
        metric_id,metric=docs["authorized_app_store_aggregate"]
        facts_id,facts=docs["approved_product_facts"]
        _fields(listing,("schema","locale","captured_date","apple_title_present","google_title_present"))
        _fields(metric,("schema","locale","period_start","period_end","product_views","installs"))
        _fields(facts,("schema","approved_locale","metadata_draft_permitted"))
        locale=_locale(listing["locale"]);captured=_date(listing["captured_date"])
        _need(locale==_locale(metric["locale"])==_locale(facts["approved_locale"]))
        _period(metric,captured);_need(type(facts["metadata_draft_permitted"]) is bool)
        for field,code in (("apple_title_present","review_apple_title"),("google_title_present","review_google_title")):
            value=_flag(listing[field]);row(field,value,listing_id)
            if value is False and facts["metadata_draft_permitted"]:task(code,listing_id,facts_id)
        views,installs=map(_int_or_unknown,(metric["product_views"],metric["installs"]))
        if views is not None and installs is not None:_need(installs<=views)
        rate=_ratio(installs,views)
        row("product_views",views,metric_id);row("installs",installs,metric_id);row("view_install_rate_bps",rate,metric_id)
        row("metadata_draft_permitted",facts["metadata_draft_permitted"],facts_id)
        if rate is None:task("request_store_measurement",metric_id)
        elif facts["metadata_draft_permitted"]:task("review_listing_experiment",listing_id,metric_id,facts_id)
        task("review_localized_listing",listing_id,facts_id)
    return rows,eligible

def normalize_seo_aso_review(raw,policy,source_bytes,*,route):
    """Normalize an authored draft proposal using exact measured source facts.

    This opt-in offline proposal parser never supplies token usage, generates
    provider output, confers a grant, claims a job or mutates source.
    Measurements are constructed only by source_observations(), not reply text.
    """
    role,action=_policy(policy);observations,allowed=source_observations(policy,source_bytes)
    doc=checked_json(raw);_need(type(doc) is dict and type(doc.get("result_schema_version")) is int and doc["result_schema_version"]==2 and "review" in doc)
    review=doc["review"];base={k:v for k,v in doc.items() if k!="review"};base["result_schema_version"]=1
    result=normalize_reply(json.dumps(base,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii"),policy,route=route)
    if result["status"]=="BLOCKED":
        _need(review is None)
        return {**result,"result_schema_version":2,"review":None,"review_state":"BLOCKED","execution_authorized":False}
    _need(result["usage"] is None and any(x["action"]==action for x in result["proposed_actions"]))
    _fields(review,("recommendations",))
    recommendations=review["recommendations"];_need(type(recommendations) is list and 1<=len(recommendations)<=8)
    seen=set();accepted=[]
    for rec in recommendations:
        _fields(rec,("code","evidence_ids"))
        code=rec["code"];ids=rec["evidence_ids"]
        _need(type(code) is str and code in allowed and code not in seen)
        _need(type(ids) is list and len(ids)==len(allowed[code]) and all(type(x) is str for x in ids))
        _need(sorted(ids)==allowed[code] and set(ids)<=set(result["evidence_ids"]))
        seen.add(code);accepted.append({"code":code,"evidence_ids":allowed[code]})
    # Missing/zero-denominator visibility must appear as explicit review work.
    for mandatory in ("request_search_measurement","request_store_measurement"):
        if mandatory in allowed:_need(mandatory in seen)
    return {**result,"result_schema_version":2,"review":{"observations":observations,"recommendations":accepted},
            "review_state":"DRAFT_REVIEW_REQUIRED","execution_authorized":False}
