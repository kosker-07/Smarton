"""Review-only A11/A12 drafts on the exact cleared W10 contracts.

The model proposes evidence-linked drafts; it cannot issue an ad, budget,
outreach, contract, or execution grant. The existing coordinator/broker and
independent A15 review remain the only possible authority path.
"""
from copy import deepcopy
import json

from .loader import ContractDenied, checked_json
from .model_output import OutputPolicy, normalize_reply, reply_schema
from .role_envelope import validate_job
from .gm_strategy_output import _localized, _loc_schema

ROLE_IDS = frozenset({"A11", "A12"})
_PINS = {
    "A11": ("marketing-ads", "6aa3feee58c3bebb502614987f36a897c95805e0cfe07bccbdbd085c59273010",
            "8e474ed771dcb40c58fd5dbff6aca92df16e753096fe491cf920bfd66e4bc242", "draft_paid_acquisition_plan"),
    "A12": ("marketing-co-marketing", "c8329c476e8f42156062653eeaf4ea633db3f3bc109effa1aeb806d67b03d39d",
            "674163d532e85d8d61214a15a68d884cdbf8d0293e193571e08f1f3b268654e7", "draft_partnership_brief"),
}
_ADS = "authorized_apple_ads_aggregate"
_BUDGET = "A13_budget_evidence"
_STRATEGY = "GM_strategy"
_REVIEW = "A15_exact_artifact_verdict"
_PARTNER = "public_adult_facing_partner_evidence"
_BRAND = "approved_brand_policy"
_A11_CLASSES = {
    "cost_conversion_window": (_ADS, _BUDGET),
    "measurement_gap": (_ADS, _BUDGET),
    "ad_group_keyword_hypothesis": (_STRATEGY, _REVIEW),
    "creative_hypothesis": (_STRATEGY, _REVIEW),
    "budget_request_hypothesis": (_BUDGET, _STRATEGY, _REVIEW),
}
_METRICS = ("cost_per_conversion", "conversion_rate", "impressions", "clicks", "not_available")
_RATINGS = ("low", "medium", "high", "unknown")
_A11_FIXED = {"kind": "draft_apple_ads_media_plan", "channel": "apple_ads", "initial_ad_spend_minor": 0,
              "approval_status": "REVIEW_REQUIRED"}
_A12_FIXED = {"kind": "draft_adult_facing_partnership_shortlist", "adult_facing_only": True,
              "outreach_authorized": False, "contract_authorized": False, "approval_status": "REVIEW_REQUIRED"}
_A11_ITEM = {"classification", "title", "rationale", "metric", "evidence_ids"}
_A12_ITEM = {"partner_label", "fit_rating", "risk_rating", "collaboration_brief", "rights_disclosure",
             "measurement", "evidence_ids"}

def _deny():
    raise ContractDenied("paid_partnership_draft")

def _policy(policy):
    if type(policy) is not OutputPolicy:
        _deny()
    policy.__post_init__()
    contract = policy.contract
    rule = _PINS.get(contract.role)
    if rule is None or (contract.skill, contract.version, contract.digest, contract.envelope.digest) != (
            rule[0], "w10-v1", rule[1], rule[2]):
        _deny()
    required, _ = validate_job(contract.envelope, policy.job, policy.evidence_ids,
                               policy.artifact_hashes, policy.next_task_ids)
    return contract.role, rule, required

def _enum(values):
    return {"type": "string", "enum": list(values)}

def _fixed_schema(values):
    return {k: {"type": "boolean" if type(v) is bool else "integer" if type(v) is int else "string",
                "const": v} for k, v in values.items()}

def _body_schema(role, policy):
    refs = {"type": "array", "minItems": 1, "maxItems": 8, "uniqueItems": True,
            "items": _enum(sorted(policy.evidence_ids))}
    if role == "A11":
        fixed = _A11_FIXED
        fields = {"classification": _enum(_A11_CLASSES), "title": _loc_schema(120),
                  "rationale": _loc_schema(480), "metric": _enum(_METRICS), "evidence_ids": refs}
    else:
        fixed = _A12_FIXED
        fields = {"partner_label": _loc_schema(120), "fit_rating": _enum(_RATINGS), "risk_rating": _enum(_RATINGS),
                  "collaboration_brief": _loc_schema(480), "rights_disclosure": _loc_schema(360),
                  "measurement": _loc_schema(240), "evidence_ids": refs}
    item = {"type": "object", "additionalProperties": False, "required": sorted(fields), "properties": fields}
    props = {**_fixed_schema(fixed), "items": {"type": "array", "minItems": 1, "maxItems": 8, "items": item},
             "limitations": {"type": "array", "minItems": 1, "maxItems": 4, "items": _loc_schema(240)}}
    return {"type": "object", "additionalProperties": False, "required": sorted(props), "properties": props}

def specialist_schema(policy):
    role, _, _ = _policy(policy)
    result = deepcopy(reply_schema(policy))
    result["properties"]["result_schema_version"] = {"type": "integer", "const": 2}
    result["required"].append("artifact")
    result["properties"]["artifact"] = {"anyOf": [{"type": "null"}, _body_schema(role, policy)]}
    return result

def _choice(value, allowed):
    if type(value) is not str or value not in allowed:
        _deny()
    return value

def _refs(item, policy, canonical, kinds, source_by_kind):
    values = item["evidence_ids"]
    if (type(values) is not list or not 1 <= len(values) <= 8
            or any(type(v) is not str or v not in policy.evidence_ids or v not in canonical["evidence_ids"] for v in values)
            or len(set(values)) != len(values)
            or any(source_by_kind.get(k) not in values for k in kinds)):
        _deny()
    return sorted(values)

def normalize_specialist(raw, policy, *, route, usage=None):
    role, rule, required = _policy(policy)
    doc = checked_json(raw)
    if type(doc) is not dict or "artifact" not in doc or type(doc.get("result_schema_version")) is not int or doc["result_schema_version"] != 2:
        _deny()
    artifact = doc["artifact"]
    base = {k: v for k, v in doc.items() if k != "artifact"}
    base["result_schema_version"] = 1
    canonical = normalize_reply(json.dumps(base, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii"),
                                policy, route=route, usage=usage)
    if canonical["status"] == "BLOCKED":
        if artifact is not None:
            _deny()
        return {**canonical, "result_schema_version": 2, "artifact": None, "artifact_state": "BLOCKED",
                "execution_authorized": False}
    fixed = _A11_FIXED if role == "A11" else _A12_FIXED
    if (type(artifact) is not dict or set(artifact) != set(fixed) | {"items", "limitations"}
            or any(type(artifact[k]) is not type(v) or artifact[k] != v for k, v in fixed.items())
            or not any(x["action"] == rule[3] for x in canonical["proposed_actions"])):
        _deny()
    items, limits = artifact["items"], artifact["limitations"]
    if type(items) is not list or not 1 <= len(items) <= 8 or type(limits) is not list or not 1 <= len(limits) <= 4:
        _deny()
    source_by_kind = {x.kind: x.id for x in policy.job.inputs}
    out, seen, covered, classes = [], set(), set(), set()
    for item in items:
        if type(item) is not dict or set(item) != (_A11_ITEM if role == "A11" else _A12_ITEM):
            _deny()
        if role == "A11":
            classification = _choice(item["classification"], _A11_CLASSES)
            refs = _refs(item, policy, canonical, _A11_CLASSES[classification], source_by_kind)
            title = _localized(item["title"], 120)
            metric = _choice(item["metric"], _METRICS)
            if classification == "measurement_gap" and metric != "not_available":
                _deny()
            if classification == "cost_conversion_window" and metric not in ("cost_per_conversion", "conversion_rate"):
                _deny()
            ident = (classification, title["tr"].casefold(), title["en"].casefold())
            classes.add(classification)
            output = {"classification": classification, "title": title, "rationale": _localized(item["rationale"], 480),
                      "metric": metric, "evidence_ids": refs}
        else:
            refs = _refs(item, policy, canonical, (_PARTNER, _BRAND), source_by_kind)
            label = _localized(item["partner_label"], 120)
            ident = (label["tr"].casefold(), label["en"].casefold())
            output = {"partner_label": label, "fit_rating": _choice(item["fit_rating"], _RATINGS),
                      "risk_rating": _choice(item["risk_rating"], _RATINGS),
                      "collaboration_brief": _localized(item["collaboration_brief"], 480),
                      "rights_disclosure": _localized(item["rights_disclosure"], 360),
                      "measurement": _localized(item["measurement"], 240), "evidence_ids": refs}
        if ident in seen:
            _deny()
        seen.add(ident)
        covered.update(refs)
        out.append(output)
    if not required <= covered:
        _deny()
    if role == "A11" and (not {"ad_group_keyword_hypothesis", "budget_request_hypothesis"} <= classes
                         or not classes & {"cost_conversion_window", "measurement_gap"}):
        _deny()
    return {**canonical, "result_schema_version": 2,
            "artifact": {**fixed, "items": out, "limitations": [_localized(x, 240) for x in limits]},
            "artifact_state": "DRAFT_REVIEW_REQUIRED", "execution_authorized": False}

paid_partnership_schema = specialist_schema
normalize_paid_partnership = normalize_specialist
