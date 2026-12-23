"""Pure, review-only A06 copy and A09 answer-engine audit draft contracts.

Requires separately authorized, exact hash-bound source projections. No inference,
claim approval, provider I/O, billing, publication or credential handling.
"""
from copy import deepcopy
from datetime import date
from hashlib import sha256
import json
import re
import unicodedata

from .loader import ContractDenied, checked_json, _id
from .model_output import OutputPolicy, reply_schema, normalize_reply
from .role_envelope import validate_job

POLICY_VERSION = "role-copy-geo-v2"
SOURCE_SCHEMA = "role-copy-geo-source-v1"
_RULES = {
    "A06": ("marketing-copywriting",
            "dbe0691666329f85137c0d88d4e9070145ce41cd5fd7267ab4114bfe723c5288",
            "43310b068e50b61760ef2e637f94df06dd3285b7fda382f82dd8c7567a6a624c",
            "A06_copy_draft", "draft_copy"),
    "A09": ("marketing-ai-seo",
            "6e6e2d7fa8e2801b96c4260ac713ac58fd3ca45a0925119496815ec0ce7ca20c",
            "0f4ca7c3a72eb766c8167007a7613aa79e11f4b25284be641cc2df0e6f466349",
            "A09_answer_engine_audit", "draft_geo_audit"),
}
_LOCALE = re.compile(r"(?:tr|en|ru|uk|ar)(?:-[A-Z]{2})?", re.ASCII)
_DISALLOWED = re.compile(r"<|>|https?://|www\.|[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|\b(?:sk|Bearer)-[A-Za-z0-9_-]{8,}", re.I)
_REVIEW_WORK = ("review_page_alignment", "review_brand_fact_accuracy",
                "review_structured_content", "collect_more_authorized_samples")

def _deny():
    raise ContractDenied("role_copy_geo_v2")

def _fields(value, fields):
    if type(value) is not dict or set(value) != set(fields):
        _deny()

def _locale(value):
    if type(value) is not str or not _LOCALE.fullmatch(value):
        _deny()
    return value

def _plain(value, limit):
    if (type(value) is not str or not 1 <= len(value) <= limit or value != value.strip()
        or not value.strip() or unicodedata.normalize("NFC", value) != value
        or _DISALLOWED.search(value)
        or any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn") for c in value)):
        _deny()
    return value

def _date(value):
    if type(value) is not str or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value, re.ASCII):
        _deny()
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        _deny()
    return parsed

def _ids(value, limit=32):
    if type(value) is not list or len(value) > limit or any(not _id(x) for x in value) or len(set(value)) != len(value):
        _deny()
    return value

def _record(row, kind):
    keysets = {
        "versioned_product_facts": ("id", "locale", "slot", "approved_copy_fragment"),
        "approved_offer": ("id", "locale", "approved_copy_fragment"),
        "adult_audience_brief": ("id", "audience"),
        "campaign_locale": ("id", "locale"),
        "public_page_snapshot": ("id", "locale", "capture_date", "observed_excerpt"),
        "authorized_dated_answer_engine_sample":
            ("id", "locale", "capture_date", "prompt_excerpt", "answer_excerpt", "citation_page_ids", "citations_complete"),
        "approved_brand_facts": ("id", "locale", "approved_fact"),
    }
    if kind not in keysets:
        _deny()
    _fields(row, keysets[kind])
    if not _id(row["id"]):
        _deny()
    if "locale" in row: _locale(row["locale"])
    if "capture_date" in row: _date(row["capture_date"])
    if kind == "versioned_product_facts":
        if type(row["slot"]) is not str or row["slot"] not in ("headline", "body"):
            _deny()
        _plain(row["approved_copy_fragment"], 120 if row["slot"] == "headline" else 480)
    elif kind == "approved_offer":
        _plain(row["approved_copy_fragment"], 240)
    elif kind == "adult_audience_brief":
        if type(row["audience"]) is not str or row["audience"] not in ("adult_guardians", "adult_educators", "adults"):
            _deny()
    elif kind == "public_page_snapshot":
        _plain(row["observed_excerpt"], 480)
    elif kind == "authorized_dated_answer_engine_sample":
        _plain(row["prompt_excerpt"], 240)
        _plain(row["answer_excerpt"], 480)
        _ids(row["citation_page_ids"], 32)
        if type(row["citations_complete"]) is not bool:
            _deny()
    elif kind == "approved_brand_facts":
        _plain(row["approved_fact"], 480)
    return row

def _projection(policy, payloads):
    if type(policy) is not OutputPolicy or policy.contract.role not in _RULES:
        _deny()
    policy.__post_init__()
    rule = _RULES[policy.contract.role]
    if (policy.contract.skill, policy.contract.version, policy.contract.digest, policy.contract.envelope.digest) != (rule[0], "w10-v1", rule[1], rule[2]):
        _deny()
    required, _ = validate_job(policy.contract.envelope, policy.job, policy.evidence_ids,
                               policy.artifact_hashes, policy.next_task_ids)
    if (type(payloads) is not dict or set(payloads) != required or policy.evidence_ids != required):
        _deny()
    projected = {}
    source_refs = {}
    for ref in policy.job.inputs:
        data = payloads[ref.id]
        if type(data) is not bytes or not 0 < len(data) <= 16384 or sha256(data).hexdigest() != ref.digest:
            _deny()
        doc = checked_json(data)
        _fields(doc, ("schema", "kind", "records"))
        if doc["schema"] != SOURCE_SCHEMA or doc["kind"] != ref.kind:
            _deny()
        rows = doc["records"]
        if type(rows) is not list or not 1 <= len(rows) <= 32:
            _deny()
        byid = {}
        for raw in rows:
            row = _record(raw, ref.kind)
            if row["id"] in byid:
                _deny()
            byid[row["id"]] = row
        projected[ref.kind] = byid
        source_refs[ref.kind] = {"evidence_id": ref.id, "source_sha256": ref.digest}
    # A job carries exactly one designated adult audience and exact locale for A06.
    if policy.contract.role == "A06":
        if len(projected["adult_audience_brief"]) != 1 or len(projected["campaign_locale"]) != 1:
            _deny()
    return rule, required, projected, source_refs

def _option(values):
    values = sorted(values)
    if not values:
        _deny()
    return {"type": "string", "enum": values}

def _body_schema(role, rules, data):
    if role == "A06":
        campaign = next(iter(data["campaign_locale"].values()))
        locale = campaign["locale"]
        facts = data["versioned_product_facts"]
        offers = data["approved_offer"]
        pairs = [(h,b) for h,x in facts.items() for b,y in facts.items()
                 if x["slot"] == "headline" and y["slot"] == "body"
                 and x["locale"] == y["locale"] == locale
                 and x["approved_copy_fragment"] != y["approved_copy_fragment"]]
        fields = {
            "headline_id": _option({h for h,b in pairs}),
            "body_id": _option({b for h,b in pairs}),
            "offer_id": _option(k for k,v in offers.items() if v["locale"] == locale),
            "audience_id": _option(data["adult_audience_brief"]),
            "locale_id": _option(data["campaign_locale"]),
        }
    else:
        pages = data["public_page_snapshot"]; samples = data["authorized_dated_answer_engine_sample"]
        brands = data["approved_brand_facts"]
        triples = [(p,s,f) for p,x in pages.items() for s,y in samples.items() for f,z in brands.items()
                   if x["locale"] == y["locale"] == z["locale"]
                   and _date(x["capture_date"]) <= _date(y["capture_date"])]
        fields = {
            "page_id": _option({p for p,s,f in triples}),
            "sample_id": _option({s for p,s,f in triples}),
            "brand_fact_id": _option({f for p,s,f in triples}),
            "review_work": _option(_REVIEW_WORK),
        }
    fields["kind"] = {"type": "string", "const": rules[3]}
    return {"type": "object", "additionalProperties": False, "required": sorted(fields), "properties": fields}

def role_copy_geo_schema(policy, payloads):
    """Server-owned schema containing record IDs only; never execution authority."""
    rules, _, data, _ = _projection(policy, payloads)
    base = deepcopy(reply_schema(policy))
    base["properties"]["result_schema_version"] = {"type": "integer", "const": 2}
    base["required"].append("artifact")
    base["properties"]["artifact"] = {"anyOf": [{"type": "null"}, _body_schema(policy.contract.role, rules, data)]}
    return base

def _select(data, refs, kind, selected):
    if not _id(selected) or selected not in data[kind]:
        _deny()
    return {**refs[kind], "record_id": selected, **{k:v for k,v in data[kind][selected].items() if k != "id"}}

def normalize_role_copy_geo(raw, policy, payloads, *, route, usage=None):
    rules, required, data, refs = _projection(policy, payloads)
    body_schema = _body_schema(policy.contract.role, rules, data)
    doc = checked_json(raw)
    if (type(doc) is not dict or "artifact" not in doc or
        type(doc.get("result_schema_version")) is not int or doc["result_schema_version"] != 2):
        _deny()
    artifact = doc["artifact"]
    base = {k:v for k,v in doc.items() if k != "artifact"}
    base["result_schema_version"] = 1
    canonical = normalize_reply(json.dumps(base, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii"),
                                policy, route=route, usage=usage)
    if canonical["status"] == "BLOCKED":
        if artifact is not None: _deny()
        return {**canonical, "result_schema_version": 2, "artifact": None,
                "artifact_state": "BLOCKED", "execution_authorized": False}
    _fields(artifact, body_schema["required"])
    if (artifact["kind"] != rules[3] or set(canonical["evidence_ids"]) != required
        or canonical["proposed_actions"] != [{"action": rules[4], "artifact_hash": None}]):
        _deny()
    # Runtime validates independently; schema output is advisory only.
    for key, spec in body_schema["properties"].items():
        if "enum" in spec and (type(artifact[key]) is not str or artifact[key] not in spec["enum"]):
            _deny()
    if policy.contract.role == "A06":
        output = {k:_select(data, refs, kind, artifact[idfield]) for k,kind,idfield in (
            ("headline", "versioned_product_facts", "headline_id"),
            ("body", "versioned_product_facts", "body_id"),
            ("offer", "approved_offer", "offer_id"),
            ("audience", "adult_audience_brief", "audience_id"),
            ("campaign_locale", "campaign_locale", "locale_id"))}
        locale = output["campaign_locale"]["locale"]
        if (output["headline"]["slot"] != "headline" or output["body"]["slot"] != "body"
            or any(output[k]["locale"] != locale for k in ("headline", "body", "offer"))
            or output["headline"]["approved_copy_fragment"] == output["body"]["approved_copy_fragment"]):
            _deny()
        output["limitations"] = ["SOURCE_FRAGMENTS_ONLY", "COMBINATION_AND_CLAIMS_REQUIRE_INDEPENDENT_REVIEW"]
    else:
        page = _select(data, refs, "public_page_snapshot", artifact["page_id"])
        sample = _select(data, refs, "authorized_dated_answer_engine_sample", artifact["sample_id"])
        brand = _select(data, refs, "approved_brand_facts", artifact["brand_fact_id"])
        if page["locale"] != sample["locale"] or brand["locale"] != sample["locale"]:
            _deny()
        # No cross-time inference: if page evidence postdates the dated answer,
        # it is not evidence of the page at sample capture time.
        if _date(page["capture_date"]) > _date(sample["capture_date"]):
            _deny()
        cited = sample.pop("citation_page_ids")
        observed = page["record_id"] in cited
        state = "PAGE_CITED_IN_SAMPLE" if observed else (
            "PAGE_NOT_IN_COMPLETE_RECORDED_CITATIONS" if sample["citations_complete"] else "CITATION_UNKNOWN")
        output = {"page": page, "sample": sample, "brand_fact": brand,
                  "citation_state": state, "review_work": artifact["review_work"],
                  "limitations": ["DATED_SAMPLE_ONLY", "NO_RANKING_OR_CAUSAL_INFERENCE", "OBSERVED_ANSWER_IS_NOT_VERIFIED_BRAND_FACT"]}
    return {**canonical, "result_schema_version": 2, "artifact": {"kind": rules[3], **output},
            "artifact_state": "DRAFT_REVIEW_REQUIRED", "execution_authorized": False}

