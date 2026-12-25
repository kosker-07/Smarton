"""A07/A08 evidence-bound specialist review drafts; no tools, network or execution authority."""
from copy import deepcopy
import json
from .loader import ContractDenied, checked_json
from .model_output import OutputPolicy, reply_schema, normalize_reply
from .role_envelope import validate_job
from .gm_strategy_output import _localized, _loc_schema

ROLE_IDS = frozenset(("A07", "A08"))
POLICY_VERSION = "seo-aso-artifact-v2"
_RULES = {
    "A07": ("marketing-seo-audit", "5ec0893f676e98ae4e877236d53b858b4bc385e5a65d01c7cfaafdb8b5521fba",
            "b7274628a81a59a7d4b499880f0660a65e77c1260b82aa616445e229215bea40",
            "A07_seo_audit", "draft_seo_audit"),
    "A08": ("marketing-aso", "78862870da726c04bd5df37c1aa05c18c76ca62c2077f41489dad493ad65454d",
            "47a6874adb84a5d42b42a1379ce131fdb290ece8c636b2309be777275b726053",
            "A08_aso_audit", "draft_aso_audit"),
}
_PAGE = "public_marketing_page_snapshot"
_SEARCH = "authorized_aggregate_search_evidence"
_LISTING = "public_apple_google_listing_snapshot"
_AGGREGATE = "authorized_app_store_aggregate"
_FACTS = "approved_product_facts"
# Each observation or work type has its own required evidence; a model may not
# substitute public text for aggregate metrics or approved product facts.
_ITEMS = {
    "A07": {
        "page_metadata": ("draft_metadata", (_PAGE,)),
        "crawl_index_signal": ("review_public_indexing", (_PAGE,)),
        "search_intent": ("draft_content_brief", (_PAGE,)),
        "observed_search_aggregate": ("review_measurement", (_PAGE, _SEARCH)),
        "measurement_gap": ("review_measurement", (_PAGE,)),
    },
    "A08": {
        "listing_metadata": ("review_listing", (_LISTING,)),
        "metadata_variant": ("draft_listing_metadata", (_LISTING, _FACTS)),
        "screenshot_concept": ("draft_screenshot_concept", (_LISTING, _FACTS)),
        "observed_conversion_aggregate": ("review_measurement", (_AGGREGATE,)),
        "experiment_hypothesis": ("draft_experiment", (_LISTING, _AGGREGATE, _FACTS)),
        "measurement_gap": ("review_measurement", (_LISTING,)),
    },
}
_PRIORITY = ("high", "medium", "low")
_PLATFORM = ("apple", "google", "both")
_LOCALES = ("en", "ru", "uk", "tr", "ar")
_COMMON = {"classification", "priority", "proposed_work", "title", "interpretation", "evidence_ids"}
_ARTIFACT = {"kind", "items", "limitations"}

def _deny():
    raise ContractDenied("seo_aso_artifact_v2")

def _policy(policy):
    if type(policy) is not OutputPolicy or policy.contract.role not in ROLE_IDS:
        _deny()
    policy.__post_init__()
    role = policy.contract.role
    rule = _RULES[role]
    if (policy.contract.skill, policy.contract.version, policy.contract.digest,
        policy.contract.envelope.digest) != (rule[0], "w10-v1", rule[1], rule[2]):
        _deny()
    required, _ = validate_job(policy.contract.envelope, policy.job, policy.evidence_ids,
                              policy.artifact_hashes, policy.next_task_ids)
    source_by_kind = {item.kind: item.id for item in policy.job.inputs}
    allowed = {kind: (work, sources) for kind, (work, sources) in _ITEMS[role].items()
               if all(source_by_kind.get(source) in policy.evidence_ids for source in sources)}
    if not allowed:
        _deny()
    return role, rule, required, source_by_kind, allowed

def _choice(value, options):
    if type(value) is not str or value not in options:
        _deny()
    return value

def _text(value, limit):
    # Same safe bounded text validation used in existing GM/role artifacts.
    return _localized({"tr": value, "en": value}, limit)["en"]

def _variant(value, platform):
    if type(value) is not dict or set(value) != {"locale", "title", "short_text"} or platform == "both":
        _deny()
    # Internal conservative draft limits, not a store submission guarantee.
    return {"locale": _choice(value["locale"], _LOCALES), "title": _text(value["title"], 30),
            "short_text": _text(value["short_text"], 30 if platform == "apple" else 80)}

def specialist_schema(policy):
    role, rule, _, _, allowed = _policy(policy)
    base = deepcopy(reply_schema(policy))
    base["properties"]["result_schema_version"] = {"type":"integer", "const":2}
    base["required"].append("artifact")
    props = {
        "classification": {"type":"string", "enum":list(allowed)},
        "priority": {"type":"string", "enum":list(_PRIORITY)},
        "proposed_work": {"type":"string", "enum":sorted({work for work, _ in allowed.values()})},
        "title": _loc_schema(120), "interpretation": _loc_schema(480),
        "evidence_ids": {"type":"array", "minItems":1, "maxItems":8, "uniqueItems":True,
                         "items":{"type":"string", "enum":sorted(policy.evidence_ids)}},
    }
    if role == "A08":
        props["platform"] = {"type":"string", "enum":list(_PLATFORM)}
        props["variant"] = {"anyOf":[{"type":"null"}, {"type":"object", "additionalProperties":False,
            "required":["locale","title","short_text"], "properties":{
                "locale":{"type":"string", "enum":list(_LOCALES)},
                "title":{"type":"string", "minLength":1, "maxLength":30},
                "short_text":{"type":"string", "minLength":1, "maxLength":80}}}]}
    body = {"type":"object", "additionalProperties":False, "required":sorted(_ARTIFACT), "properties":{
        "kind":{"type":"string", "const":rule[3]},
        "items":{"type":"array", "minItems":1, "maxItems":8, "items":{
            "type":"object","additionalProperties":False,"required":sorted(props),"properties":props}},
        "limitations":{"type":"array","minItems":1,"maxItems":4,"items":_loc_schema(240)}}}
    base["properties"]["artifact"] = {"anyOf":[{"type":"null"}, body]}
    return base

def normalize_specialist(raw, policy, *, route, usage=None):
    role, rule, required, source_by_kind, allowed = _policy(policy)
    doc = checked_json(raw)
    if type(doc) is not dict or "artifact" not in doc or type(doc.get("result_schema_version")) is not int or doc["result_schema_version"] != 2:
        _deny()
    artifact = doc["artifact"]
    base = {k:v for k,v in doc.items() if k != "artifact"}
    base["result_schema_version"] = 1
    checked = normalize_reply(json.dumps(base, ensure_ascii=True, separators=(",",":"), allow_nan=False).encode("ascii"),
                              policy, route=route, usage=usage)
    if checked["status"] == "BLOCKED":
        if artifact is not None:
            _deny()
        return {**checked, "result_schema_version":2, "artifact":None, "artifact_state":"BLOCKED",
                "execution_authorized":False}
    if type(artifact) is not dict or set(artifact) != _ARTIFACT or artifact["kind"] != rule[3]:
        _deny()
    if not any(x["action"] == rule[4] for x in checked["proposed_actions"]):
        _deny()
    items, limits = artifact["items"], artifact["limitations"]
    if type(items) is not list or not 1 <= len(items) <= 8 or type(limits) is not list or not 1 <= len(limits) <= 4:
        _deny()
    expected = _COMMON | ({"platform","variant"} if role == "A08" else set())
    result, seen, covered = [], set(), set()
    for item in items:
        if type(item) is not dict or set(item) != expected:
            _deny()
        classification = _choice(item["classification"], allowed)
        work, must = allowed[classification]
        if item["proposed_work"] != work or type(item["proposed_work"]) is not str:
            _deny()
        refs = item["evidence_ids"]
        if (type(refs) is not list or not 1 <= len(refs) <= 8 or
            any(type(ref) is not str or ref not in checked["evidence_ids"] for ref in refs) or len(set(refs)) != len(refs) or
            not {source_by_kind[k] for k in must} <= set(refs)):
            _deny()
        title = _localized(item["title"], 120)
        normalized = {"classification":classification,"priority":_choice(item["priority"],_PRIORITY),
                      "proposed_work":work,"title":title,"interpretation":_localized(item["interpretation"],480),
                      "evidence_ids":sorted(refs)}
        identity = (classification, title["tr"].casefold(), title["en"].casefold())
        if role == "A08":
            platform = _choice(item["platform"], _PLATFORM)
            variant = item["variant"]
            if classification == "metadata_variant":
                variant = _variant(variant, platform)
            elif variant is not None:
                _deny()
            normalized.update(platform=platform, variant=variant)
            identity += (platform, variant["locale"] if variant else None)
        if identity in seen:
            _deny()
        seen.add(identity)
        covered.update(refs)
        result.append(normalized)
    if not required <= covered:
        _deny()
    return {**checked,"result_schema_version":2,"artifact":{"kind":rule[3],"items":result,
             "limitations":[_localized(value,240) for value in limits]},
             "artifact_state":"DRAFT_REVIEW_REQUIRED","execution_authorized":False}

def fixture_reply(policy):
    """Synthetic deterministic local test reply; never use as a provider fallback."""
    role, rule, required, source_by_kind, allowed = _policy(policy)
    # This response has no access to public/store data. It exercises evidence
    # references only using the explicitly supplied synthetic policy.
    def item(classification, label, note):
        work, sources = allowed[classification]
        value = {"classification":classification,"priority":"medium","proposed_work":work,
                 "title":{"tr":label,"en":label},"interpretation":{"tr":note,"en":note},
                 "evidence_ids":[source_by_kind[k] for k in sources]}
        return value
    if role == "A07":
        items = [item("page_metadata", "Synthetic H1 audit", "Fixture only, recommend an editorial review.")]
        if "observed_search_aggregate" in allowed:
            items.append(item("observed_search_aggregate", "Synthetic search evidence","Fixture only, compare approved totals."))
    else:
        items = [item("metadata_variant", "Synthetic listing draft","Fixture only, no listing update."),
                 item("observed_conversion_aggregate", "Synthetic funnel","Fixture only, no conversion claim.")]
        items[0].update(platform="apple",variant={"locale":"tr","title":"Üç renk","short_text":"Kurmaca taslak"})
        items[1].update(platform="both",variant=None)
    value = {"result_schema_version":2, "status":"DRAFT","evidence_ids":sorted(policy.evidence_ids),
             "proposed_actions":[{"action":rule[4],"artifact_hash":None}],"artifact_hashes":[],"confidence":0.2,
             "blockers":[],"next_task_proposals":[],"artifact":{"kind":rule[3],"items":items,
             "limitations":[{"tr":"Yalnızca sentetik test.","en":"Synthetic fixture only."}]}}
    return json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")
