"""A09 GEO and A10 referral draft artifact contracts.

Only verified server-side OutputPolicy refs are accepted. This module defines
provider request schemas and detached normalized drafts, never a tool, network
transport, budget authority or independent release review.
"""
from copy import deepcopy
import json
from types import MappingProxyType
from .loader import ContractDenied, checked_json
from .model_output import OutputPolicy, reply_schema, normalize_reply
from .role_envelope import validate_job
from .gm_strategy_output import _localized, _loc_schema

POLICY_VERSION = "role-artifact-v2"
ROLE_IDS = frozenset(("A09", "A10"))

# Reuse the exact reviewed skill and envelope identities. Each classification
# must cite the bound artifact refs of the given kinds, not a model URL or claim.
_RULES = MappingProxyType({
    "A09": (
        "marketing-ai-seo",
        "6e6e2d7fa8e2801b96c4260ac713ac58fd3ca45a0925119496815ec0ce7ca20c",
        "0f4ca7c3a72eb766c8167007a7613aa79e11f4b25284be641cc2df0e6f466349",
        "A09_geo_audit", "draft_geo_audit",
        MappingProxyType({
            "observed_visibility": ("authorized_dated_answer_engine_sample",),
            "citation_evidence": ("authorized_dated_answer_engine_sample", "public_page_snapshot"),
            "brand_fact_comparison": ("approved_brand_facts", "public_page_snapshot"),
            "content_opportunity": ("public_page_snapshot", "approved_brand_facts"),
            "structured_data_recommendation": ("public_page_snapshot", "approved_brand_facts"),
        }),
    ),
    "A10": (
        "marketing-referrals",
        "4e332b8b9678b2ae00124f4690c2b7f2b3ad629cacabf359dda683a0e4c46077",
        "36543932e6eb50a16c8faf868f8d0fc39b5779ca99b99553fdcbc677b5171658",
        "A10_referral_proposal", "draft_referral_plan",
        MappingProxyType({
            "adult_partner_fit": ("approved_adult_program_terms", "public_partner_evidence"),
            "eligibility_review": ("approved_adult_program_terms",),
            "disclosure_checklist": ("approved_adult_program_terms",),
            "aggregate_measurement_plan": ("approved_adult_program_terms",),
            "economic_assumption": ("approved_adult_program_terms", "public_partner_evidence"),
        }),
    ),
})
_ARTIFACT_KEYS = {"kind", "items", "limitations"}
_ITEM_KEYS = {"classification", "title", "interpretation", "evidence_ids"}


def _deny():
    raise ContractDenied("geo_affiliate_artifact")


def _policy(policy):
    if type(policy) is not OutputPolicy or policy.contract.role not in ROLE_IDS:
        _deny()
    policy.__post_init__()
    rule = _RULES[policy.contract.role]
    if (policy.contract.skill, policy.contract.version, policy.contract.digest,
            policy.contract.envelope.digest) != (rule[0], "w10-v1", rule[1], rule[2]):
        _deny()
    required, _ = validate_job(policy.contract.envelope, policy.job,
                               policy.evidence_ids, policy.artifact_hashes, policy.next_task_ids)
    return rule, required


def specialist_schema(policy):
    """Role-specific closed JSON schema for the existing GPT request builder."""
    rule, _ = _policy(policy)
    base = deepcopy(reply_schema(policy))
    base["properties"]["result_schema_version"] = {"type": "integer", "const": 2}
    base["required"].append("artifact")
    item = {
        "type": "object", "additionalProperties": False, "required": sorted(_ITEM_KEYS),
        "properties": {
            "classification": {"type": "string", "enum": list(rule[5])},
            "title": _loc_schema(120), "interpretation": _loc_schema(480),
            "evidence_ids": {"type": "array", "minItems": 1, "maxItems": 8,
                             "uniqueItems": True, "items": {"type": "string", "enum": sorted(policy.evidence_ids)}},
        },
    }
    body = {
        "type": "object", "additionalProperties": False, "required": sorted(_ARTIFACT_KEYS),
        "properties": {
            "kind": {"type": "string", "const": rule[3]},
            "items": {"type": "array", "minItems": 1, "maxItems": 8, "items": item},
            "limitations": {"type": "array", "minItems": 1, "maxItems": 4, "items": _loc_schema(240)},
        },
    }
    base["properties"]["artifact"] = {"anyOf": [{"type": "null"}, body]}
    return base


def normalize_specialist(raw, policy, *, route, usage=None):
    """Bind exact source kinds and preserve review-only, never execute."""
    rule, required = _policy(policy)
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
        return {**canonical, "result_schema_version": 2, "artifact": None,
                "artifact_state": "BLOCKED", "execution_authorized": False}
    if (type(artifact) is not dict or set(artifact) != _ARTIFACT_KEYS
        or artifact["kind"] != rule[3] or not any(x["action"] == rule[4] for x in canonical["proposed_actions"])):
        _deny()
    items, limitations = artifact["items"], artifact["limitations"]
    if type(items) is not list or not 1 <= len(items) <= 8 or type(limitations) is not list or not 1 <= len(limitations) <= 4:
        _deny()
    by_kind = {a.kind: a.id for a in policy.job.inputs}
    out, seen, covered = [], set(), set()
    for item in items:
        if type(item) is not dict or set(item) != _ITEM_KEYS:
            _deny()
        kind, refs = item["classification"], item["evidence_ids"]
        if (type(kind) is not str or kind not in rule[5] or type(refs) is not list
            or not 1 <= len(refs) <= 8 or any(type(x) is not str or x not in policy.evidence_ids
                                                or x not in canonical["evidence_ids"] for x in refs)
            or len(set(refs)) != len(refs)
            or not all(by_kind.get(k) in refs for k in rule[5][kind])):
            _deny()
        title, reading = _localized(item["title"], 120), _localized(item["interpretation"], 480)
        identity = (kind, title["tr"].casefold(), title["en"].casefold())
        if identity in seen:
            _deny()
        seen.add(identity)
        covered.update(refs)
        out.append({"classification": kind, "title": title, "interpretation": reading, "evidence_ids": sorted(refs)})
    if not required <= covered:
        _deny()
    return {**canonical, "result_schema_version": 2,
            "artifact": {"kind": rule[3], "items": out, "limitations": [_localized(x, 240) for x in limitations]},
            "artifact_state": "DRAFT_REVIEW_REQUIRED", "execution_authorized": False}


role_artifact_schema = specialist_schema
normalize_role_artifact = normalize_specialist
