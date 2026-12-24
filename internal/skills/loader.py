"""Reviewed inert workflow contracts. No file, network or executable loading.

Trusted deployment composition supplies a pinned release manifest and immutable
content bytes addressed by SHA-256. Unreviewed P05 inventory is not permission.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from types import MappingProxyType
from .role_envelope import RoleEnvelope, verify_envelope

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}", re.ASCII)
_SHA = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_ROLES = frozenset({"GM", *(f"A{i:02}" for i in range(1,16))})
_ROLE_STEPS = MappingProxyType({
    "GM": frozenset(('inspect_authorized_evidence', 'compare_evidence', 'draft_strategy', 'identify_blockers', 'propose_next_task')),
    "A01": frozenset(('inspect_authorized_evidence', 'compare_dated_public_offers', 'separate_observed_inferred_claims', 'draft_competitor_profile', 'identify_blockers')),
    "A02": frozenset(('inspect_authorized_evidence', 'segment_aggregate_adult_needs', 'compare_market_demand_and_seasonality', 'draft_market_opportunity', 'identify_blockers')),
    "A03": frozenset(('inspect_authorized_evidence', 'map_brief_to_channel_locale', 'align_approved_assets_and_copy', 'draft_social_calendar', 'define_post_measurement_hypothesis', 'identify_blockers')),
    "A04": frozenset(('inspect_authorized_evidence', 'lock_original_brand_identity', 'define_image_ratio_and_layout', 'check_reference_rights_and_cap', 'draft_image_brief', 'identify_blockers')),
    "A05": frozenset(('inspect_authorized_evidence', 'map_script_to_timed_shots', 'check_visual_continuity_and_audio_rights', 'define_subtitle_and_aspect_requirements', 'draft_video_storyboard', 'identify_blockers')),
    "A06": frozenset(('inspect_authorized_evidence', 'draft_copy', 'identify_blockers', 'propose_next_task')),
    "A07": frozenset(('inspect_authorized_evidence', 'evaluate_search_intent_metadata', 'check_public_crawl_and_index_signals', 'rank_source_backed_seo_fixes', 'draft_seo_audit', 'identify_blockers')),
    "A08": frozenset(('inspect_authorized_evidence', 'compare_localized_store_metadata', 'evaluate_store_conversion_funnel', 'draft_aso_audit', 'define_listing_experiment', 'identify_blockers')),
    "A09": frozenset(('inspect_authorized_evidence', 'record_dated_prompt_locale_sample', 'verify_citations_and_brand_facts', 'draft_geo_audit', 'identify_blockers')),
    "A10": frozenset(('inspect_authorized_evidence', 'evaluate_adult_referral_terms', 'check_disclosure_and_eligibility', 'define_aggregate_referral_attribution', 'draft_referral_plan', 'identify_blockers')),
    "A11": frozenset(('inspect_authorized_evidence', 'compare_apple_ads_cost_conversion_windows', 'check_zero_initial_spend_and_caps', 'draft_paid_acquisition_plan', 'identify_blockers')),
    "A12": frozenset(('inspect_authorized_evidence', 'screen_adult_facing_partner_fit', 'compare_mutual_value_and_placement_risks', 'define_rights_disclosures_kpis', 'draft_partnership_brief', 'identify_blockers')),
    "A13": frozenset(('inspect_authorized_evidence', 'align_metric_currency_period_and_windows', 'deduplicate_aggregate_evidence', 'separate_measured_simulated_and_correlation', 'check_refunds_costs_and_missing_net_evidence', 'draft_attribution_evidence', 'identify_blockers')),
    "A14": frozenset(('inspect_authorized_evidence', 'validate_source_timestamp_denominator', 'calculate_defined_funnel_metrics', 'compare_matching_periods_and_uncertainty', 'draft_performance_report', 'propose_experiment_hypothesis', 'identify_blockers')),
    "A15": frozenset(('inspect_authorized_evidence', 'review_exact_artifact', 'identify_blockers')),
})
_STEPS = frozenset().union(*_ROLE_STEPS.values())
_ROLE_ACTIONS = MappingProxyType({
    "GM": frozenset(('draft_strategy', 'read_authorized_aggregate')),
    "A01": frozenset(('draft_competitor_profile',)),
    "A02": frozenset(('draft_market_opportunity',)),
    "A03": frozenset(('draft_social_calendar',)),
    "A04": frozenset(('draft_image_brief',)),
    "A05": frozenset(('draft_video_storyboard',)),
    "A06": frozenset(('draft_copy',)),
    "A07": frozenset(('draft_seo_audit',)),
    "A08": frozenset(('draft_aso_audit',)),
    "A09": frozenset(('draft_geo_audit',)),
    "A10": frozenset(('draft_referral_plan',)),
    "A11": frozenset(('draft_paid_acquisition_plan', 'read_authorized_aggregate')),
    "A12": frozenset(('draft_partnership_brief',)),
    "A13": frozenset(('draft_attribution_evidence', 'read_authorized_aggregate')),
    "A14": frozenset(('draft_performance_report', 'read_authorized_aggregate')),
    "A15": frozenset(('review_exact_artifact',)),
})
_ACTIONS = frozenset().union(*_ROLE_ACTIONS.values())
_MAX_BYTES = 64*1024

class ContractDenied(PermissionError):
    """Fixed safe reason; never copies source documents or caller IDs."""
    def __init__(self, reason):
        super().__init__(reason)

def checked_json(raw, limit=_MAX_BYTES):
    if type(raw) is not bytes or not 0<len(raw)<=limit:
        raise ContractDenied("json_size")
    def pairs(items):
        value=dict(items)
        if len(value)!=len(items): raise ContractDenied("duplicate_key")
        return value
    def invalid(_): raise ContractDenied("invalid_number")
    try:
        return json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_constant=invalid)
    except (UnicodeError,ValueError,RecursionError):
        raise ContractDenied("invalid_json") from None

def _id(value): return type(value) is str and _ID.fullmatch(value) is not None

def _hex(value): return type(value) is str and _SHA.fullmatch(value) is not None

def _set(value, valid, maximum=32):
    if type(value) is not list or len(value)>maximum or any(not valid(v) for v in value) or len(set(value))!=len(value):
        raise ContractDenied("invalid_list")
    return frozenset(value)

def _fields(value, names):
    if type(value) is not dict or value.keys()!=set(names):
        raise ContractDenied("invalid_fields")

def _digest(raw): return sha256(raw).hexdigest()

@dataclass(frozen=True, slots=True)
class LoadedContract:
    skill: str
    version: str
    digest: str
    role: str
    steps: tuple
    allowed_proposals: frozenset
    dependency_digests: tuple
    reviewer: str
    envelope: RoleEnvelope | None = None

class ReviewedSkillLoader:
    """A loaded declaration is data, never code or a tool authorization.

    The manifest SHA and content mapping belong to independently reviewed
    release configuration. No default release is enabled. Every dependency
    must be separately approved, exact-hash pinned and included in the graph.
    """
    def __init__(self, manifest, *, expected_sha256, content, audit):
        if not _hex(expected_sha256) or type(manifest) is not bytes or _digest(manifest)!=expected_sha256:
            raise ContractDenied("manifest_pin")
        if not callable(audit) or type(content) is not dict:
            raise ContractDenied("configuration")
        self._audit=audit;self._manifest=expected_sha256
        m=checked_json(manifest);_fields(m,("schema","skills"))
        if type(m["schema"]) is int and m["schema"]==1:raise ContractDenied("historical_manifest_not_runtime")
        if type(m["schema"]) is not int or m["schema"]!=2 or type(m["skills"]) is not list or not 1<=len(m["skills"])<=64:
            raise ContractDenied("manifest_schema")
        entries={}
        for e in m["skills"]:
            _fields(e,("skill","version","digest","roles","dependencies","review","source","role_envelope_sha256"))
            if not _id(e["skill"]) or not _id(e["version"]) or not _hex(e["digest"]) or e["skill"] in entries:
                raise ContractDenied("manifest_entry")
            if len(_set(e["roles"],lambda r:type(r) is str and r in _ROLES))!=1: raise ContractDenied("roles")
            if not _hex(e["role_envelope_sha256"]):raise ContractDenied("role_envelope")
            _fields(e["source"],("repository","commit","path","blob","license"))
            source=e["source"]
            if (type(source["repository"]) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",source["repository"])
                or type(source["commit"]) is not str or not _COMMIT.fullmatch(source["commit"])
                or type(source["blob"]) is not str or not _COMMIT.fullmatch(source["blob"])
                or type(source["path"]) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",source["path"])
                or any(part in (".","..") for part in source["path"].split("/"))
                or source["license"] not in ("MIT","SMARTon-original")):
                raise ContractDenied("source_provenance")
            review=e["review"];_fields(review,("author","reviewer","status","receipt_sha256"))
            if (not _id(review["author"]) or not _id(review["reviewer"]) or review["author"]==review["reviewer"]
                or review["status"]!="CLEARED" or not _hex(review["receipt_sha256"])):
                raise ContractDenied("review_not_cleared")
            deps=e["dependencies"]
            if type(deps) is not list or len(deps)>16: raise ContractDenied("dependency_list")
            seen=set()
            for d in deps:
                _fields(d,("skill","digest"))
                if not _id(d["skill"]) or not _hex(d["digest"]) or d["skill"] in seen:
                    raise ContractDenied("dependency_pin")
                seen.add(d["skill"])
            entries[e["skill"]]=e
        # Copy byte references only; never execute source or follow paths.
        if len(content)>192 or any(not _hex(k) or type(v) is not bytes or not 0<len(v)<=_MAX_BYTES for k,v in content.items()):
            raise ContractDenied("content_store")
        self._entries=entries;self._content=MappingProxyType(dict(content))
    def _bytes(self,key):
        raw=self._content.get(key)
        if type(raw) is not bytes or _digest(raw)!=key: raise ContractDenied("content_pin")
        return raw
    def _check_entry(self,skill,role,expected,seen,done,trace):
        if skill in seen or len(seen)>16: raise ContractDenied("dependency_cycle")
        if skill in done:
            old=done[skill]
            if old.digest!=expected: raise ContractDenied("dependency_pin")
            return old
        entry=self._entries.get(skill)
        if entry is None: raise ContractDenied("dependency_missing")
        trace.append({"skill":entry["skill"],"digest":entry["digest"],"reviewer":entry["review"]["reviewer"],"role_envelope_sha256":entry["role_envelope_sha256"]})
        if entry["digest"]!=expected or role not in entry["roles"]: raise ContractDenied("skill_scope")
        review=entry["review"]
        receipt=checked_json(self._bytes(review["receipt_sha256"]))
        # A separately hash-pinned trusted receipt binds all declared facts,
        # including the dependency graph and exact reviewed version.
        if (type(receipt) is not dict or type(receipt.get("checks")) is not dict or
            any(v is not True for v in receipt["checks"].values())):
            raise ContractDenied("review_receipt")
        if receipt != {"skill":skill,"version":entry["version"],"digest":expected,
                       "source":entry["source"],"roles":entry["roles"],"dependencies":entry["dependencies"],
                       "role_envelope_sha256":entry["role_envelope_sha256"],
                       "author":review["author"],"reviewer":review["reviewer"],"status":"CLEARED",
                       "checks":{"dependency_graph":True,"rights":True,"privacy":True,"injection":True,
                                 "no_executables":True,"role_envelope":True}}:
            raise ContractDenied("review_receipt")
        document=checked_json(self._bytes(expected));_fields(document,("schema","skill","version","steps","allowed_proposals"))
        if type(document["schema"]) is not int or document["schema"]!=1 or document["skill"]!=skill or document["version"]!=entry["version"]:
            raise ContractDenied("contract_version")
        if not _set(document["steps"],lambda x:type(x) is str and x in _STEPS,16): raise ContractDenied("contract_steps")
        proposals=_set(document["allowed_proposals"],lambda x:type(x) is str and x in _ACTIONS)
        if not proposals <= _ROLE_ACTIONS.get(role,frozenset()): raise ContractDenied("role_proposal_scope")
        if not set(document["steps"]) <= _ROLE_STEPS.get(role,frozenset()): raise ContractDenied("role_step_scope")
        try:
            envelope=verify_envelope(checked_json(self._bytes(entry["role_envelope_sha256"])),
                entry["role_envelope_sha256"],role,skill,entry["version"],expected)
        except (ValueError,KeyError,TypeError):
            raise ContractDenied("role_envelope") from None
        next_seen=seen|{skill}
        for d in entry["dependencies"]:
            self._check_entry(d["skill"],role,d["digest"],next_seen,done,trace)
        loaded=LoadedContract(skill,entry["version"],expected,role,tuple(document["steps"]),proposals,
                              tuple(d["digest"] for d in entry["dependencies"]),review["reviewer"],envelope)
        done[skill]=loaded
        return loaded
    def load(self,role,skill,version,digest):
        # Registry configuration is server-only. Requests supply no policy path,
        # transport credentials, file paths, model callbacks or raw commands.
        known=self._entries.get(skill) if _id(skill) else None
        reviewer=known["review"]["reviewer"] if known else None
        record={"decision":"DENY","manifest_sha256":self._manifest,"reviewer":reviewer,
                "skill":known["skill"] if known else None,"digest":known["digest"] if known else None}
        trace=[];record["checked_pins"]=trace
        try:
            if type(role) is not str or role not in _ROLES or known is None or not _hex(digest) or not _id(version) or version!=known["version"]:
                raise ContractDenied("skill_scope")
            loaded=self._check_entry(skill,role,digest,set(),{},trace)
            record.update(decision="ALLOW",reason="reviewed_contract")
        except ContractDenied as e:
            record["reason"]=str(e)
            self._record(record)
            raise
        self._record(record)
        return loaded
    def _record(self,record):
        try:
            if self._audit(dict(record)) is not True: raise ValueError()
        except Exception:
            raise ContractDenied("audit_unavailable") from None
