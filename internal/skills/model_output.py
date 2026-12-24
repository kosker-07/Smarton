"""Provider-neutral normalized GPT output contract; no provider calls.

Only trusted server policy can construct OutputPolicy/Usage. A reply proposes
draft work only; broker authority and independent verdict remain separate.
"""
from dataclasses import dataclass
import math
from .loader import (LoadedContract, ContractDenied, _fields, _hex, _id,
                     _set, checked_json, _ROLES, _ROLE_ACTIONS, _STEPS, _ROLE_STEPS)
from .role_envelope import RoleJob, valid_envelope, validate_job

_ROUTES=frozenset(("gpt-primary","gpt-fallback","gpt-repair"))
_BLOCKERS=frozenset(("MISSING_EVIDENCE","MISSING_RIGHTS","SCOPE_DENIED","BUDGET_UNAVAILABLE",
                    "PROVIDER_UNAVAILABLE","REVIEW_REQUIRED","UNKNOWN"))
_MODEL_KEYS=("result_schema_version","status","evidence_ids","proposed_actions",
             "artifact_hashes","confidence","blockers","next_task_proposals")

def _validate_contract(contract):
    # A dataclass is not a clearance receipt. Independently enforce the hard
    # capability ceiling even if trusted composition constructs one directly.
    if (type(contract) is not LoadedContract or type(contract.role) is not str
        or contract.role not in _ROLES or not _id(contract.skill)
        or not _id(contract.version) or not _hex(contract.digest) or not _id(contract.reviewer)
        or type(contract.allowed_proposals) is not frozenset
        or any(type(x) is not str for x in contract.allowed_proposals)
        or not contract.allowed_proposals <= _ROLE_ACTIONS.get(contract.role,frozenset())
        or type(contract.steps) is not tuple or not 1<=len(contract.steps)<=16
        or any(type(x) is not str or x not in _STEPS for x in contract.steps)
        or len(set(contract.steps))!=len(contract.steps)
        or not set(contract.steps) <= _ROLE_STEPS.get(contract.role,frozenset())
        or type(contract.dependency_digests) is not tuple or len(contract.dependency_digests)>16
        or any(not _hex(x) for x in contract.dependency_digests)
        or len(set(contract.dependency_digests))!=len(contract.dependency_digests)
        or not valid_envelope(contract.envelope,contract.role,contract.skill,contract.version,contract.digest)):
        raise ContractDenied("output_policy")

@dataclass(frozen=True,slots=True)
class OutputPolicy:
    contract: LoadedContract
    evidence_ids: frozenset
    artifact_hashes: frozenset
    next_task_ids: frozenset
    routes: frozenset
    job: RoleJob | None = None

    def __post_init__(self):
        _validate_contract(self.contract)
        for v,validator in ((self.evidence_ids,_id),(self.artifact_hashes,_hex),(self.next_task_ids,_id),
                            (self.routes,lambda r:type(r) is str and r in _ROUTES)):
            if type(v) is not frozenset or len(v)>128 or any(not validator(x) for x in v):
                raise ContractDenied("output_policy")
        if "gpt-primary" not in self.routes: raise ContractDenied("output_policy")
        try: validate_job(self.contract.envelope,self.job,self.evidence_ids,self.artifact_hashes,self.next_task_ids)
        except ValueError as e: raise ContractDenied(str(e)) from None

@dataclass(frozen=True,slots=True)
class Usage:
    """Actual telemetry returned through a trusted model adapter, not model text."""
    input_tokens: int
    output_tokens: int
    cost_microusd: int

    def __post_init__(self):
        if any(type(v) is not int or not 0<=v<=10**12 for v in
               (self.input_tokens,self.output_tokens,self.cost_microusd)):
            raise ContractDenied("usage")

def reply_schema(policy):
    """Closed JSON-schema representation for applicable adapter support."""
    if type(policy) is not OutputPolicy: raise ContractDenied("output_policy")
    policy.__post_init__()
    def ids(values): return {"type":"array","maxItems":32 if values else 0,"uniqueItems":True,
                           "items":{"type":"string","enum":sorted(values)} if values else {"type":"string"}}
    return {"type":"object","additionalProperties":False,"required":list(_MODEL_KEYS),"properties":{
        "result_schema_version":{"type":"integer","const":1},
        "status":{"type":"string","enum":["DRAFT","BLOCKED"]},
        "evidence_ids":ids(policy.evidence_ids),
        "proposed_actions":{"type":"array","maxItems":16 if policy.contract.allowed_proposals else 0,"items":{
            "type":"object","additionalProperties":False,"required":["action","artifact_hash"],
            "properties":{"action":({"type":"string","enum":sorted(policy.contract.allowed_proposals)} if policy.contract.allowed_proposals else {"type":"string"}),
                          "artifact_hash":{"type":["string","null"],"enum":[None,*sorted(policy.artifact_hashes)]}}}},
        "artifact_hashes":ids(policy.artifact_hashes),
        "confidence":{"type":"number","minimum":0,"maximum":1},
        "blockers":ids(_BLOCKERS),"next_task_proposals":ids(policy.next_task_ids)}}

def normalize_reply(raw,policy,*,route,usage=None):
    """Reject unknown fields, claims, rights, routes or non-evidence outputs.

    Return a canonical proposal only. Never dispatch, publish, spend, approve,
    or infer execution from model status. Usage is null unless actually measured.
    """
    if type(policy) is not OutputPolicy or type(route) is not str or route not in policy.routes or (usage is not None and type(usage) is not Usage):
        raise ContractDenied("route_or_usage")
    policy.__post_init__()
    required_evidence,review_target=validate_job(policy.contract.envelope,policy.job,policy.evidence_ids,policy.artifact_hashes,policy.next_task_ids)
    doc=checked_json(raw);_fields(doc,_MODEL_KEYS)
    if type(doc["result_schema_version"]) is not int or doc["result_schema_version"]!=1 or doc["status"] not in ("DRAFT","BLOCKED"):
        raise ContractDenied("output_status")
    def exact_list(value,allowed):
        return _set(value,lambda x:type(x) is str and x in allowed)
    evidence=exact_list(doc["evidence_ids"],policy.evidence_ids)
    artifacts=exact_list(doc["artifact_hashes"],policy.artifact_hashes)
    blockers=exact_list(doc["blockers"],_BLOCKERS)
    exact_list(doc["next_task_proposals"],policy.next_task_ids)
    confidence=doc["confidence"]
    if type(confidence) not in (int,float) or not 0<=confidence<=1 or not math.isfinite(confidence):
        raise ContractDenied("confidence")
    actions=doc["proposed_actions"]
    if type(actions) is not list or len(actions)>16: raise ContractDenied("proposals")
    seen=set()
    for action in actions:
        _fields(action,("action","artifact_hash"))
        name,digest=action["action"],action["artifact_hash"]
        if (type(name) is not str or name not in _ROLE_ACTIONS.get(policy.contract.role,frozenset())
            or name not in policy.contract.allowed_proposals
            or (digest is not None and (not _hex(digest) or digest not in artifacts))
            or (name=="review_exact_artifact" and (digest is None or digest!=review_target))
            or (name,digest) in seen):
            raise ContractDenied("proposal_scope")
        seen.add((name,digest))
    if doc["status"]=="BLOCKED":
        if not blockers or actions or doc["next_task_proposals"]: raise ContractDenied("blocked_output")
    elif not evidence or blockers or not required_evidence<=evidence:
        raise ContractDenied("draft_evidence")
    # Canonical serialization is detached from provider objects. Route and
    # usage are server-owned telemetry, never self-reported in the reply.
    return {**doc,"route":route,"usage":None if usage is None else {
        "input_tokens":usage.input_tokens,"output_tokens":usage.output_tokens,"cost_microusd":usage.cost_microusd},
        "skill":policy.contract.skill,"skill_sha256":policy.contract.digest,
        "role":policy.contract.role,"role_envelope_sha256":policy.contract.envelope.digest}
