"""Default-off deterministic materialization of an accepted A06 reference plan.

No model/provider call. The separate trusted canonical repository must verify
the immutable accepted queue and exact independent A15 receipt before supplying
this proof; accepting an A06 reference-plan never confers publishing authority.
"""
from dataclasses import dataclass
from hashlib import sha256
from .social_copy_draft import normalize_specialist,assemble_selected_copy
from .model_output import OutputPolicy,Usage,_MODEL_KEYS
from .loader import ContractDenied,checked_json,_hex,_id
from .role_execution import _json

@dataclass(frozen=True,slots=True,repr=False)
class AcceptedCopyPlan:
    tenant:str
    subject:str
    plan_job:str
    producer:str
    plan_digest:str
    plan_review_digest:str
    plan_review_id:str

def materialize_accepted_copy(*,policy,stored,proof,current,authority,campaign,enabled=False):
    """Only exact reviewed normalized bytes; recheck canonical state before and after."""
    def deny():raise ContractDenied("accepted_copy_plan")
    if enabled is not True or type(proof) is not AcceptedCopyPlan or type(policy) is not OutputPolicy or not callable(current):
        deny()
    if (policy.contract.role!="A06" or policy.job.tenant!=proof.tenant or policy.job.actor_id!=proof.producer
        or not isinstance(proof.subject,str) or not proof.subject or not _id(proof.plan_job)
        or not _hex(proof.plan_digest) or not _hex(proof.plan_review_digest) or not _id(proof.plan_review_id)
        or type(stored) is not bytes or sha256(stored).hexdigest()!=proof.plan_digest):
        deny()
    def still_current():
        try:return current()==proof
        except Exception:return False
    if not still_current():deny()
    d=checked_json(stored)
    if (type(d) is not dict or d.get("role")!="A06" or d.get("artifact_state")!="REFERENCE_PLAN_REVIEW_REQUIRED"
        or d.get("status")!="DRAFT" or d.get("execution_authorized") is not False):deny()
    try:
        usage=d["usage"];usage=None if usage is None else Usage(**usage)
        raw=_json({k:d[k] for k in (*_MODEL_KEYS,"artifact")})
        canonical=normalize_specialist(raw,policy,route=d["route"],usage=usage)
        if _json(canonical)!=stored:deny()
        draft=assemble_selected_copy(raw,policy,route=d["route"],authority=authority,campaign=campaign,usage=usage)
    except (KeyError,TypeError,ValueError):deny()
    if not still_current():deny()
    return draft
