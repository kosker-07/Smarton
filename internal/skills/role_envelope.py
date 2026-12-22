"""Hash-bound role metadata and verified server-side job artifacts."""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from .role_rules import ROLE_RULES

_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",re.ASCII)
_SHA=re.compile(r"[0-9a-f]{64}",re.ASCII)

def _id(x):return type(x) is str and _ID.fullmatch(x) is not None
def _hash(x):return type(x) is str and _SHA.fullmatch(x) is not None
def _tenant(x):return type(x) is str and 0<len(x)<=256 and bool(x.strip()) and all(ord(c)>=32 and not 127<=ord(c)<=159 for c in x)
def _canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":")).encode()

def envelope_document(role,skill,version,contract_sha256):
    """Construct canonical metadata for authoring; not an approval receipt."""
    inputs,handoffs,acceptance=ROLE_RULES[role]
    return {"schema":1,"role":role,"skill":skill,"version":version,"contract_sha256":contract_sha256,
            "inputs":[{"kind":k,"provenance":p,"producer_role":r,"required":q} for k,p,r,q in inputs],
            "handoff_roles":list(handoffs),"acceptance":list(acceptance)}

@dataclass(frozen=True,slots=True)
class RoleEnvelope:
    role:str
    skill:str
    version:str
    contract_sha256:str
    digest:str
    inputs:tuple
    handoff_roles:tuple
    acceptance:tuple

def verify_envelope(document,digest,role,skill,version,contract_sha256):
    if (type(document) is not dict or role not in ROLE_RULES or not _hash(digest)
        or not _id(skill) or not _id(version) or not _hash(contract_sha256)):
        raise ValueError("role_envelope")
    expected=envelope_document(role,skill,version,contract_sha256)
    # Canonical bytes comparison also rejects bool/int equality tricks.
    if _canonical(document)!=_canonical(expected) or sha256(_canonical(expected)).hexdigest()!=digest:
        raise ValueError("role_envelope")
    inputs,handoffs,acceptance=ROLE_RULES[role]
    return RoleEnvelope(role,skill,version,contract_sha256,digest,inputs,handoffs,acceptance)

def valid_envelope(e,role,skill,version,digest):
    if (type(e) is not RoleEnvelope or type(e.inputs) is not tuple or type(e.handoff_roles) is not tuple
        or type(e.acceptance) is not tuple or any(type(v) is not str for v in (e.role,e.skill,e.version,e.contract_sha256,e.digest))
        or any(type(row) is not tuple or len(row)!=4 or type(row[0]) is not str or type(row[1]) is not str
            or (row[2] is not None and type(row[2]) is not str) or type(row[3]) is not bool for row in e.inputs)
        or any(type(v) is not str for v in (*e.handoff_roles,*e.acceptance))):
        return False
    try:return e==verify_envelope(envelope_document(role,skill,version,digest),e.digest,role,skill,version,digest)
    except (ValueError,KeyError,TypeError):return False

@dataclass(frozen=True,slots=True,repr=False)
class ArtifactInput:
    """Trusted artifact-store projection, never a model/request DTO.

    Verified provenance and current approval originate in the repository;
    this record is an immutable bound reference, not a forged evidence row.
    """
    id:str
    tenant:str
    kind:str
    digest:str
    provenance:str
    producer_role:str | None
    verified:bool
    target_sha256:str | None=None
    reviewer_id:str | None=None
    producer_id:str | None=None
    verdict:str | None=None

@dataclass(frozen=True,slots=True)
class Handoff:
    id:str
    role:str

@dataclass(frozen=True,slots=True,repr=False)
class RoleJob:
    tenant:str
    inputs:tuple
    handoffs:tuple
    actor_id:str

def validate_job(envelope,job,evidence_ids,artifact_hashes,next_task_ids):
    """Return required evidence IDs and immutable review target. No dispatch."""
    if (type(job) is not RoleJob or not _tenant(job.tenant) or not _id(job.actor_id) or type(job.inputs) is not tuple
        or type(job.handoffs) is not tuple or len(job.inputs)>32 or len(job.handoffs)>128):
        raise ValueError("job_scope")
    specs={spec[0]:spec[1:] for spec in envelope.inputs}
    found={};ids=set();hashes=set();required_ids=set()
    for item in job.inputs:
        if (type(item) is not ArtifactInput or not _id(item.id) or item.id in ids
            or type(item.tenant) is not str or item.tenant!=job.tenant or not _id(item.kind)
            or item.kind in found or item.kind not in specs or not _hash(item.digest)
            or item.digest in hashes or item.verified is not True):
            raise ValueError("artifact_scope")
        if envelope.role=="A03" and item.kind in {"A04_approved_image_artifact","A05_approved_video_artifact"}:
            # One copy verdict cannot approve unrelated optional media. This
            # narrower gate withholds all media until per-artifact verdict
            # sets and their verified storage/lineage are implemented.
            raise ValueError("optional_media_review_required")
        provenance,role,required=specs[item.kind]
        if (type(item.provenance) is not str or item.provenance!=provenance
            or (role is not None and (type(item.producer_role) is not str or item.producer_role!=role))
            or (role is None and item.kind!="immutable_artifact_version" and item.producer_role is not None)
            or (item.kind=="immutable_artifact_version" and
                (type(item.producer_role) is not str or item.producer_role not in ROLE_RULES or item.producer_role=="A15"))):
            raise ValueError("artifact_provenance")
        if provenance=="INDEPENDENT_VERDICT":
            if (not _hash(item.target_sha256) or not _id(item.reviewer_id) or not _id(item.producer_id)
                or item.reviewer_id==item.producer_id or type(item.verdict) is not str or item.verdict!="PASS" or item.target_sha256==item.digest):
                raise ValueError("independent_verdict")
        elif provenance in ("AGENT_ARTIFACT","IMMUTABLE_ARTIFACT"):
            if not _id(item.producer_id) or any(v is not None for v in (item.target_sha256,item.reviewer_id,item.verdict)):
                raise ValueError("artifact_provenance")
        elif provenance=="VERIFIED_TEST_EVIDENCE" and item.kind=="exact_test_evidence":
            if not _hash(item.target_sha256) or any(v is not None for v in (item.reviewer_id,item.producer_id,item.verdict)):
                raise ValueError("test_evidence_target")
        elif any(v is not None for v in (item.target_sha256,item.reviewer_id,item.producer_id,item.verdict)):
            raise ValueError("artifact_provenance")
        found[item.kind]=item;ids.add(item.id);hashes.add(item.digest)
        if required:required_ids.add(item.id)
    if any(required and kind not in found for kind,_,_,required in envelope.inputs):
        raise ValueError("required_artifact")
    if not evidence_ids<=ids or not required_ids<=evidence_ids:
        raise ValueError("evidence_scope")
    # A review verdict must reference an independently registered exact hash
    # from a non-verdict input of this same job and tenant, not model text.
    # Until the real artifact DAG supplies the exact target, fail closed.
    verdict_kinds={"A03":{"A06_fact_checked_copy"},"A11":{"GM_strategy"}}
    verified_targets={a.digest:a for a in job.inputs if a.kind in verdict_kinds.get(envelope.role,set())}
    for item in job.inputs:
        if item.provenance=="INDEPENDENT_VERDICT":
            reviewed=verified_targets.get(item.target_sha256)
            if reviewed is None:raise ValueError("independent_verdict_target")
            if item.producer_id!=reviewed.producer_id or item.reviewer_id==reviewed.producer_id:
                raise ValueError("independent_verdict_producer")
    if envelope.role=="A15":
        target=found.get("immutable_artifact_version")
        evidence=found.get("exact_test_evidence")
        if target is None or evidence is None or evidence.target_sha256!=target.digest:
            raise ValueError("test_evidence_target")
        if job.actor_id==target.producer_id:raise ValueError("self_review")
    if not artifact_hashes<=hashes:raise ValueError("artifact_scope")
    allowed=set(envelope.handoff_roles)
    target=found.get("immutable_artifact_version")
    if "responsible_producer" in allowed:
        allowed.remove("responsible_producer")
        if target:allowed.add(target.producer_role)
    seen=set()
    for handoff in job.handoffs:
        if (type(handoff) is not Handoff or not _id(handoff.id) or handoff.id in seen
            or type(handoff.role) is not str or handoff.role not in allowed):
            raise ValueError("handoff_scope")
        seen.add(handoff.id)
    if next_task_ids!=seen:raise ValueError("handoff_scope")
    return frozenset(required_ids),target.digest if target else None
