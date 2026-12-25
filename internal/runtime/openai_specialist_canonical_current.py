"""Read-only candidate from actual canonical attempt/budget/vault state.

The existing RoleAttemptRepository provides exact authenticated worker/current
authority. This adapter never exposes that repository, attempts, provider
permits or key ciphertext. It prepares a closed request locally and returns a
non-authorizing candidate with exact independent launch metadata only; actual
protected broker send/response authority and production enrollment are HOLD.
"""
from dataclasses import dataclass,field
import time
from internal.runtime.openai_specialist_shared_review import (
    ROLE_IDS, POLICY_VERSION, prepare_specialist_review,
)
from internal.skills.role_attempts import RoleAttemptRepository, _digest, _key_tuple
from internal.runtime.openai_specialist_115_role_attempts import Specialist115RoleAttemptRepository
from internal.skills.role_execution import Authority, _key_ok, _sha
from internal.skills.role_envelope import RoleJob, ArtifactInput
from internal.skills.loader import _id, _hex

def specialist_tuple_sha(job):
    """Same narrow commitment as canonical SQL, exact immutable source metadata."""
    if type(job) is not RoleJob or type(job.inputs) is not tuple or not 1 <= len(job.inputs) <= 8:
        raise ValueError("specialist source tuple unavailable")
    rows=[]
    for item in job.inputs:
        if (type(item) is not ArtifactInput or not _id(item.id) or not _id(item.kind)
                or not _hex(item.digest) or not _id(item.provenance)
                or item.verified is not True or item.tenant!=job.tenant
                or any(v is not None and not _id(v) for v in
                    (item.producer_role,item.producer_id,item.reviewer_id,item.verdict))
                or (item.target_sha256 is not None and not _hex(item.target_sha256))):
            raise ValueError("specialist source tuple unavailable")
        rows.append((item.kind,item.id,item.digest,item.provenance,item.producer_role or "",
                     item.producer_id or "",item.reviewer_id or "",item.target_sha256 or "",item.verdict or ""))
    if len({r[0] for r in rows})!=len(rows) or len({r[1] for r in rows})!=len(rows) or len({r[2] for r in rows})!=len(rows):
        raise ValueError("specialist source tuple unavailable")
    return _sha(("smarton-specialist-input-v1\n"+"\n".join("|".join(r) for r in sorted(rows))).encode("ascii"))

@dataclass(frozen=True,slots=True,repr=False)
class SpecialistCanonicalCandidate:
    role: str
    source_sha256: str
    request_sha256: str
    payload_sha256: str
    shape_sha256: str
    launch_sha256: str
    epoch: int
    owner_decision_sha256: str
    configuration_sha256: str
    credential_generation: int
    expires_at: int
    approved_input_tokens: int
    owner_cap_microusd: int
    # No credential reference is returned by this Python boundary. Independent
    # runtime broker custody is still required even for exact valid metadata.
    dispatch_authorized: bool=field(default=False,init=False)
    key_access_authorized: bool=field(default=False,init=False)

class SpecialistCanonicalCurrent:
    """Private trusted composition; no queue claim, send or real credential entry."""
    def __init__(self,connections,key,role_job_loader,*,expected_database,enabled=False,clock=time.time,profile="legacy-review"):
        if type(enabled) is not bool or not callable(clock) or not _key_ok(key):
            raise ValueError("specialist candidate configuration")
        self._key=key;self._enabled=enabled;self._clock=clock
        if type(profile) is not str:raise ValueError("specialist candidate profile")
        if profile in ("corrected-115-review","guarded-mixed-review"):
            self._repository=Specialist115RoleAttemptRepository(connections,key,role_job_loader,expected_database=expected_database,enabled=enabled,profile=profile)
        elif profile=="legacy-review":
            self._repository=RoleAttemptRepository(connections,key,role_job_loader,expected_database=expected_database,production_mode=enabled,provider_mode="openai")
        else:raise ValueError("specialist candidate profile")

    def candidate(self,*,manifest,content,evidence):
        if self._enabled is not True:return None
        try:
            a=self._repository.current(self._key)
            if type(a) is not Authority or a.role not in ROLE_IDS or a.policy_version!=POLICY_VERSION:return None
            plan=prepare_specialist_review(authority=a,manifest=manifest,content=content,
                evidence=evidence,audit=self._repository.audit,clock=self._clock,approved_model=a.model)
            sources=specialist_tuple_sha(a.role_job)
            # Exact fixed SQL metadata function. Canonical current row, source
            # enrollments, independent transport commitment and private vault
            # generation are rechecked together. No use of dispatch/resolve.
            rows=self._repository._run("SELECT * FROM snapshot_v1.specialist_canonical_transport_candidate("
                    +",".join(["%s"]*12)+")",(*_key_tuple(self._key),a.role,_digest(a.role_job),_digest(a),
                    sources,plan.request.request_sha256,plan.payload_sha256,plan.shape_sha256))
            if len(rows)!=1 or len(rows[0])!=11:return None
            launch,epoch,owner,config,ref,gen,expiry,count,ir,orr,cap=rows[0]
            if (not all(_hex(x) for x in (launch,owner,config))
                or type(ref) is not str or not ref.startswith("ref-")
                or any(type(v) is not int or v<1 for v in (epoch,gen,expiry,count,ir,orr,cap))
                or not self._clock()<expiry<=plan.request.deadline or count>plan.request.max_input_tokens
                or cap>plan.request.max_cost_microusd
                or (count*ir+plan.request.max_output_tokens*orr+999999)//1000000>cap
                or self._repository.current(self._key)!=a):
                return None
            return SpecialistCanonicalCandidate(a.role,sources,plan.request.request_sha256,plan.payload_sha256,
                plan.shape_sha256,launch,epoch,owner,config,gen,expiry,count,cap)
        except Exception:
            return None
