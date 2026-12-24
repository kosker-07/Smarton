"""Review-only GM worker input assembly, no model, reservation, or external I/O.

The trusted repository must resolve and freshly authorize the whole six-item
bundle in one scoped database transaction. The private artifact resolver is
a server-owned local file boundary, never a path from model or customer.
"""
from dataclasses import dataclass
from hashlib import sha256
import re, math
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.role_execution import ApprovedEvidence,ExecutionKey

_KINDS={
 "versioned_brand_facts":("VERSIONED_FACTS",None),
 "approved_goals_caps":("OWNER_POLICY",None),
 "A01_competitor_profile":("AGENT_ARTIFACT","A01"),
 "A02_market_matrix":("AGENT_ARTIFACT","A02"),
 "A13_attribution_evidence":("AGENT_ARTIFACT","A13"),
 "A14_performance_report":("AGENT_ARTIFACT","A14"),
}
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",re.ASCII)
_SHA=re.compile(r"[a-f0-9]{64}",re.ASCII)
_VALID_BYTES=16384
_MAX_TOTAL_BYTES=65536

def _valid_clock(value):
    return type(value) in (int,float) and math.isfinite(value) and value>0

@dataclass(frozen=True,repr=False)
class GMInputSource:
    """Exists only inside trusted repository response, never browser/model JSON."""
    tenant:str
    subject:str
    job_id:str
    worker:str
    scope_grant_id:str
    kind:str
    id:str
    digest:str
    source_job:str|None
    source_generation:int|None
    producer:str|None
    content:bytes|None
    expires_at:int
    verified:bool

@dataclass(frozen=True,repr=False)
class GMInputBinding:
    role_job:RoleJob
    evidence:tuple
    source_digest_tuple:tuple

def _id(x):return type(x) is str and bool(_ID.fullmatch(x))
def _sha(x):return type(x) is str and bool(_SHA.fullmatch(x))
def _digest(x):return sha256(x).hexdigest()

def bind_gm_sources(key,scope_grant_id,repository,resolve_private,*,clock,provider="openai"):
    """Return None unless all exact current authorized input bytes exist.

    Repository must provide typed server-originated rows produced by 028
    fixed DB authority. It is called again by execution and dispatch gates,
    not cached across provider attempts. No side effect is performed here.
    """
    if type(key) is not ExecutionKey or not _id(scope_grant_id) or not callable(repository) or not callable(resolve_private) or not callable(clock) or provider not in ("openai","deepseek"):return None
    try:
        now=clock()
        if not _valid_clock(now):return None
        rows=repository(key,scope_grant_id)
        if type(rows) is not tuple or len(rows)!=6 or any(type(s) is not GMInputSource for s in rows):return None
        if {s.kind for s in rows}!=set(_KINDS) or len({s.id for s in rows})!=6 or len({s.digest for s in rows})!=6:return None
        refs=[];evidence=[];used_jobs=set();total=0
        for s in sorted(rows,key=lambda x:x.kind):
            observed=clock()
            if not _valid_clock(observed):return None
            if ((s.tenant,s.subject,s.job_id,s.worker,s.scope_grant_id)!=(key.tenant,key.subject,key.job_id,key.worker_actor,scope_grant_id)
                or s.verified is not True or not _id(s.id) or not _sha(s.digest) or type(s.expires_at) is not int or s.expires_at<=observed):return None
            provenance,role=_KINDS[s.kind]
            if role is None:
                if any(v is not None for v in (s.source_job,s.source_generation,s.producer)) or type(s.content) is not bytes:return None
                raw=s.content
            else:
                if s.content is not None or not _id(s.source_job) or s.source_job==key.job_id or s.source_job in used_jobs or type(s.source_generation) is not int or s.source_generation not in (1,2) or not _id(s.producer):return None
                used_jobs.add(s.source_job)
                source_key=ExecutionKey(key.tenant,key.subject,s.source_job,s.producer,s.source_generation)
                raw=resolve_private(source_key,s.digest)
            if type(raw) is not bytes or not 0<len(raw)<=_VALID_BYTES or _digest(raw)!=s.digest:return None
            total+=len(raw)
            if total>_MAX_TOTAL_BYTES:return None
            raw.decode("utf-8",errors="strict")
            refs.append(ArtifactInput(s.id,key.tenant,s.kind,s.digest,provenance,role,True,producer_id=s.producer))
            evidence.append(ApprovedEvidence(key.tenant,s.id,s.digest,raw,True,provider,scope_grant_id))
        observed=clock()
        if not _valid_clock(observed) or any(s.expires_at<=observed for s in rows):return None
        # Deterministic source identity order matches the signed role job.
        job=RoleJob(key.tenant,tuple(refs),(),key.worker_actor)
        return GMInputBinding(job,tuple(evidence),tuple((s.kind,s.id,s.digest) for s in sorted(rows,key=lambda x:x.kind)))
    except Exception:return None
