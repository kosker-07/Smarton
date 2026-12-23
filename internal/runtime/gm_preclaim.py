"""032 evidence prerequisite only, never provider/reservation authority."""
from dataclasses import dataclass
from hashlib import sha256
import json,math,re
from internal.skills.role_execution import ExecutionKey
from .gm_input_bundle import GMInputBinding
_SHA=re.compile(r'[a-f0-9]{64}',re.ASCII)
@dataclass(frozen=True,repr=False)
class GMScopedProof:
    key:ExecutionKey
    scope_grant_id:str
    phase:str
    seal_sha256:str
    source_tuple_sha256:str
    expires_at:int
def _valid(proof,key,scope,phase,now):
    return (type(proof) is GMScopedProof and proof.key==key and proof.scope_grant_id==scope
        and proof.phase==phase and type(now) in (int,float) and math.isfinite(now) and now>0
        and type(proof.expires_at) is int and proof.expires_at>now
        and all(type(x) is str and _SHA.fullmatch(x) for x in (proof.seal_sha256,proof.source_tuple_sha256)))
def _hash_sources(binding):
    if type(binding) is not GMInputBinding or len(binding.source_digest_tuple)!=6:return None
    return sha256(json.dumps(binding.source_digest_tuple,separators=(', ',': '),ensure_ascii=True).encode('ascii')).hexdigest()
def read_preclaim_proof(key,scope,repository,*,clock):
    """Return prerequisites only; caller MUST NOT reserve using this value."""
    try:
        proof=repository.proof(key,scope,'PLANNED')
        return proof if _valid(proof,key,scope,'PLANNED',clock()) else None
    except Exception:return None
def reverify_running_proof(preclaim,key,scope,repository,bind_inputs,*,clock):
    """Fresh RUNNING lease and exact six-source bytes must match preclaim seal.
    No transport, permit, role-attempt grant, hold or request authorization;
    a later atomic production gate must separately verify all of those.
    """
    try:
        if not _valid(preclaim,key,scope,'PLANNED',clock()):return None
        current=repository.proof(key,scope,'RUNNING')
        if not _valid(current,key,scope,'RUNNING',clock()):return None
        if (current.seal_sha256,current.source_tuple_sha256)!=(preclaim.seal_sha256,preclaim.source_tuple_sha256):return None
        binding=bind_inputs(key,scope)
        if _hash_sources(binding)!=current.source_tuple_sha256:return None
        last=repository.proof(key,scope,'RUNNING')
        if not _valid(last,key,scope,'RUNNING',clock()) or not _valid(preclaim,key,scope,'PLANNED',clock()):return None
        if last!=current:return None
        return binding
    except Exception:return None
