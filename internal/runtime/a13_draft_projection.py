"""Private, server-only A13 normalized draft projection proposal.

Never grants a customer raw artifact access. The caller must independently
establish committed DB lineage before supplying a digest/usage binding; this
parser alone is not permission to serve a draft.
"""
from dataclasses import dataclass
from hashlib import sha256
import hmac,json,math,os,re,stat
from pathlib import Path
from internal.skills.role_execution import ExecutionKey,_json,_key_ok
from internal.skills.model_output import Usage

SKILL='marketing-attribution'
SKILL_SHA='e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80'
ENVELOPE_SHA='3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da'
ACTIONS=frozenset(('draft_attribution_evidence','read_authorized_aggregate'))
HEX=re.compile(r'[a-f0-9]{64}',re.ASCII)
ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
FIELDS=frozenset(('result_schema_version','status','evidence_ids','proposed_actions','artifact_hashes',
                 'confidence','blockers','next_task_proposals','route','usage','skill','skill_sha256','role','role_envelope_sha256'))

class DraftUnavailable(RuntimeError):
    pass

def _need(ok):
    if not ok:raise DraftUnavailable('analysis draft unavailable')

def _valid_digest(d):return type(d) is str and HEX.fullmatch(d) is not None

def _unique(pairs):
    obj=dict(pairs);_need(len(obj)==len(pairs));return obj

def _strings(values,validator,limit):
    _need(type(values) is list and len(values)<=limit and all(validator(v) for v in values))
    _need(len(set(values))==len(values));return values

@dataclass(frozen=True,slots=True,repr=False)
class PrivateProjectionBinding:
    """Trusted DB collector input; not a browser DTO or authorization token."""
    key:ExecutionKey
    output_sha256:str
    usage:Usage
    def __post_init__(self):
        _need(_key_ok(self.key) and _valid_digest(self.output_sha256) and type(self.usage) is Usage)
        _need(self.usage.input_tokens>0 and self.usage.output_tokens>0)

def project_normalized_a13(raw,binding):
    """Return only bounded actual proposal codes, confidence and evidence count."""
    try:
        _need(type(binding) is PrivateProjectionBinding)
        binding.__post_init__()
        _need(type(raw) is bytes and 0<len(raw)<=65536 and hmac.compare_digest(sha256(raw).hexdigest(),binding.output_sha256))
        doc=json.loads(raw.decode('ascii'),object_pairs_hook=_unique,parse_constant=lambda _: _need(False))
        _need(type(doc) is dict and set(doc)==FIELDS and _json(doc)==raw)
        _need(type(doc['result_schema_version']) is int and doc['result_schema_version']==1 and doc['status']=='DRAFT')
        _need((doc['skill'],doc['skill_sha256'],doc['role'],doc['role_envelope_sha256'],doc['route'])==(SKILL,SKILL_SHA,'A13',ENVELOPE_SHA,'gpt-primary'))
        evidence=_strings(doc['evidence_ids'],lambda v:type(v) is str and ID.fullmatch(v) is not None,3)
        # Exact actual MVP A13 plan has three mandatory inputs and no handoffs.
        _need(len(evidence)==3 and doc['blockers']==[] and doc['next_task_proposals']==[])
        hashes=_strings(doc['artifact_hashes'],_valid_digest,3)
        actions=doc['proposed_actions'];_need(type(actions) is list and len(actions)<=16)
        seen=set();codes=[]
        for action in actions:
            _need(type(action) is dict and set(action)=={'action','artifact_hash'})
            code,digest=action['action'],action['artifact_hash']
            _need(type(code) is str and code in ACTIONS and (digest is None or (_valid_digest(digest) and digest in hashes)))
            _need((code,digest) not in seen);seen.add((code,digest))
            if code not in codes:codes.append(code)
        confidence=doc['confidence']
        _need(type(confidence) in (int,float) and math.isfinite(confidence) and 0<=confidence<=1)
        u=doc['usage'];_need(type(u) is dict and set(u)=={'input_tokens','output_tokens','cost_microusd'})
        _need(all(type(v) is int and v>=0 for v in u.values()))
        _need(u=={'input_tokens':binding.usage.input_tokens,'output_tokens':binding.usage.output_tokens,'cost_microusd':binding.usage.cost_microusd})
        # No raw evidence ID/hash, model text, tokens, cost, actor, tenant,
        # request identifier, raw reply, binding or customer source property.
        return {'kind':'A13_ANALYSIS_DRAFT','source':'OPENAI_GPT','actionCodes':codes,
                'modelConfidence':confidence,'evidenceCount':len(evidence)}
    except DraftUnavailable:raise
    except Exception:raise DraftUnavailable('analysis draft unavailable') from None

def read_exact_private_draft(directory,binding):
    """Open exactly the worker-addressed file, no enumeration or user path."""
    fd=None;root=None
    try:
        _need(type(binding) is PrivateProjectionBinding);binding.__post_init__()
        root=os.open(Path(directory),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        s=os.fstat(root);_need(s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700)
        k=binding.key
        name=sha256(_json([k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,binding.output_sha256])).hexdigest()+'.json'
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root)
        fs=os.fstat(fd);_need(stat.S_ISREG(fs.st_mode) and fs.st_uid==os.geteuid() and stat.S_IMODE(fs.st_mode)==0o600
                            and fs.st_nlink==1 and 0<fs.st_size<=65536)
        chunks=bytearray()
        while len(chunks)<=65536:
            chunk=os.read(fd,min(8192,65537-len(chunks)))
            if not chunk:break
            chunks.extend(chunk)
        raw=bytes(chunks);_need(len(raw)==fs.st_size)
        # A matching hash binds exact normalized bytes, not a worker-provided
        # precomputed projection. Never log or expose the returned bytes.
        project_normalized_a13(raw,binding)
        return raw
    except DraftUnavailable:raise
    except Exception:raise DraftUnavailable('analysis draft unavailable') from None
    finally:
        if fd is not None:os.close(fd)
        if root is not None:os.close(root)
