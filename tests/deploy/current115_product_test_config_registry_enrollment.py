"""Prospective configuration registry enrollment, isolated synthetic prototype.

The current forced RLS allows only offline snapshot_owner registration.
This verifier never installs a role, changes RLS, or writes a database.
A future distinct independently reviewed enclave must own an execute-only
enrollment role, verify immutable external pinned authorizer material, bind
current tenant/reviewer/phase deadline, and atomically consume an approval.
No existing current production schema is changed by this prototype.
"""
from dataclasses import asdict,dataclass
from hashlib import sha256
import json,re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.skills.role_execution import _json
from tests.deploy.current115_product_test_post_start_a01 import need

DOMAIN=b"SMARTON_PROSPECTIVE_CONFIG_REGISTRY_FIXTURE_V1\0"
def h(raw):return sha256(raw).hexdigest()
def enc(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def unique(items):
    out={}
    for k,v in items:need(k not in out);out[k]=v
    return out
def hex64(v):return type(v) is str and re.fullmatch("[a-f0-9]{64}",v) is not None
def actor(v):return type(v) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v) is not None

@dataclass(frozen=True,slots=True,repr=False)
class FixtureReviewScope:
    tenant:str
    subject:str
    reviewer:str
    authorizer:str
    owner:str
    operator:str
    worker:str
    request:str
    phase_commitment:str
    binding_sha:str
    final_decision_sha:str
    public_sha:str
    original_deadline:int
    final_expiry:int

def expected_record(scope,cfg,expires):
    need(type(scope) is FixtureReviewScope and type(cfg) is OpenAIReviewedConfiguration)
    names=(scope.subject,scope.reviewer,scope.authorizer,scope.owner,scope.operator,scope.worker)
    need(all(actor(x) for x in names) and len(set(names))==len(names) and actor(scope.tenant))
    need(type(scope.request) is str and re.fullmatch("[a-f0-9]{48}",scope.request) is not None)
    need(all(hex64(x) for x in (scope.binding_sha,scope.phase_commitment,scope.final_decision_sha,scope.public_sha,cfg.tokenizer_sha256,cfg.pricing_sha256)))
    need((cfg.tenant,cfg.provider,cfg.model)==(scope.tenant,"openai","gpt-approved-test"))
    need(all(type(x) is int for x in (cfg.context_tokens,cfg.max_output_tokens,cfg.input_rate_microusd_per_million,cfg.output_rate_microusd_per_million,cfg.expires_at,scope.original_deadline,scope.final_expiry,expires)))
    need(1<=cfg.max_output_tokens<cfg.context_tokens<=100000 and 0<cfg.input_rate_microusd_per_million<=1000000000 and 0<cfg.output_rate_microusd_per_million<=1000000000)
    need(expires<=min(cfg.expires_at,scope.original_deadline,scope.final_expiry))
    return dict(purpose="SMARTON_PROSPECTIVE_CONFIG_REGISTRY_FIXTURE_V1",scope=asdict(scope),
        configuration_sha=cfg.commitment(),expires_at=expires,fixture_only=True,execution_authorized=False)

def verify(*,scope,cfg,raw,signature,public,now,reviewer_membership):
    """Exact signed comparison only; needs independently observed real scope.
    The returned row is precisely the existing registry schema input, not an
    insertion capability. Real membership must be locked again inside DB.
    """
    need(type(now) is int and type(raw) is bytes and 0<len(raw)<=8192 and type(public) is bytes and len(public)==32 and type(signature) is bytes and len(signature)==64)
    need(type(scope) is FixtureReviewScope and h(public)==scope.public_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    need(type(v) is dict and raw==enc(v) and type(v.get("expires_at")) is int)
    expires=v["expires_at"]
    need(now<expires<=now+120 and v==expected_record(scope,cfg,expires))
    need(reviewer_membership==(scope.tenant,scope.reviewer,"artifact_reviewer_A15",True))
    Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    body=_json({"domain":"smarton-managed-openai-config-v1-review","configuration":asdict(cfg)}).decode("ascii")
    need(h(body.encode("ascii"))==cfg.commitment())
    return (scope.tenant,cfg.commitment(),body,scope.reviewer),h(raw)

def enroll_actual(**_):
    # Requires reviewed new SQL enrollment role, protected host custody and
    # independently pinned migration; no actual registration in this version.
    need(False)
