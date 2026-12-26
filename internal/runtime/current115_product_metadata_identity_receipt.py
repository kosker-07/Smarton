"""Normal product reviewer policy and receipt shape contract, no authority.

Existing customer identity: server OIDCIdentityVerifier and
PostgresSessionAuthority; an ordinary customer login is not reviewer consent.
Existing metadata UI action/decision tables have useful exact fields but their
current parser accepts only disposable scope. A separately reviewed product
issuer/mapping and durable product receipt path are absent. No token
processing, nonce redemption, receipt write, DB connection or allocation.
"""
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address
import json,re
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.current115_product_metadata_intent import ProductMetadataIntent,PROFILE,PURPOSE
from internal.runtime.current115_metadata_reviewer_identity import APPROVE,DOMAIN,action_commitment

AUDIENCE="smarton-product-metadata-review-v1"
POLICY_DOMAIN="smarton-current115-product-metadata-review-policy-v1"
# No production issuer or identity mapping is approved by this source.
APPROVED_PRODUCT_ISSUER=None
APPROVED_PRODUCT_POLICY_SHA=None

def need(ok):
    if ok is not True:raise ValueError("product reviewer policy or receipt unavailable")
def label(v):
    return type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v) is not None
def hex64(v):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None

@dataclass(frozen=True,slots=True,repr=False)
class ProductReviewerBinding:
    tenant:str
    external_sub:str
    reviewer_actor:str
    customer_subject:str
    owner_actor:str
    operator_actor:str
    worker_actor:str
    launch_reviewer_actor:str
    configuration_reviewer_actor:str
    proposed_broker_actor:str
    def __post_init__(self):
        actors=(self.reviewer_actor,self.customer_subject,self.owner_actor,self.operator_actor,
            self.worker_actor,self.launch_reviewer_actor,self.configuration_reviewer_actor,self.proposed_broker_actor)
        need(label(self.tenant) and all(label(v) for v in actors) and len(set(actors))==len(actors))
        need(type(self.external_sub) is str and 1<=len(self.external_sub)<=256 and self.external_sub.strip()==self.external_sub and self.external_sub.isascii() and all(32<ord(c)<127 for c in self.external_sub))

@dataclass(frozen=True,slots=True,repr=False)
class ProductReviewerPolicy:
    commitment_sha256:str
    issuer:str
    audience:str
    binding:ProductReviewerBinding
    status:str="HOLD_PRODUCT_REVIEW_IDENTITY_NOT_CONFIGURED"
    execution_authorized:bool=False

def _issuer_candidate(issuer):
    if type(issuer) is not str or not issuer.isascii() or not 1<=len(issuer)<=1024:return False
    try:
        p=urlsplit(issuer)
        host=p.hostname
        if p.scheme!="https" or not host or p.username or p.password or p.query or p.fragment or p.port not in (None,443):
            return False
        if not re.fullmatch(r"[a-z0-9.-]+",host) or "." not in host or host.endswith((".invalid",".test",".localhost",".local",".example")):
            return False
        try:ip_address(host);return False
        except ValueError:pass
        return True
    except ValueError:return False

def inspect_product_reviewer_policy(*,issuer,expected_issuer,audience,keys,bindings,binding,mfa_acr):
    """Pure server-config review candidate only; not an approved identity issuer.

    Trusted config must independently establish exact issuer and vetted public
    keys. The existing server OIDC verifier remains the future actual verifier
    after independently approved state/PKCE and purpose-specific nonce path.
    No generic/native fixture fallback. Only one intended reviewer sub.
    """
    need(_issuer_candidate(issuer) and type(expected_issuer) is str and issuer==expected_issuer and audience==AUDIENCE)
    need(type(binding) is ProductReviewerBinding and type(bindings) is dict and set(bindings)=={binding.external_sub})
    b=bindings[binding.external_sub]
    need(type(b) is SubjectBinding and (b.tenant,b.subject)==(binding.tenant,binding.reviewer_actor))
    need(type(mfa_acr) in (set,frozenset) and bool(mfa_acr) and all(type(v) is str and 1<=len(v)<=64 and v.isascii() and all(32<ord(c)<127 for c in v) for v in mfa_acr))
    need(type(keys) is dict and 1<=len(keys)<=32 and all(type(k) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k) is not None and isinstance(v,RSAPublicKey) and v.key_size>=2048 for k,v in keys.items()))
    public={kid:sha256(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).hexdigest() for kid,key in keys.items()}
    data=dict(domain=POLICY_DOMAIN,issuer=issuer,audience=AUDIENCE,public=public,
        binding=dict(tenant=binding.tenant,external_sub_sha=sha256(binding.external_sub.encode("ascii")).hexdigest(),
          reviewer_actor=binding.reviewer_actor,customer_subject=binding.customer_subject,owner_actor=binding.owner_actor,
          operator_actor=binding.operator_actor,worker_actor=binding.worker_actor,launch_reviewer_actor=binding.launch_reviewer_actor,
          configuration_reviewer_actor=binding.configuration_reviewer_actor,proposed_broker_actor=binding.proposed_broker_actor),
        mfa_acr=sorted(mfa_acr),max_auth_age=300,max_token_age=600,purposes=["INITIAL_AUTH","DECISION_STEP_UP"])
    commitment=sha256(json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()
    return ProductReviewerPolicy(commitment,issuer,AUDIENCE,binding)

# This is an observation shape, not the actual persisted receipt source. An
# actual product operation must independently read the UI action and decision
# under current authoritative scope, verify purpose/identity, expiry/revocation
# and consume exactly once transactionally. There is no such adapter today.
ACTION_FIELDS=frozenset({"state_sha","tenant_id","subject","request_key","reviewer_actor","intent_sha","nonce_sha","policy_sha","choice","action_sha","action_until"})
DECISION_FIELDS=frozenset({"tenant_id","subject","request_key","reviewer_actor","intent_sha","nonce_sha","identity_policy_sha","action_sha","action_until","identity_sha","expires_at"})
@dataclass(frozen=True,slots=True,repr=False)
class ProductReviewerReceiptStatus:
    state:str="HOLD_PRODUCT_RECEIPT_SOURCE_NOT_REVIEWED"
    execution_authorized:bool=False
    metadata_only:bool=True
    receipt_verified:bool=False

def inspect_product_receipt_shape(*,intent,policy,action,decision,now,consumed,revoked):
    """Pure comparison of proposed durable row shape. Never approval.

    Supplied data/digests do not prove DB provenance or reviewed actor action.
    Successful shape comparison remains HOLD. No raw token accepted here.
    """
    need(type(intent) is ProductMetadataIntent and intent.execution_authorized is False and type(policy) is ProductReviewerPolicy and policy.execution_authorized is False)
    need(type(now) is int and now>0 and consumed is False and revoked is False)
    need(type(action) is dict and set(action)==ACTION_FIELDS and type(decision) is dict and set(decision)==DECISION_FIELDS)
    root=json.loads(intent.canonical_record.decode("ascii"))
    need(type(root) is dict and set(root)=={"purpose","intent"} and root["purpose"]==PURPOSE)
    v=root["intent"];need(v["review_profile"]==PROFILE and v["fixture_only"] is False and sha256(intent.canonical_record).hexdigest()==intent.commitment_sha256)
    b=policy.binding
    need((v["tenant_id"],v["subject"],v["proposed_metadata_reviewer_actor"],v["owner_actor"],v["operator_actor"],v["worker_actor"],v["launch_reviewer_actor"],v["configuration_reviewer_actor"],v["proposed_broker_actor"])==
        (b.tenant,b.customer_subject,b.reviewer_actor,b.owner_actor,b.operator_actor,b.worker_actor,b.launch_reviewer_actor,b.configuration_reviewer_actor,b.proposed_broker_actor))
    need(hex64(policy.commitment_sha256) and policy.commitment_sha256==v["product_identity_policy_sha"] and policy.audience==AUDIENCE)
    fields=("tenant_id","subject","request_key","reviewer_actor","intent_sha","nonce_sha","action_sha","action_until")
    need(tuple(action[k] for k in fields)==tuple(decision[k] for k in fields))
    need((action["tenant_id"],action["subject"],action["request_key"],action["reviewer_actor"],action["intent_sha"],action["policy_sha"],decision["identity_policy_sha"],action["choice"])==
        (v["tenant_id"],v["subject"],v["request_key"],b.reviewer_actor,intent.commitment_sha256,policy.commitment_sha256,policy.commitment_sha256,APPROVE))
    need(all(hex64(action[k]) for k in ("state_sha","nonce_sha","action_sha")) and hex64(decision["identity_sha"]))
    need(type(action["action_until"]) is int and type(decision["action_until"]) is int and type(decision["expires_at"]) is int)
    need(now<decision["expires_at"]<=action["action_until"]<=v["requested_review_until"])
    need(action["action_sha"]==action_commitment(tenant=b.tenant,actor=b.reviewer_actor,intent_sha=intent.commitment_sha256,
        nonce_sha=action["nonce_sha"],policy_sha=policy.commitment_sha256,expires_at=action["action_until"]))
    identity_commitment=sha256('|'.join((DOMAIN,b.tenant,b.reviewer_actor,intent.commitment_sha256,action['nonce_sha'],policy.commitment_sha256,action['action_sha'])).encode('ascii')).hexdigest()
    need(decision['identity_sha']==identity_commitment)
    return ProductReviewerReceiptStatus()

class ProductReviewerIdentityConfiguration:
    """No approved issuer/keys/mapping, callback, or receipt reader installed."""
    def __init__(self,*,enabled=False):
        need(type(enabled) is bool);self._enabled=enabled
    def readiness(self):
        if not self._enabled:return "HOLD_DISABLED"
        return "HOLD_PRODUCT_REVIEW_IDENTITY_NOT_CONFIGURED"
