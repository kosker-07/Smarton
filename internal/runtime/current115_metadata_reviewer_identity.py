"""Metadata reviewer verification boundary, no route, grant, token storage or DB.

Use the existing trusted OIDC identity verifier with a dedicated metadata
review audience and server-owned reviewer mapping. The injected recorder must
be the independently authorized durable review operation, not a caller or
in-memory replay cache. Without that operation this contract is not approval.
"""
from dataclasses import dataclass
from hashlib import sha256
import json,re,time
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding

AUDIENCE="smarton-metadata-review-v1"
DOMAIN="smarton-metadata-review-identity-v1"
def _sha(v):return sha256(v).hexdigest()
def _hex(v):return type(v) is str and re.fullmatch("[a-f0-9]{64}",v) is not None
def _label(v):return type(v) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v) is not None
def _need(v):
    if v is not True:raise ValueError("metadata reviewer unavailable")

@dataclass(frozen=True,slots=True,repr=False)
class ReviewChallenge:
    tenant:str
    customer_subject:str
    reviewer_actor:str
    owner_actor:str
    operator_actor:str
    worker_actor:str
    launch_reviewer_actor:str
    broker_actor:str
    intent_sha:str
    nonce_sha:str
    identity_policy_sha:str
    expires_at:int
    def __post_init__(self):
        actors=(self.customer_subject,self.reviewer_actor,self.owner_actor,self.operator_actor,
                self.worker_actor,self.launch_reviewer_actor,self.broker_actor)
        _need(_label(self.tenant) and all(_label(v) for v in actors) and len(set(actors))==len(actors))
        _need(all(_hex(v) for v in (self.intent_sha,self.nonce_sha,self.identity_policy_sha)) and type(self.expires_at) is int and self.expires_at>0)

@dataclass(frozen=True,slots=True,repr=False)
class ReviewIdentityEvidence:
    tenant:str
    actor:str
    intent_sha:str
    nonce_sha:str
    policy_sha:str
    identity_sha:str
    expires_at:int

def policy_commitment(*,issuer,keys,bindings,mfa_acr):
    """Commit server-owned public identity policy, never a caller's config."""
    _need(type(issuer) is str and type(keys) is dict and bool(keys) and type(bindings) is dict and bool(bindings))
    _need(type(mfa_acr) in (set,frozenset) and bool(mfa_acr))
    public={kid:_sha(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)) for kid,key in keys.items()}
    mapped={_sha(sub.encode("utf-8")):dict(tenant=b.tenant,actor=b.subject) for sub,b in bindings.items() if type(b) is SubjectBinding}
    _need(len(mapped)==len(bindings))
    raw=json.dumps(dict(domain="smarton-metadata-review-policy-v1",issuer=issuer,audience=AUDIENCE,
        public=public,mapped=mapped,mfa_acr=sorted(mfa_acr),max_auth_age=300,max_token_age=600),
        sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return _sha(raw)

def verify_and_record(*,challenge,token,expected_nonce,issuer,keys,bindings,mfa_acr,record,clock=time.time):
    """Verify actual signature/MFA and redeem exact challenge once.

    Trusted composition supplies issuer/keys/bindings from protected server
    config and a dedicated durable recorder. This module does not authenticate
    that composition; no production handler or role is enabled by it.
    """
    try:
        _need(type(challenge) is ReviewChallenge and callable(record) and callable(clock))
        _need(type(expected_nonce) is str and _sha(expected_nonce.encode("ascii"))==challenge.nonce_sha and clock()<challenge.expires_at)
        policy=policy_commitment(issuer=issuer,keys=keys,bindings=bindings,mfa_acr=mfa_acr)
        _need(policy==challenge.identity_policy_sha)
        exact={k:b for k,b in bindings.items() if (b.tenant,b.subject)==(challenge.tenant,challenge.reviewer_actor)}
        # A particular review accepts only one independently mapped identity.
        _need(len(exact)==1)
        called=False
        def redeem(nonce):
            nonlocal called
            if called or nonce!=expected_nonce or clock()>=challenge.expires_at:return False
            called=True
            value="|".join((DOMAIN,challenge.tenant,challenge.reviewer_actor,challenge.intent_sha,challenge.nonce_sha,policy))
            evidence=ReviewIdentityEvidence(challenge.tenant,challenge.reviewer_actor,challenge.intent_sha,challenge.nonce_sha,
                policy,_sha(value.encode("ascii")),challenge.expires_at)
            # Existing verifier invokes redemption only after real signature,
            # issuer/audience, MFA, freshness, nonce and exact subject mapping.
            # Recorder must atomically consume challenge and stage approval;
            # trusted service commits only after verify_and_record returns True.
            return record(evidence) is True
        verifier=OIDCIdentityVerifier(issuer=issuer,audience=AUDIENCE,keys=keys,bindings=exact,mfa_acr=mfa_acr,
            redeem_nonce=redeem,clock=clock,max_auth_age=300,max_token_age=600)
        verified=verifier.verify(token,expected_nonce=expected_nonce)
        if verified is None or (verified.tenant,verified.subject)!=(challenge.tenant,challenge.reviewer_actor) or verified.mfa is not True or not called:return False
        return True
    except Exception:return False
