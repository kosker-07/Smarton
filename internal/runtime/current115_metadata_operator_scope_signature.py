"""Separate synthetic root operator scope signature contract (no app auth).

Policy and key are provisioned independently by reviewed root setup. The
actual operator host process must obtain its own locked read-only native
witness; these pure helpers do not themselves prove that provenance.
"""
from dataclasses import dataclass
from hashlib import sha256
import json,re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_metadata_review_scope import MetadataNativeApproval,parse_scope,_read_fd
from internal.runtime.current115_a01_metadata_review_intent import prepare_review_intent,NATIVE_PURPOSE

POLICY_PURPOSE="SMARTON_CURRENT115_METADATA_REVIEW_OPERATOR_POLICY_V1"
SIG_DOMAIN=b"SMARTON_CURRENT115_METADATA_REVIEW_SCOPE_SIGNATURE_V1\x00"
FIELDS=frozenset(("purpose","native_approval_sha","native_request_sha","scratch_sha",
 "tenant_id","subject","request_key","job_id","worker_actor","owner_actor","operator_actor","launch_reviewer_actor","configuration_reviewer_actor",
 "proposed_metadata_reviewer_actor","proposed_broker_actor","identity_policy_sha","nonce_sha","root_operator_actor",
 "operator_max_until","review_window_seconds","signing_public_sha","reviewer_decision_only","enrollment_authorized","transport_authorized"))
DIGESTS=frozenset(("native_approval_sha","native_request_sha","scratch_sha","identity_policy_sha","nonce_sha","signing_public_sha"))
ACTORS=("subject","worker_actor","owner_actor","operator_actor","launch_reviewer_actor","configuration_reviewer_actor","proposed_metadata_reviewer_actor","proposed_broker_actor","root_operator_actor")
def _sha(v):return sha256(v).hexdigest()
def _hex(v):return type(v) is str and re.fullmatch("[a-f0-9]{64}",v) is not None
def _need(v):
    if v is not True:raise ValueError("independent metadata operator scope HOLD")
def _canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def _pairs(items):
    d={}
    for k,v in items:_need(k not in d);d[k]=v
    return d

@dataclass(frozen=True,slots=True,repr=False)
class OperatorPolicy:
    digest:str
    canonical_record:bytes

def parse_policy(raw,*,expected_sha,expected_public_sha,native,now):
    try:
        _need(type(raw) is bytes and 0<len(raw)<=8192 and _hex(expected_sha) and _sha(raw)==expected_sha and _hex(expected_public_sha))
        _need(type(native) is MetadataNativeApproval and type(now) is int)
        v=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs)
        _need(type(v) is dict and set(v)==FIELDS and raw==_canonical(v)+b"\n")
        _need(v["purpose"]==POLICY_PURPOSE and v["reviewer_decision_only"] is True and v["enrollment_authorized"] is False and v["transport_authorized"] is False)
        _need(all(_hex(v[k]) for k in DIGESTS) and (v["native_approval_sha"],v["native_request_sha"],v["signing_public_sha"])==(native.digest,native.native_request_sha,expected_public_sha))
        _need(all(type(v[k]) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v[k]) is not None for k in ACTORS+("tenant_id",)))
        _need(len({v[k] for k in ACTORS})==len(ACTORS))
        _need(all(type(v[k]) is str and re.fullmatch("[a-f0-9]{48}",v[k]) is not None for k in ("request_key","job_id")))
        _need(_sha(v["request_key"].encode("ascii"))==native.native_request_sha and _sha(("customer-strategy-stage-1|"+v["request_key"]+"|A01").encode("ascii"))[:48]==v["job_id"])
        _need(type(v["operator_max_until"]) is int and now<v["operator_max_until"]<=native.expires_at)
        _need(type(v["review_window_seconds"]) is int and 12<=v["review_window_seconds"]<=60)
        return OperatorPolicy(expected_sha,raw)
    except Exception:raise ValueError("independent metadata operator scope HOLD") from None

def policy_from_fd(fd,**kw):return parse_policy(_read_fd(fd,8192),**kw)

def build_scope(*,policy,native,actual_context,actual_scratch,now):
    """Deterministic descriptor from the operator's own measured witness."""
    try:
        _need(type(policy) is OperatorPolicy and type(native) is MetadataNativeApproval and type(actual_context) is dict and type(actual_scratch) is dict)
        p=json.loads(policy.canonical_record)
        _need(now<p["operator_max_until"] and _sha(_canonical(actual_scratch))==p["scratch_sha"])
        for k in ("tenant_id","subject","request_key","job_id","worker_actor","owner_actor","operator_actor","launch_reviewer_actor","configuration_reviewer_actor","native_request_sha"):
            _need(actual_context[k]==p[k])
        _need(actual_context["profile_cluster_identifier"]==native.cluster_identifier and actual_context["profile_journal_sha"]==native.journal_sha)
        expires=min(p["operator_max_until"],native.expires_at,actual_context["lease_until"],actual_context["hold_until"],actual_context["owner_review_until"],actual_context["launch_review_until"],now+p["review_window_seconds"])
        _need(type(expires) is int and now+12<expires)
        v=dict(actual_context,proposed_metadata_reviewer_actor=p["proposed_metadata_reviewer_actor"],proposed_broker_actor=p["proposed_broker_actor"],
            native_approval_sha=native.digest,native_approval_purpose=NATIVE_PURPOSE,native_approval_until=native.expires_at,
            scratch_identity_commitment_sha=p["scratch_sha"],requested_review_until=expires,review_profile="current115-a01-owner-only-review")
        intent=prepare_review_intent(v,now=now)
        doc=dict(purpose="SMARTON_CURRENT115_METADATA_REVIEW_SCOPE_ONLY_V1",intent_text=intent.canonical_record.decode("ascii"),intent_sha=intent.commitment_sha256,
            identity_policy_sha=p["identity_policy_sha"],nonce_sha=p["nonce_sha"],root_operator_actor=p["root_operator_actor"],
            operator_approval_until=expires,scratch=actual_scratch,scratch_sha=p["scratch_sha"],reviewer_decision_only=True,enrollment_authorized=False,transport_authorized=False)
        raw=_canonical(doc)+b"\n"
        # Reuse complete shape/expiry/context parser before signing. This is
        # still just a descriptor; signature and independent host review next.
        parse_scope(raw,expected_sha=_sha(raw),native=native,observed_context=actual_context,observed_scratch=actual_scratch,
            expected_policy_sha=p["identity_policy_sha"],expected_nonce_sha=p["nonce_sha"],expected_root_actor=p["root_operator_actor"],now=now)
        return raw
    except Exception:raise ValueError("independent metadata operator scope HOLD") from None

def sign_scope(raw,*,private_fd,expected_public_sha):
    """Only independent operator process may receive the synthetic key FD."""
    try:
        _need(type(raw) is bytes and 0<len(raw)<=16384 and _hex(expected_public_sha))
        secret=_read_fd(private_fd,32);_need(len(secret)==32)
        key=Ed25519PrivateKey.from_private_bytes(secret)
        public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        _need(_sha(public)==expected_public_sha)
        return key.sign(SIG_DOMAIN+raw)
    except Exception:raise ValueError("independent metadata operator signature HOLD") from None

def signed_scope_from_fds(scope_fd,signature_fd,public_fd,*,expected_public_sha,**scope_kwargs):
    """Host registration verifies detached independent signature before parse."""
    try:
        raw=_read_fd(scope_fd,16384);signature=_read_fd(signature_fd,64);public=_read_fd(public_fd,32)
        _need(len(signature)==64 and len(public)==32 and _hex(expected_public_sha) and _sha(public)==expected_public_sha)
        Ed25519PublicKey.from_public_bytes(public).verify(signature,SIG_DOMAIN+raw)
        return parse_scope(raw,**scope_kwargs)
    except Exception:raise ValueError("independent metadata operator signature HOLD") from None
