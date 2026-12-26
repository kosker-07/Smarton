"""Product-test root scope and reviewer policy signature contract (not auth).

Distinct from retired native precursor/reviewer fixture. Actual fresh
business approval, native reviewer key/actor mapping, independently locked
canonical owner/current witness and scratch provenance are REQUIRED from
separately reviewed host. No role/grant, provider, receipt or epoch.
"""
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Network
import json,re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_metadata_review_scope import _read_fd
from internal.runtime.current115_a01_metadata_review_intent import SCOPE,PLAN
from tests.deploy.current115_product_test_profile_compiler import TEST_NATIVE_PURPOSE,TEST_SCOPE_PURPOSE,TEST_PROFILE,TEST_AUDIENCE
from tests.deploy.current115_product_test_intent import prepare_product_test_intent
ISSUER="https://identity.product-review.smarton.invalid/realms/smarton-product-review-test"
REVIEWER_POLICY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_POLICY_V1"
SCOPE_POLICY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_SCOPE_OPERATOR_POLICY_V1"
SCOPE_SIGNATURE_DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_SCOPE_SIGNATURE_V1\0"
ACTORS=("subject","owner_actor","operator_actor","worker_actor","launch_reviewer_actor","configuration_reviewer_actor","proposed_metadata_reviewer_actor","proposed_broker_actor")
SCOPE_POLICY_FIELDS=frozenset(("purpose","native_approval_sha","native_request_sha","scratch_sha","identity_policy_sha","native_identity_approval_sha","native_key_policy_sha","tenant_id","request_key","job_id","nonce_sha","root_operator_actor","operator_max_until","review_window_seconds","signing_public_sha","reviewer_decision_only","enrollment_authorized","transport_authorized")+ACTORS)
SCOPE_FIELDS=frozenset(("purpose","intent_text","intent_sha","identity_policy_sha","nonce_sha","root_operator_actor","operator_approval_until","scratch","scratch_sha","reviewer_decision_only","enrollment_authorized","transport_authorized"))
def need(ok):
    if ok is not True:raise ValueError("protected product-test scope HOLD")
def digest(raw):return sha256(raw).hexdigest()
def hexn(v,n):return type(v) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+"}",v) is not None
def label(v):return type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v) is not None
def canonical(v,newline=True):
    raw=json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return raw+b"\n" if newline else raw
def pairs(items):
    d={}
    for k,v in items:need(k not in d);d[k]=v
    return d
def parse(raw,expected_sha,fields):
    need(type(raw) is bytes and 0<len(raw)<=16384 and hexn(expected_sha,64) and digest(raw)==expected_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    need(type(v) is dict and set(v)==fields and raw==canonical(v))
    return v

@dataclass(frozen=True,slots=True,repr=False)
class ProductTestNativeApproval:
    digest:str
    cluster_identifier:str
    journal_sha:str
    native_request_sha:str
    private_cidr:str
    expires_at:int
def parse_test_native_approval(raw,*,expected_sha,expected_request_sha,now):
    need(type(raw) is bytes and 0<len(raw)<=1024 and hexn(expected_sha,64) and digest(raw)==expected_sha and hexn(expected_request_sha,64))
    scope,cluster,journal,plan,cidr,request,expiry,purpose=raw.decode("ascii").splitlines()
    need(raw==("\n".join((scope,cluster,journal,plan,cidr,request,expiry,purpose))+"\n").encode("ascii")
         and scope==SCOPE and plan==PLAN and purpose==TEST_NATIVE_PURPOSE and request==expected_request_sha)
    need(re.fullmatch("[0-9]{19,20}",cluster) is not None and hexn(journal,64) and re.fullmatch("[1-9][0-9]{0,11}",expiry) is not None)
    net=IPv4Network(cidr,strict=True)
    need(str(net)==cidr and 16<=net.prefixlen<=30 and any(net.subnet_of(IPv4Network(x)) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    need(type(now) is int and now<int(expiry)<=now+1800)
    return ProductTestNativeApproval(expected_sha,cluster,journal,request,cidr,int(expiry))

def product_test_reviewer_policy_commitment(*,native_identity_approval_sha,native_key_policy_sha,business_native_approval_sha,
                                           scratch_sha,request_sha,reviewer_external_sub,tenant_id,actors,public_spki):
    """Separate TEST reviewer-specific policy; dual-client key policy is input.

    Only trusted protected actual fresh native config and signed business
    binding may supply these values. A digest is never identity/approval.
    """
    need(all(hexn(v,64) for v in (native_identity_approval_sha,native_key_policy_sha,business_native_approval_sha,scratch_sha,request_sha)))
    need(type(reviewer_external_sub) is str and re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",reviewer_external_sub) is not None)
    need(label(tenant_id) and type(actors) is dict and set(actors)==set(ACTORS) and all(label(v) for v in actors.values()) and len(set(actors.values()))==len(ACTORS))
    need(type(public_spki) is dict and 1<=len(public_spki)<=32 and all(type(k) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k) is not None and hexn(v,64) for k,v in public_spki.items()))
    value=dict(purpose=REVIEWER_POLICY_PURPOSE,native_identity_approval_sha=native_identity_approval_sha,native_key_policy_sha=native_key_policy_sha,
        business_native_approval_sha=business_native_approval_sha,scratch_sha=scratch_sha,request_sha=request_sha,
        issuer=ISSUER,audience=TEST_AUDIENCE,external_sub_sha=digest(reviewer_external_sub.encode("ascii")),tenant_id=tenant_id,
        actors=dict(actors),public=dict(public_spki),acr="2",amr=["mfa","pwd"],purposes=["INITIAL_AUTH","DECISION_STEP_UP"],
        max_auth_age=300,max_token_age=300,fixture_only=True)
    return digest(canonical(value,newline=False))

@dataclass(frozen=True,slots=True,repr=False)
class TestScopePolicy:
    digest:str
    canonical_record:bytes

def parse_scope_policy(raw,*,expected_sha,expected_public_sha,native,identity_policy_sha,native_identity_approval_sha,native_key_policy_sha,now):
    need(type(native) is ProductTestNativeApproval)
    p=parse(raw,expected_sha,SCOPE_POLICY_FIELDS)
    need(p["purpose"]==SCOPE_POLICY_PURPOSE and p["reviewer_decision_only"] is True and p["enrollment_authorized"] is False and p["transport_authorized"] is False)
    need(all(hexn(p[k],64) for k in ("native_approval_sha","native_request_sha","scratch_sha","identity_policy_sha","native_identity_approval_sha","native_key_policy_sha","nonce_sha","signing_public_sha")))
    need((p["native_approval_sha"],p["native_request_sha"],p["identity_policy_sha"],p["native_identity_approval_sha"],p["native_key_policy_sha"],p["signing_public_sha"])==
        (native.digest,native.native_request_sha,identity_policy_sha,native_identity_approval_sha,native_key_policy_sha,expected_public_sha))
    need(label(p["tenant_id"]) and all(label(p[k]) for k in ACTORS+("root_operator_actor",)) and len({p[k] for k in ACTORS+("root_operator_actor",)})==9)
    need(hexn(p["request_key"],48) and hexn(p["job_id"],48) and digest(p["request_key"].encode("ascii"))==native.native_request_sha
         and digest(("customer-strategy-stage-1|"+p["request_key"]+"|A01").encode("ascii"))[:48]==p["job_id"])
    need(type(now) is int and type(p["operator_max_until"]) is int and now<p["operator_max_until"]<=native.expires_at and type(p["review_window_seconds"]) is int and 12<=p["review_window_seconds"]<=60)
    return TestScopePolicy(expected_sha,raw)

def _bind_actual(policy,native,actual_context,actual_scratch,now):
    need(type(policy) is TestScopePolicy and type(native) is ProductTestNativeApproval and type(actual_context) is dict and type(actual_scratch) is dict)
    p=json.loads(policy.canonical_record)
    need(now<p["operator_max_until"] and digest(canonical(actual_scratch,newline=False))==p["scratch_sha"])
    need(actual_scratch["approval_mount_sha"]==native.digest and actual_context["native_request_sha"]==native.native_request_sha)
    need((actual_context["profile_cluster_identifier"],actual_context["profile_journal_sha"],actual_context["profile_plan_sha"])==(native.cluster_identifier,native.journal_sha,PLAN))
    for k in ("tenant_id","request_key","job_id","subject","worker_actor","owner_actor","operator_actor","launch_reviewer_actor","configuration_reviewer_actor"):
        need(actual_context[k]==p[k])
    need(type(actual_context["run_policy_version"]) is int and type(actual_context["limit_version"]) is int)
    return p

def _intent(policy,native,actual_context,actual_scratch,until,now):
    p=_bind_actual(policy,native,actual_context,actual_scratch,now)
    need(type(until) is int and now<until<=min(p["operator_max_until"],native.expires_at,actual_context["lease_until"],actual_context["hold_until"],actual_context["owner_review_until"],actual_context["launch_review_until"]))
    v=dict(actual_context,proposed_metadata_reviewer_actor=p["proposed_metadata_reviewer_actor"],proposed_broker_actor=p["proposed_broker_actor"],
        native_approval_sha=native.digest,native_approval_purpose=TEST_NATIVE_PURPOSE,native_approval_until=native.expires_at,
        scratch_identity_commitment_sha=p["scratch_sha"],product_environment_sha=p["scratch_sha"],product_identity_policy_sha=p["identity_policy_sha"],
        requested_review_until=until,review_profile=TEST_PROFILE)
    return prepare_product_test_intent(v,expected_test_environment_sha=p["scratch_sha"],expected_test_policy_sha=p["identity_policy_sha"],now=now)

def build_test_scope(*,policy,native,actual_context,actual_scratch,now):
    """Independent operator candidate from its own locked actual witness."""
    p=_bind_actual(policy,native,actual_context,actual_scratch,now)
    until=min(p["operator_max_until"],native.expires_at,actual_context["lease_until"],actual_context["hold_until"],actual_context["owner_review_until"],actual_context["launch_review_until"],now+p["review_window_seconds"])
    need(now+12<until)
    intent=_intent(policy,native,actual_context,actual_scratch,until,now)
    return canonical(dict(purpose=TEST_SCOPE_PURPOSE,intent_text=intent.canonical_record.decode("ascii"),intent_sha=intent.commitment_sha256,
        identity_policy_sha=p["identity_policy_sha"],nonce_sha=p["nonce_sha"],root_operator_actor=p["root_operator_actor"],
        operator_approval_until=until,scratch=actual_scratch,scratch_sha=p["scratch_sha"],reviewer_decision_only=True,enrollment_authorized=False,transport_authorized=False))

@dataclass(frozen=True,slots=True,repr=False)
class ProductTestScopeCandidate:
    digest:str
    canonical_record:bytes
    state:str="HOLD_PRODUCT_TEST_SCOPE_HOST_REVIEW"
    execution_authorized:bool=False
    enrollment_authorized:bool=False
    transport_authorized:bool=False
def verify_test_scope(*,raw,expected_sha,signature,public,expected_public_sha,policy,native,actual_context,actual_scratch,now):
    """Pure exact signature/witness comparison, not reviewer current proof."""
    d=parse(raw,expected_sha,SCOPE_FIELDS);p=_bind_actual(policy,native,actual_context,actual_scratch,now)
    need(d["purpose"]==TEST_SCOPE_PURPOSE and d["reviewer_decision_only"] is True and d["enrollment_authorized"] is False and d["transport_authorized"] is False)
    need((d["identity_policy_sha"],d["nonce_sha"],d["root_operator_actor"],d["scratch_sha"],d["scratch"])==(p["identity_policy_sha"],p["nonce_sha"],p["root_operator_actor"],p["scratch_sha"],actual_scratch))
    expected=_intent(policy,native,actual_context,actual_scratch,d["operator_approval_until"],now)
    need(d["intent_sha"]==expected.commitment_sha256 and d["intent_text"].encode("ascii")==expected.canonical_record)
    need(type(public) is bytes and len(public)==32 and type(signature) is bytes and len(signature)==64 and digest(public)==p["signing_public_sha"]==expected_public_sha)
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,SCOPE_SIGNATURE_DOMAIN+raw)
    except Exception:raise ValueError("protected product-test scope HOLD") from None
    return ProductTestScopeCandidate(expected_sha,raw)

def verify_test_scope_fds(*,scope_fd,signature_fd,public_fd,**expected):
    return verify_test_scope(raw=_read_fd(scope_fd,16384),signature=_read_fd(signature_fd,64),public=_read_fd(public_fd,32),**expected)
