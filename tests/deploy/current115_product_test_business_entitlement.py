"""Distinct initial synthetic business-entitlement horizon for NEW continued test.
Short actual native/reviewer/owner operation scope remains unchanged.
No real customer, old grant extension, START/claim/provider/production authority.
"""
from dataclasses import dataclass
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import json,re,time
from pathlib import Path
from tests.deploy.current115_product_test_native_scratch import protected_read
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_business_scratch import SCRATCH_FIELDS,sha_scratch,verify_operator_packet,literal,read_only
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_CONTINUED_BUSINESS_ENTITLEMENT_V1"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_CONTINUED_BUSINESS_ENTITLEMENT_SIGNATURE_V1\0"
HORIZON_SECONDS=600
INITIAL_WINDOW_SECONDS=30
FIELDS=frozenset(("purpose","binding_sha","scratch_sha","native_approval_sha","native_request_sha","request_key","tenant","subject","owner_actor","native_operation_until","operation_packet_sha","signing_public_sha","issued_at","entitlement_until","max_open","max_day","fixture_only","customer_request_only","owner_start","claim","provider","receipt","enrollment","transport","production"))
def need(ok):
    if ok is not True:raise ValueError("fresh synthetic business entitlement HOLD")
def digest(raw):return sha256(raw).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def pairs(values):
    out={}
    for k,v in values:need(k not in out);out[k]=v
    return out
def hex64(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None
@dataclass(frozen=True,slots=True,repr=False)
class BusinessEntitlement:
    raw:bytes
    sha:str
    binding_sha:str
    entitlement_until:int
    execution_authorized:bool=False
def _original(*,binding,scratch,operation_packet,operation_signature,public,expected_public_sha,now):
    need(type(binding) is ProductTestCanonicalBinding and type(scratch) is dict and set(scratch)==SCRATCH_FIELDS)
    b=binding.record();need(b["fixture_only"] is True and b["provider_transport"] is b["product_receipt_authorized"] is False)
    need(type(now) is int and now<b["expires_at"] and type(public) is bytes and len(public)==32 and hex64(expected_public_sha) and digest(public)==expected_public_sha)
    actual=verify_operator_packet(raw=operation_packet,signature=operation_signature,public=public,expected_public_sha=expected_public_sha,binding=binding,scratch=scratch,now=now)
    need(actual.binding==binding and actual.scratch_sha==sha_scratch(scratch))
    return b,actual
def _scope(*,binding,scratch,original,operation_packet,public_sha,issued_at,entitlement_until,now,initial):
    b=binding.record()
    need(type(initial) is bool and type(issued_at) is int and type(entitlement_until) is int and entitlement_until-issued_at==HORIZON_SECONDS)
    need(issued_at<=now<original.approved_until<=b["expires_at"] and now<entitlement_until and entitlement_until>b["expires_at"])
    # Original issue before initial q/l creation, no late reissue/renewal.
    if initial:need(now<=issued_at+INITIAL_WINDOW_SECONDS and entitlement_until>now+300)
    return dict(purpose=PURPOSE,binding_sha=binding.digest,scratch_sha=sha_scratch(scratch),native_approval_sha=b["native_approval_sha"],native_request_sha=b["native_request_sha"],request_key=b["request_key"],tenant=b["tenant"],subject=b["actors"]["customer_subject"],owner_actor=b["actors"]["owner_actor"],
        native_operation_until=original.approved_until,operation_packet_sha=digest(operation_packet),signing_public_sha=public_sha,issued_at=issued_at,entitlement_until=entitlement_until,max_open=1,max_day=1,fixture_only=True,customer_request_only=True,owner_start=False,claim=False,provider=False,receipt=False,enrollment=False,transport=False,production=False)
def sign_business_entitlement(*,binding,scratch,operation_packet,operation_signature,entitlement_until,private_key,now):
    """Only actual independent NEW continued operator calls after its original
    short customer-only decision. This pure signer is not authority to issue.
    Original protected operation source/role/empty-store gate is external.
    """
    need(isinstance(private_key,Ed25519PrivateKey) and type(entitlement_until) is int)
    public=private_key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);sha=digest(public)
    _,original=_original(binding=binding,scratch=scratch,operation_packet=operation_packet,operation_signature=operation_signature,public=public,expected_public_sha=sha,now=now)
    value=_scope(binding=binding,scratch=scratch,original=original,operation_packet=operation_packet,public_sha=sha,issued_at=entitlement_until-HORIZON_SECONDS,entitlement_until=entitlement_until,now=now,initial=True)
    raw=canonical(value);sig=private_key.sign(DOMAIN+raw)
    return raw,sig
def verify_business_entitlement(*,raw,signature,public,expected_sha,expected_public_sha,binding,scratch,operation_packet,operation_signature,now,initial=False):
    _,original=_original(binding=binding,scratch=scratch,operation_packet=operation_packet,operation_signature=operation_signature,public=public,expected_public_sha=expected_public_sha,now=now)
    need(type(raw) is bytes and 0<len(raw)<=8192 and hex64(expected_sha) and digest(raw)==expected_sha and type(signature) is bytes and len(signature)==64)
    value=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(value) is dict and set(value)==FIELDS and raw==canonical(value))
    expected=_scope(binding=binding,scratch=scratch,original=original,operation_packet=operation_packet,public_sha=expected_public_sha,issued_at=value["issued_at"],entitlement_until=value["entitlement_until"],now=now,initial=initial)
    need(raw==canonical(expected))
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("fresh synthetic business entitlement HOLD") from None
    return BusinessEntitlement(raw,expected_sha,binding.digest,value["entitlement_until"])
def business_entitlement_rows_sql(binding,entitlement):
    """Fixed exact tenant/grant/latest first policy horizon and >5min guard."""
    need(type(binding) is ProductTestCanonicalBinding and type(entitlement) is BusinessEntitlement and entitlement.binding_sha==binding.digest and entitlement.execution_authorized is False)
    b=binding.record();v=json.loads(entitlement.raw);need(type(v["entitlement_until"]) is int and v["entitlement_until"]==entitlement.entitlement_until)
    t=literal(b["tenant"]);s=literal(b["actors"]["customer_subject"]);o=literal(b["actors"]["owner_actor"]);h=str(entitlement.entitlement_until)
    queries=(
        "SELECT count(*) FROM snapshot_v1.queue_grant WHERE tenant_id="+t,
        "SELECT count(*) FROM snapshot_v1.queue_grant WHERE tenant_id="+t+" AND subject="+s+" AND active AND expires_at=to_timestamp("+h+") AND expires_at>clock_timestamp()+interval '5 minutes'",
        "SELECT count(*) FROM snapshot_v1.customer_strategy_limit WHERE tenant_id="+t,
        "SELECT count(*) FROM snapshot_v1.customer_strategy_limit WHERE tenant_id="+t+" AND version=1 AND set_by="+o+" AND max_open=1 AND max_day=1 AND valid_until=to_timestamp("+h+") AND valid_until>clock_timestamp()+interval '5 minutes'"
    )
    return "SELECT json_build_array("+",".join("("+q+")" for q in queries)+")::text"
def validate_entitlement_rows_vector(raw):
    if type(raw) is not str or not 0<len(raw)<=128:return False
    try:
        v=json.loads(raw);return type(v) is list and len(v)==4 and all(type(x) is int for x in v) and v==[1,1,1,1]
    except Exception:return False
def verify_actual_entitlement_rows(runtime,binding,entitlement):
    """Read-only witness under caller's current protected scratch/lock only.
    Existing canonical START independently rechecks actual current state.
    """
    need(type(runtime) is str and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}-runtime",runtime) is not None)
    return validate_entitlement_rows_vector(read_only(runtime,business_entitlement_rows_sql(binding,entitlement)))

def load_verified_entitlement(*,work,binding,scratch,expected_sha,expected_public_sha,now,initial=False):
    """Protected same fresh initial operator packet and separate entitlement."""
    work=Path(work);need(work.is_absolute() and work.resolve()==work and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work.name) is not None)
    return verify_business_entitlement(raw=protected_read(work/"continued-entitlement.json",8192),signature=protected_read(work/"continued-entitlement.sig",64),
        public=protected_read(work/"customer-only-public.key",32),expected_sha=expected_sha,expected_public_sha=expected_public_sha,binding=binding,scratch=scratch,
        operation_packet=protected_read(work/"customer-only-packet.json",8192),operation_signature=protected_read(work/"customer-only-packet.sig",64),now=now,initial=initial)
def load_entitlement_from_signed_current_decision(*,work,binding,scratch,session_digest,expected_signer_public_sha,expected_authorizer,expected_permission_until,now):
    """Before actual START: reverify same root-owned actor decision which the
    actual independent owner signer consumed. No previous fixture receipt.
    The owner signer wrote the exact one-shot decision digest before issuing
    its separately verified owner permission; outer host already verifies
    that owner permission and original current scope independently.
    """
    work=Path(work);need(work.is_absolute() and work.resolve()==work and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work.name) is not None)
    raw=protected_read(work/"independent-owner-current-decision.json",16384)
    sig=protected_read(work/"independent-owner-current-decision.sig",64)
    pub=protected_read(work/"independent-owner-current-authorizer-public.key",32)
    marker=protected_read(work/"owner-current-sign-once",64)
    need(marker==digest(raw).encode("ascii") and type(session_digest) is bytes and len(session_digest)==32 and len(pub)==32 and len(sig)==64)
    a=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);b=binding.record()
    need(type(a) is dict and raw==canonical(a) and a["purpose"]=="SMARTON_CURRENT115_PRODUCT_TEST_OWNER_CURRENT_AUTHORIZE_V1")
    need((a["binding_sha"],a["scratch_sha"],a["native_approval_sha"],a["identity_policy_sha"],a["request_key"],a["actor_map"],a["session_commitment_sha"])==
        (binding.digest,sha_scratch(scratch),b["native_approval_sha"],b["product_identity_policy_sha"],b["request_key"],b["actors"],digest(session_digest)))
    need(a["owner_current_only"] is True and all(a[k] is False for k in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized")))
    need(a["approval_public_sha"]==digest(pub) and a["signer_public_sha"]==expected_signer_public_sha and a["independent_authorizer_actor"]==expected_authorizer)
    need(type(a["expires_at"]) is int and a["expires_at"]==expected_permission_until and now<a["expires_at"]<=b["expires_at"] and type(a["owner_cap_micro"]) is int and a["owner_cap_micro"]==50000)
    # Exact original actor decision domain; marker+separately verified owner
    # permission bind this actual consumed decision, not a self-signed file.
    try:Ed25519PublicKey.from_public_bytes(pub).verify(sig,b"SMARTON_CURRENT115_PRODUCT_TEST_OWNER_CURRENT_AUTHORIZATION_SIGNATURE_V1\0"+raw)
    except Exception:raise ValueError("fresh synthetic signed current entitlement HOLD") from None
    entitlement=load_verified_entitlement(work=work,binding=binding,scratch=scratch,expected_sha=a["business_entitlement_sha"],expected_public_sha=a["customer_only_public_sha"],now=now)
    need(entitlement.entitlement_until==a["business_entitlement_until"])
    return entitlement
