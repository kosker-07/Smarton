"""Distinct initial synthetic business-entitlement horizon for NEW continued test.
Short actual native/reviewer/owner operation scope remains unchanged.
No real customer, old grant extension, START/claim/provider/production authority.
"""
from dataclasses import dataclass
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import json,re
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
