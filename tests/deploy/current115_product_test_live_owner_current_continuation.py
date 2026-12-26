"""Closed same-process continuation of a NEW native product-test QUEUED request.

No prior customer-only proof is an input. The separate reviewed integrated
host must prove actual current scratch, protected fresh customer session and
independent native reviewer. No grant, provider, receipt or epoch here.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
from ipaddress import IPv4Address,IPv4Network
import json,os,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_owner_current_diagnostic import begin_owner,mark_owner,remember_owner_failure,consume_owner_current_diagnostic,validate_owner_current_diagnostic
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from internal.auth.session import VerifiedIdentity
from tests.deploy.current115_product_test_owner_current_bridge import (
    ProductTestOwnerCurrentPermission,ProductTestCurrentCapsule,START_ROLES,A01_ROLES,
    run_product_test_owner_current,run_product_test_start_only,
)
ROOT=Path(__file__).resolve().parents[2]
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_V1"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_OWNER_CURRENT_SIGNATURE_V1\0"
PANEL_PATH="tests/deploy/current115_product_test_owner_current_panel.py"
# Source-only. A future independent review must pin exact integrated host,
# panel and this continuation recipe. Do not copy actual old customer-only
# activation pins or derive authority from its retired receipt.
REVIEWED_CONTINUATION_PINS=(
    ("tests/deploy/current115_product_test_owner_current_panel.py","c113515ccc1e93cfde1d999242a624987bf06a12"),
    ("tests/deploy/current115_product_test_continued_host.py","9373ec6e85bfb895444ab4a9e8a656176b2aae29"),
    ("tests/deploy/current115_product_test_owner_current_bridge.py","067265cf8d4700a569fad3406c4e9ca772b07e90"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("tests/deploy/current115_product_test_owner_current_diagnostic.py","faf754f695f07d7d441f554a3d799d0c6db48b7e"),
    ("tests/deploy/current115_product_test_continued_diagnostic.py","e6bc3d2abf4a64c574919a2d728b5f44ee703cfe"),
    ("tests/deploy/current115_product_test_phase1_handoff.py","54c4eea582f7c8a3c5da72a6de5a4b26bdc1dced"),
)
FIELDS=frozenset(("purpose","binding_sha","scratch_sha","native_approval_sha",
    "identity_policy_sha","request_key","session_commitment_sha",
    "owner_actor","operator_actor","independent_authorizer_actor","public_sha",
    "expires_at","owner_cap_micro","client_policy","start_roles","a01_roles","owner_current_only",
    "provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
def need(ok):
    if ok is not True:raise ValueError("fresh product-test current continuation HOLD")
def digest(v):return sha256(v).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def pairs(values):
    result={}
    for key,value in values:
        need(key not in result);result[key]=value
    return result
def hexn(value,n):
    return type(value) is str and len(value)==n and all(x in "0123456789abcdef" for x in value)
def role_sets(v):
    return v["start_roles"]==sorted(START_ROLES) and v["a01_roles"]==sorted(A01_ROLES)

def verify_owner_current_permission(*,raw,expected_sha,signature,public,expected_public_sha,
        binding,scratch,session_digest,expected_authorizer,expected_client_policy,now):
    """Verify separate protected scope; not evidence of actual current or activation.

    Trusted actual host independently checks binding, session, key provenance
    and approval; these pure checks cannot turn client-shaped data into authority.
    """
    need(type(binding) is ProductTestCanonicalBinding and type(scratch) is dict)
    need(type(session_digest) is bytes and len(session_digest)==32)
    need(type(raw) is bytes and 0<len(raw)<=16384 and hexn(expected_sha,64) and digest(raw)==expected_sha)
    need(type(public) is bytes and len(public)==32 and type(signature) is bytes and len(signature)==64 and hexn(expected_public_sha,64) and digest(public)==expected_public_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    need(type(v) is dict and set(v)==FIELDS and canonical(v)==raw)
    b=binding.record();actors=b["actors"]
    scratch_sha=digest(canonical(scratch)[:-1])
    need(v["purpose"]==PURPOSE and v["owner_current_only"] is True)
    need(all(v[k] is False for k in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized")))
    need((v["binding_sha"],v["scratch_sha"],v["native_approval_sha"],v["identity_policy_sha"],v["request_key"])==
        (binding.digest,b["scratch_identity_commitment_sha"],b["native_approval_sha"],b["product_identity_policy_sha"],b["request_key"]))
    need(scratch_sha==b["scratch_identity_commitment_sha"] and scratch.get("approval_mount_sha")==b["native_approval_sha"])
    need(v["session_commitment_sha"]==digest(session_digest) and v["public_sha"]==expected_public_sha)
    need(v["owner_actor"]==actors["owner_actor"] and v["operator_actor"]==actors["operator_actor"])
    auth=v["independent_authorizer_actor"]
    need(type(auth) is str and 1<=len(auth)<=96 and auth==expected_authorizer and auth not in actors.values() and all(c.isascii() and (c.isalnum() or c in "_-") for c in auth))
    need(type(expected_client_policy) is dict and v["client_policy"]==expected_client_policy)
    cp=expected_client_policy
    need(set(cp)=={"start_client_ip","a01_client_ip","server_ca_sha","start_client_ca_sha","a01_client_ca_sha"})
    net=IPv4Network(b["business_cidr"],strict=True)
    addresses=[IPv4Address(cp[k]) for k in ("start_client_ip","a01_client_ip")]
    unavailable={IPv4Address(scratch[k]) for k in ("db_ip","customer_business_ip","reviewer_business_ip")}
    need(all(x in net and x not in unavailable|{net.network_address,net.broadcast_address} for x in addresses) and len(set(addresses))==2)
    ca=[cp[k] for k in ("server_ca_sha","start_client_ca_sha","a01_client_ca_sha")]
    need(all(hexn(x,64) for x in ca) and len(set(ca))==3)
    need(type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=b["expires_at"])
    need(type(v["owner_cap_micro"]) is int and v["owner_cap_micro"]==50000 and role_sets(v))
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("fresh product-test current continuation HOLD") from None
    return ProductTestOwnerCurrentPermission(expected_sha,binding.digest,b["request_key"],
        actors["owner_actor"],actors["operator_actor"],v["expires_at"],v["owner_cap_micro"],False)

def verify_owner_current_permission_fds(*,approval_fd,signature_fd,public_fd,**expected):
    return verify_owner_current_permission(raw=_read_fd(approval_fd,16384),
        signature=_read_fd(signature_fd,64),public=_read_fd(public_fd,32),**expected)

def reviewed_panel_type():
    # Check exact source and independent release authorization before imports,
    # not a dynamic caller-selected module or duck-typed authority.
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
         and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_CONTINUATION_PINS))
    need(PANEL_PATH in {path for path,_ in REVIEWED_CONTINUATION_PINS})
    for path,want in REVIEWED_CONTINUATION_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink())
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    from tests.deploy.current115_product_test_owner_current_panel import ProductTestOwnerCurrentPanel
    return ProductTestOwnerCurrentPanel

def _continue_new_product_test_queued(*,panel,binding,scratch,actual_session_digest,permission,check,prepared_code,phase1_only,fixture_profile="strict40"):
    """Call only in the SAME live new scratch supervisor after browser QUEUED.

    No callback registry, no persisted capsule or old fixture replay. The
    reviewed panel verifies true actual PG/session/current identity and
    enrollments; permission is independently consumed by the canonical bridge.
    The outer integrated host must retire the exact scratch even on error.
    """
    need(type(fixture_profile) is str and fixture_profile in ("strict40","strict39") and (fixture_profile=="strict40" or phase1_only is True))
    begin_owner();mark_owner("owner_continue_gate")
    expires=permission.expires_at if type(permission) is ProductTestOwnerCurrentPermission else None
    try:
        panel_type=reviewed_panel_type();mark_owner("owner_continue_binding")
        need(type(panel) is panel_type and type(binding) is ProductTestCanonicalBinding and type(permission) is ProductTestOwnerCurrentPermission)
        need(type(actual_session_digest) is bytes and len(actual_session_digest)==32)
        need(type(scratch) is dict and digest(canonical(scratch)[:-1])==binding.record()["scratch_identity_commitment_sha"])
    except BaseException as exc:
        remember_owner_failure(exc,expires);raise
    try:
        mark_owner("owner_continue_live_scope")
        need(panel.verify_live_product_test_continuation_context(binding,scratch,actual_session_digest) is True)
        mark_owner("owner_continue_queued")
        need(panel.verify_fresh_product_test_queued_binding()==binding)
        mark_owner("owner_continue_customer_session")
        need(panel.verify_fresh_product_test_customer_session_digest(binding.record()["request_key"])==actual_session_digest)
        mark_owner("owner_continue_permission")
        need(panel.verify_product_test_owner_current_permission()==permission)
        mark_owner("owner_continue_expiry")
        need(time.time()<permission.expires_at<=binding.record()["expires_at"] and permission.execution_authorized is False)
        mark_owner("owner_continue_reviewer")
        identity=panel.verify_fresh_product_test_reviewer_identity_before_claim(binding)
        need(type(identity) is VerifiedIdentity and (identity.tenant,identity.subject,identity.mfa)==
            (binding.record()["tenant"],binding.record()["actors"]["metadata_reviewer_actor"],True))
        mark_owner("owner_continue_bridge")
        if phase1_only is True:
            run_product_test_start_only(panel,binding,permission,check,prepared_code=prepared_code,fixture_profile=fixture_profile)
            return None
        need(phase1_only is False)
        capsule=run_product_test_owner_current(panel,binding,permission,check,prepared_code=prepared_code)
        mark_owner("owner_continue_capsule")
        need(type(capsule) is ProductTestCurrentCapsule and capsule.execution_authorized is False)
        # Continue independently reviewed scope while original lease valid,
        # within same transaction owner of role clients. No receipt/allocation.
        mark_owner("owner_continue_current")
        need(panel.verify_original_product_test_current_capsule(binding,capsule) is True)
        return capsule
    except BaseException as exc:
        remember_owner_failure(exc,expires)
        # Failure must not leave a temporary role. Success's original current
        # capsule remains live only until outer host finally retires it.
        try:panel.retire_product_test_owner_current_roles()
        finally:need(panel.verify_product_test_owner_current_retirement() is True)
        raise


def continue_new_product_test_queued(*,panel,binding,scratch,actual_session_digest,permission,check,prepared_code=None):
    return _continue_new_product_test_queued(panel=panel,binding=binding,scratch=scratch,actual_session_digest=actual_session_digest,permission=permission,check=check,prepared_code=prepared_code,phase1_only=False)

def continue_new_product_test_start_only(*,panel,binding,scratch,actual_session_digest,permission,check,prepared_code,fixture_profile="strict40"):
    from tests.deploy.current115_product_test_phase1_handoff import gate
    gate()
    need(_continue_new_product_test_queued(panel=panel,binding=binding,scratch=scratch,actual_session_digest=actual_session_digest,permission=permission,check=check,prepared_code=prepared_code,phase1_only=True,fixture_profile=fixture_profile) is None)
