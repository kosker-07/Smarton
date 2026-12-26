"""Independent explicit synthetic authorizer; no supervisor self-approval.

A separately approved root operator policy must explicitly APPROVE this
one fresh isolated fixture scope, signed with a pinned policy key. The
authorizer process has its own ephemeral key, re-observes the actual live
customer and reviewer independently under the actual canonical request
row lock, then emits exactly one signed actor decision. No product/real
customer authority, role activation, receipt, epoch or provider.
"""
from hashlib import sha1
from pathlib import Path
import json,os,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_continued_diagnostic import begin,mark,child_failure
from tests.deploy.current115_product_test_owner_current_signer import (
 AUTH_DOMAIN,AUTH_PURPOSE,IndependentAuthorization,_validate_actor_decision_scope,verify_actor_authorization,
 _actual_queued,_reconstruct,_write_once,canonical,digest,hexn,need,parse
)
from tests.deploy.current115_product_test_owner_current_lock import locked_original_request
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_AUTHORIZER_PINS=(
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","122916808a5e6d673e35bfbd80952b92b8e7e2e9"),
    ("tests/deploy/current115_product_test_owner_current_signer.py","fcb0612ef96c0ff052d85b9269bc10e921c0e7d9"),
    ("tests/deploy/current115_product_test_owner_current_lock.py","2d69f523e7877de5c6a647ba5d754173b1c02235"),
    ("tests/deploy/current115_product_test_live_owner_current_continuation.py","1530b430aebca27ad3f39d77cdedf7eedefd5abf"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("tests/deploy/current115_product_test_continued_session_witness.py","a3be074f0eedd1950575d8a999750388e160cfd0"),
    ("tests/deploy/current115_product_test_reviewer_native.py","fd33527f87cc88ee961146f8095a233d235db168"),
    ("tests/deploy/current115_product_test_reviewer_initial_browser_child.py","055d329b5335d73c15a5ad5230cf9718244780b9"),
    ("tests/deploy/current115_product_test_continued_diagnostic.py","e6bc3d2abf4a64c574919a2d728b5f44ee703cfe"),
)
POLICY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_EXPLICIT_AUTHORIZE_POLICY_V1"
POLICY_DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_EXPLICIT_AUTHORIZE_POLICY_SIGNATURE_V1\0"
APPROVE="APPROVE_ONE_FRESH_SYNTHETIC_OWNER_CURRENT"
FIELDS=frozenset(("purpose","action","binding_sha","native_request_sha","scratch_sha","identity_policy_sha","actor_map","independent_authorizer_actor",
 "approval_public_sha","signer_public_sha","business_entitlement_sha","business_entitlement_until","relay_image_id","client_policy","start_roles","a01_roles","owner_cap_micro","expires_at",
 "fixture_only","owner_current_only","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
      and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_AUTHORIZER_PINS))
    for path,want in REVIEWED_AUTHORIZER_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def verify_external_policy(*,raw,expected_sha,signature,public,expected_public_sha,candidate,binding,now):
    """Pure exact explicit separately signed policy, not a synthesized approval."""
    need(type(candidate) is IndependentAuthorization)
    v=parse(raw,expected_sha,FIELDS);a=candidate.record();b=binding.record()
    need(v["purpose"]==POLICY_PURPOSE and v["action"]==APPROVE and v["fixture_only"] is True and v["owner_current_only"] is True)
    need(all(v[k] is False for k in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized")))
    same=("binding_sha","scratch_sha","identity_policy_sha","actor_map","independent_authorizer_actor","approval_public_sha","signer_public_sha","business_entitlement_sha","business_entitlement_until","relay_image_id","client_policy","start_roles","a01_roles","owner_cap_micro")
    need(all(v[k]==a[k] for k in same) and v["native_request_sha"]==b["native_request_sha"])
    need(type(v["expires_at"]) is int and type(now) is int and now<a["expires_at"]<=v["expires_at"]<=b["expires_at"])
    need(type(public) is bytes and len(public)==32 and type(signature) is bytes and len(signature)==64 and digest(public)==expected_public_sha)
    need(expected_public_sha not in (a["approval_public_sha"],a["signer_public_sha"],a["customer_only_public_sha"]))
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,POLICY_DOMAIN+raw)
    except Exception:raise ValueError("explicit synthetic authorizer policy HOLD") from None
    return v
def authorize_actual(*,work,candidate_fd,expected_candidate_sha,policy_fd,policy_signature_fd,policy_public_fd,expected_policy_sha,
        authorizer_private_fd,authorizer_public_fd,expected_authorizer_public_sha,expected_signer_public_sha,customer_public_fd,customer_session_fd):
    """Separate actual process entry; no caller-provided authority proof."""
    mark("input")
    gate();work=Path(work);raw=_read_fd(candidate_fd,16384);session=_read_fd(customer_session_fd,32);customer_public=_read_fd(customer_public_fd,32)
    need(len(session)==len(customer_public)==32)
    binding,scratch,identity=_reconstruct(work,raw,session)
    mark("scope_decision")
    candidate=_validate_actor_decision_scope(raw=raw,expected_sha=expected_candidate_sha,expected_public_sha=expected_authorizer_public_sha,
        expected_signer_public_sha=expected_signer_public_sha,binding=binding,scratch=scratch,session_digest=session,now=int(time.time()))
    mark("scope_external_policy")
    policy_raw=_read_fd(policy_fd,16384);policy_sig=_read_fd(policy_signature_fd,64);policy_pub=_read_fd(policy_public_fd,32)
    from tests.deploy.current115_product_test_continued_permit_issuer import read_prepared_key_policy
    mark("scope_key_policy")
    instruction,kp=read_prepared_key_policy(allow_issued=True)
    need(expected_authorizer_public_sha==kp["authorizer_public_sha"] and expected_signer_public_sha==kp["signer_public_sha"] and digest(policy_pub)==kp["policy_public_sha"])
    mark("scope_external_policy")
    approved=verify_external_policy(raw=policy_raw,expected_sha=expected_policy_sha,signature=policy_sig,public=policy_pub,expected_public_sha=kp["policy_public_sha"],
        candidate=candidate,binding=binding,now=int(time.time()))
    runtime=work.name+"-runtime"
    with locked_original_request(runtime,binding,scratch) as still_locked:
        need(_actual_queued(work,candidate,binding,scratch,identity,session,customer_public)==runtime)
        need(still_locked() and int(time.time())<candidate.record()["expires_at"]<=approved["expires_at"])
        # Actual one-shot decision; sign ONLY after actual locked evidence.
        mark("authorizer_once")
        _write_once(work/"independent-owner-current-authorize-once",candidate.sha.encode("ascii"))
        mark("authorizer_key")
        key=Ed25519PrivateKey.from_private_bytes(_read_fd(authorizer_private_fd,32));pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        need(pub==_read_fd(authorizer_public_fd,32) and digest(pub)==expected_authorizer_public_sha)
        sig=key.sign(AUTH_DOMAIN+raw)
        mark("authorizer_verify")
        verified=verify_actor_authorization(raw=raw,expected_sha=candidate.sha,signature=sig,public=pub,expected_public_sha=expected_authorizer_public_sha,
            expected_signer_public_sha=expected_signer_public_sha,binding=binding,scratch=scratch,session_digest=session,now=int(time.time()))
        need(still_locked())
        mark("authorizer_publish")
        _write_once(work/"independent-owner-current-decision.json",verified.raw)
        _write_once(work/"independent-owner-current-decision.sig",sig)
        _write_once(work/"independent-owner-current-authorizer-public.key",pub)
        return verified.sha
if __name__=="__main__":
    import argparse,sys
    begin()
    try:
        mark("gate");gate();p=argparse.ArgumentParser();p.add_argument("--work",type=Path,required=True)
        for k in ("candidate_fd","policy_fd","policy_signature_fd","policy_public_fd","authorizer_private_fd","authorizer_public_fd","customer_public_fd","customer_session_fd"):p.add_argument("--"+k.replace("_","-"),type=int,required=True)
        for k in ("expected_candidate_sha","expected_policy_sha","expected_authorizer_public_sha","expected_signer_public_sha"):p.add_argument("--"+k.replace("_","-"),required=True)
        print(authorize_actual(**vars(p.parse_args())),flush=True)
    except Exception as exc:
        child_failure("authorizer",exc);raise SystemExit(78)
