"""Dormant distinct post-START synthetic root instruction / fresh identity policy.

Historical binding is provenance only. Fresh approval is separately parsed at
current time. No old credential, native token, nonce redemption, role, decision
consumption or issuance. A future protected host must resolve actual independent
instruction key, identity issuer/app/browser, phase1 current read and retirement.
Metadata match is not owner authentication, reviewer consent, or execution.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,parse_approval,ISSUER,AUDIENCE,CUSTOMER_AUDIENCE
from tests.deploy.current115_product_test_live_owner_current_continuation import need,canonical,pairs,hexn
from tests.deploy.current115_product_test_post_start_a01 import verify_phase1,PhaseOne,PHASE2_ROLES

PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_STARTED_A01_ROOT_INSTRUCTION_V1"
ACTION="APPROVE_ONE_STARTED_A01_SYNTHETIC"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_STARTED_A01_ROOT_INSTRUCTION_SIGNATURE_V1\0"
IDENTITY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_STARTED_A01_FRESH_REVIEWER_POLICY_V1"
FIELDS=frozenset(("purpose","action","binding_sha","scratch_sha","phase1_commitment","a01_job","generation","original_deadline_us",
 "actor_map","fresh_identity_approval_sha","fresh_reviewer_policy_sha","retired_phase1_permit_sha","independent_authorizer_actor",
 "public_sha","expires_at","owner_cap_micro","roles","fixture_only","product_owner_authenticated","reviewer_consent",
 "start_authorized","request_resubmission","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
REVIEWED_PHASE2_IDENTITY_PINS=()
def h(raw):return sha256(raw).hexdigest()
@dataclass(frozen=True,slots=True,repr=False)
class FreshPolicyMetadata:
    commitment:str
    reviewer_actor:str
    external_sub:str
    expires_at:int
    execution_authorized:bool=False
@dataclass(frozen=True,slots=True,repr=False)
class RootInstructionMetadata:
    commitment:str
    policy:FreshPolicyMetadata
    phase1_commitment:str
    execution_authorized:bool=False

def fresh_policy(*,binding,phase1,old_identity,new_identity_raw,expected_new_identity_sha,keys,old_public_spki,now):
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and phase1.execution_authorized is False and phase1.binding_sha==binding.digest)
    need(type(old_identity) is NativePrecursorApproval and old_identity.digest==binding.record()["identity_approval_sha"] and type(now) is int)
    new=parse_approval(new_identity_raw,expected_sha=expected_new_identity_sha,now=now)
    b=binding.record();old=old_identity.record();v=new.record()
    need(new.digest!=old_identity.digest and (v["tenant"],v["actors"])==(b["tenant"],b["actors"]))
    # Fresh synthetic realm identity and protected issuer policy, never a
    # re-signed expired native login. Actual issuer/app provenance is a
    # separate missing host adapter: these fields alone prove no live identity.
    need(v["identity_db_cluster"]!=old["identity_db_cluster"] and v["issuer_cert_sha"]!=old["issuer_cert_sha"] and v["issuer_ca_sha"]!=old["issuer_ca_sha"] and v["realm_sha"]!=old["realm_sha"])
    need(v["customer_external_sub"]!=old["customer_external_sub"] and v["reviewer_external_sub"]!=old["reviewer_external_sub"])
    need(type(keys) is dict and 1<=len(keys)<=4 and all(type(k) is str and 0<len(k)<=128 and k.isascii() and all(c.isalnum() or c in "_-" for c in k) and isinstance(p,RSAPublicKey) and p.key_size>=2048 for k,p in keys.items()))
    public={k:h(p.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)) for k,p in keys.items()}
    need(type(old_public_spki) is dict and 1<=len(old_public_spki)<=4 and all(type(k) is str and hexn(d,64) for k,d in old_public_spki.items()))
    old_dual=dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1",approval_sha=old_identity.digest,
                  issuer=ISSUER,audiences=[CUSTOMER_AUDIENCE,AUDIENCE],subjects=[old["customer_external_sub"],old["reviewer_external_sub"]],public=old_public_spki)
    need(h(canonical(old_dual))==b["native_key_policy_sha"] and not set(public.values())&set(old_public_spki.values()))
    expiry=v["expires_at"]
    need(now<expiry<=now+120 and expiry*1000000<=phase1.deadline_us)
    policy=dict(purpose=IDENTITY_PURPOSE,binding_sha=binding.digest,phase1_commitment=phase1.commitment,
        original_deadline_us=phase1.deadline_us,a01_job=phase1.a01_job,generation=0,approval_sha=new.digest,issuer=ISSUER,audience=AUDIENCE,
        tenant=b["tenant"],reviewer_actor=b["actors"]["metadata_reviewer_actor"],external_sub=v["reviewer_external_sub"],public=public,expires_at=expiry,
        identity_only=True,consent=False)
    return FreshPolicyMetadata(h(canonical(policy)),policy["reviewer_actor"],policy["external_sub"],expiry)

def verify_instruction(*,raw,signature,public,expected_public_sha,retired_root_public_sha,expected_instruction_sha,
        binding,phase1,current_rows,old_identity,new_identity_raw,expected_new_identity_sha,keys,old_public_spki,
        retired_phase1_permit_sha,expected_authorizer,now):
    """Verify signed metadata and mandatory exact current phase1 commitment.
    The future protected host must supply the actual historical phase1 witness
    and current read, fresh native issuer and root key provenance. No caller
    supplied retirement/unused booleans and no claim of actual retirement.
    """
    need(type(phase1) is PhaseOne and phase1.execution_authorized is False and hexn(phase1.commitment,64))
    current=verify_phase1(current_rows,binding=binding,now=now,expected_deadline_us=phase1.deadline_us,expected_commitment=phase1.commitment)
    need(current==phase1)
    policy=fresh_policy(binding=binding,phase1=phase1,old_identity=old_identity,new_identity_raw=new_identity_raw,expected_new_identity_sha=expected_new_identity_sha,keys=keys,old_public_spki=old_public_spki,now=now)
    need(type(raw) is bytes and 0<len(raw)<=8192 and h(raw)==expected_instruction_sha and type(public) is bytes and len(public)==32 and h(public)==expected_public_sha and type(signature) is bytes and len(signature)==64)
    need(hexn(retired_root_public_sha,64) and retired_root_public_sha!=expected_public_sha and hexn(retired_phase1_permit_sha,64) and retired_phase1_permit_sha!=expected_instruction_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);b=binding.record();a=b["actors"]
    need(type(v) is dict and set(v)==FIELDS and canonical(v)==raw and (v["purpose"],v["action"])==(PURPOSE,ACTION))
    need((v["binding_sha"],v["scratch_sha"],v["phase1_commitment"],v["a01_job"],v["original_deadline_us"],v["actor_map"])==(binding.digest,b["scratch_identity_commitment_sha"],phase1.commitment,phase1.a01_job,phase1.deadline_us,a))
    need(type(v["generation"]) is int and v["generation"]==0 and type(v["original_deadline_us"]) is int)
    need((v["fresh_identity_approval_sha"],v["fresh_reviewer_policy_sha"],v["retired_phase1_permit_sha"],v["public_sha"])==(expected_new_identity_sha,policy.commitment,retired_phase1_permit_sha,expected_public_sha))
    need(type(expected_authorizer) is str and bool(expected_authorizer) and expected_authorizer not in a.values() and v["independent_authorizer_actor"]==expected_authorizer)
    need(type(v["expires_at"]) is int and now<v["expires_at"]<=policy.expires_at and type(v["owner_cap_micro"]) is int and v["owner_cap_micro"]==50000 and v["roles"]==sorted(PHASE2_ROLES))
    need(v["fixture_only"] is True and all(v[x] is False for x in ("product_owner_authenticated","reviewer_consent","start_authorized","request_resubmission","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized")))
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("phase2 fresh root instruction HOLD") from None
    return RootInstructionMetadata(expected_instruction_sha,policy,phase1.commitment)

def operational_gate():
    # Protected current reviewer native identity adapter, actual independent
    # root instruction custody, retirement and one-shot consumption missing.
    need(False)
