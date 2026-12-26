"""Dormant final post-auth A01 comparison metadata, never authority.

Preliminary identity-only instruction and stopped-reviewer scope are NOT a
fresh MFA observation. The comparison below requires an InitialIdentityObservation
and exact prospective app/browser reference, but a caller-supplied object is
NOT actual provenance. The future independent host must obtain the actual
live native reviewer/session, app/browser and same-live retired/current
canonical evidence itself. No issuance, key custody, role, claim, launch,
source/funding approval or actual consent. Operational gate always HOLD.
"""
from dataclasses import dataclass
from ipaddress import IPv4Address
import json,re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_product_test_native_identity import ISSUER,AUDIENCE
from tests.deploy.current115_product_test_live_owner_current_continuation import canonical,digest,hexn,need,pairs
from tests.deploy.current115_product_test_old_public_custody import exact_retired_metadata,require_new_public_disjoint
from tests.deploy.current115_product_test_post_start_a01 import verify_phase1
from tests.deploy.current115_product_test_post_start_a01_identity import FreshPolicyMetadata
from tests.deploy.current115_product_test_reviewer_native import InitialIdentityObservation

PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_FINAL_EVIDENCE_INSTRUCTION_V1"
ACTION="RECORD_ONE_STARTED_A01_SYNTHETIC_PREPARATION_ONLY"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_FINAL_EVIDENCE_INSTRUCTION_SIGNATURE_V1\0"
# Reference is only comparison metadata from a future independently reviewed
# native observer. Do not use this as another preliminary instruction parser.
REF_FIELDS=frozenset((
    "identity_instruction_sha","identity_scope_sha","identity_public_sha","identity_public_spki_sha",
    "binding_sha","scratch_sha","phase1_commitment","retirement_sha","phase1_permit_sha",
    "original_deadline_us","a01_job","generation","tenant","actor_map","reviewer_actor","external_sub",
    "fresh_identity_approval_sha","fresh_native_key_policy_sha","fresh_reviewer_policy_sha","issuer","audience",
    "reviewer_app_id","reviewer_image_id","ui_network_id","reviewer_ip","app_witness_sha","browser_witness_sha",
    "scope_expires_at","observed_at"))
FALSE_FLAGS=("reviewer_consent","product_owner_authenticated","source_authorized","funding_authorized",
    "claim_authorized","launch_authorized","role_activation_authorized","request_resubmission",
    "start_authorized","provider_authorized","receipt_authorized","enrollment_authorized",
    "transport_authorized","execution_authorized")
FIELDS=frozenset((
    "purpose","action","public_sha","public_spki_sha","binding_sha","scratch_sha","phase1_commitment",
    "retirement_sha","phase1_permit_sha","old_public_inventory_sha","original_deadline_us","a01_job",
    "generation","tenant","actor_map","reviewer_actor","external_sub","identity_instruction_sha",
    "identity_scope_sha","identity_public_sha","identity_public_spki_sha","fresh_identity_approval_sha",
    "fresh_native_key_policy_sha","fresh_reviewer_policy_sha","identity_reference_sha","root_intent_sha",
    "recipe_manifest_sha","independent_authorizer_actor","expires_at","fixture_only","metadata_only",*FALSE_FLAGS))

@dataclass(frozen=True,slots=True,repr=False)
class FinalPostAuthMetadata:
    instruction_sha:str
    identity_reference_sha:str
    execution_authorized:bool=False

def operational_gate():
    # Actual independent stopped-scope custody, native reviewer/browser/app
    # observer, same-live retirement/current read and new issuance absent.
    # No supplied InitialIdentityObservation is an actual proof here.
    need(False)

def _identity_reference(reference,initial,*,binding,phase,facts,old,preliminary_public,fresh_policy,now):
    need(type(reference) is dict and set(reference)==REF_FIELDS)
    need(type(fresh_policy) is FreshPolicyMetadata and fresh_policy.execution_authorized is False)
    need(type(initial) is InitialIdentityObservation and type(now) is int)
    b=binding.record();a=b["actors"];r=reference
    need((r["binding_sha"],r["scratch_sha"],r["phase1_commitment"],r["retirement_sha"],r["phase1_permit_sha"],
          r["original_deadline_us"],r["a01_job"],r["tenant"],r["actor_map"])==
         (binding.digest,b["scratch_identity_commitment_sha"],phase.commitment,facts.phase1.retirement_sha,
          old.owner_permission_sha,phase.deadline_us,phase.a01_job,b["tenant"],a))
    need(type(r["generation"]) is int and r["generation"]==0 and type(r["original_deadline_us"]) is int)
    need((r["reviewer_actor"],r["external_sub"],r["fresh_reviewer_policy_sha"])==
         (a["metadata_reviewer_actor"],fresh_policy.external_sub,fresh_policy.commitment)
         and fresh_policy.reviewer_actor==r["reviewer_actor"] and r["external_sub"]!=b["reviewer_external_sub"])
    need(type(r["actor_map"]) is dict and (r["issuer"],r["audience"])==(ISSUER,AUDIENCE))
    need(all(hexn(r[k],64) for k in ("identity_instruction_sha","identity_scope_sha","fresh_identity_approval_sha",
         "fresh_native_key_policy_sha","fresh_reviewer_policy_sha","reviewer_app_id","ui_network_id","app_witness_sha","browser_witness_sha")))
    need(r["identity_instruction_sha"]!=r["identity_scope_sha"] and r["fresh_identity_approval_sha"]!=b["identity_approval_sha"] and r["fresh_native_key_policy_sha"]!=b["native_key_policy_sha"]
         and r["fresh_reviewer_policy_sha"]!=b["product_identity_policy_sha"])
    need(type(r["reviewer_image_id"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",r["reviewer_image_id"]) is not None)
    need(type(r["reviewer_ip"]) is str and str(IPv4Address(r["reviewer_ip"]))==r["reviewer_ip"])
    preliminary_raw_sha,preliminary_spki_sha=require_new_public_disjoint(old,preliminary_public)
    need((r["identity_public_sha"],r["identity_public_spki_sha"])==(preliminary_raw_sha,preliminary_spki_sha))
    # An instance and matching hashes are not independently observed MFA.
    # The actual VERIFIED native state, live app/browser and custody must be
    # measured by the future pinned host, not provided by a caller.
    need((initial.binding_sha,initial.policy_sha)==(r["identity_scope_sha"],fresh_policy.commitment)
         and hexn(initial.session_sha,64) and hexn(initial.nonce_sha,64) and initial.session_sha!=initial.nonce_sha)
    need(type(r["observed_at"]) is type(r["scope_expires_at"]) is type(initial.expires_at) is type(fresh_policy.expires_at) is int
         and 0<=now-r["observed_at"]<=30 and now<initial.expires_at<=r["scope_expires_at"]<=fresh_policy.expires_at
         and fresh_policy.expires_at*1000000<=phase.deadline_us)
    encoded=canonical(dict(reference=r,initial=dict(binding_sha=initial.binding_sha,policy_sha=initial.policy_sha,
        session_sha=initial.session_sha,nonce_sha=initial.nonce_sha,verified_until=initial.expires_at)))
    return digest(encoded)

def verify_final_metadata(*,raw,signature,public,expected_public_sha,expected_instruction_sha,
        binding,old,facts,current_rows,preliminary_public,reference,initial,fresh_policy,
        expected_authorizer,expected_root_intent_sha,expected_recipe_manifest_sha,now):
    """Pure signed metadata comparison, not actual post-auth authorization.

    Old/retired/current rows and native identity reference are comparisons only.
    Actual protected custody, preliminary signature/owned app/browser witness,
    independently measured fresh native MFA, and same-live current read are
    separate missing host adapters. No caller-provided Boolean or reference
    can open the operational gate.
    """
    phase=exact_retired_metadata(old,facts,binding=binding,now=now)
    current=verify_phase1(current_rows,binding=binding,now=now,expected_deadline_us=phase.deadline_us,expected_commitment=phase.commitment)
    need(current==phase)
    identity_ref_sha=_identity_reference(reference,initial,binding=binding,phase=phase,facts=facts,old=old,
        preliminary_public=preliminary_public,fresh_policy=fresh_policy,now=now)
    final_raw_sha,final_spki_sha=require_new_public_disjoint(old,public)
    need(final_raw_sha==expected_public_sha and final_raw_sha!=reference["identity_public_sha"]
         and final_spki_sha!=reference["identity_public_spki_sha"])
    need(type(raw) is bytes and 0<len(raw)<=8192 and digest(raw)==expected_instruction_sha
         and type(signature) is bytes and len(signature)==64)
    need(expected_instruction_sha not in (old.instruction_sha,old.owner_permission_sha,reference["identity_instruction_sha"],reference["identity_scope_sha"]))
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==FIELDS and canonical(v)==raw)
    need((v["purpose"],v["action"],v["public_sha"],v["public_spki_sha"])==(PURPOSE,ACTION,final_raw_sha,final_spki_sha))
    same=("binding_sha","scratch_sha","phase1_commitment","retirement_sha","phase1_permit_sha","original_deadline_us","a01_job",
          "generation","tenant","actor_map","reviewer_actor","external_sub","identity_instruction_sha","identity_scope_sha",
          "identity_public_sha","identity_public_spki_sha","fresh_identity_approval_sha","fresh_native_key_policy_sha","fresh_reviewer_policy_sha")
    need(all(v[k]==reference[k] for k in same) and type(v["generation"]) is int and v["generation"]==0 and type(v["original_deadline_us"]) is int)
    need(v["old_public_inventory_sha"]==digest(canonical(old.fingerprints)) and v["identity_reference_sha"]==identity_ref_sha)
    need(type(expected_authorizer) is str and re.fullmatch(r"synthetic-independent-[A-Za-z0-9_-]{1,64}",expected_authorizer) is not None
         and expected_authorizer not in binding.record()["actors"].values() and v["independent_authorizer_actor"]==expected_authorizer)
    need(hexn(expected_root_intent_sha,64) and hexn(expected_recipe_manifest_sha,64) and
         (v["root_intent_sha"],v["recipe_manifest_sha"])==(expected_root_intent_sha,expected_recipe_manifest_sha)
         and expected_root_intent_sha not in (old.instruction_sha,reference["identity_instruction_sha"],reference["identity_scope_sha"],expected_instruction_sha))
    need(type(v["expires_at"]) is int and now<v["expires_at"]<=min(now+120,initial.expires_at,reference["scope_expires_at"])
         and v["expires_at"]*1000000<=phase.deadline_us)
    need(v["fixture_only"] is True and v["metadata_only"] is True and all(v[k] is False for k in FALSE_FLAGS))
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("post-auth synthetic final metadata HOLD") from None
    return FinalPostAuthMetadata(expected_instruction_sha,identity_ref_sha)
