"""Dormant independent preliminary identity-only read provenance interface.

This does not issue or sign anything. Actual reviewed sources must supply
the typed, same-live retired-context observer and fresh owned-issuer/stopped
reviewer observers; their exact import sites are deliberately fixed, not
caller callbacks. The independent launcher owns two fixed protected intent
FDs; a descriptor or supplied digest alone is not authority. No actual
operation can proceed while the observation gate is hard HOLD.
"""
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
import json,os,re,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_metadata_review_scope import _read_fd
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval
from tests.deploy.current115_product_test_live_owner_current_continuation import need,digest,canonical,hexn
from tests.deploy.current115_product_test_native_scratch import protected_read
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation,exact_retired_metadata
from tests.deploy.current115_product_test_post_start_a01_identity import FreshPolicyMetadata,fresh_policy
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as child

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_PRELIMINARY_PROVENANCE_PINS=()
# Exact dependency set for a future independently reviewed fixed fixture.
# Outer distinct launcher pins this module (no self/reciprocal pin here).
# Host recipe pins the container profile blob externally. The installed
# profile's own non-self pin list remains separate; never embed self hash.
STRICT40_CONTAINER_PACKAGE_SOURCES=frozenset((
    "deploy/smarton/customer-current115-product-test-phase2-reviewer-native/Strict40.Dockerfile",
    "tests/deploy/current115_product_test_phase2_strict40_container_profile.py",
    "tests/deploy/current115_product_test_phase2_strict40_reviewer_app_variant.py",
    "tests/deploy/current115_product_test_phase2_strict40_reviewer_native_variant.py"))
RECIPE_SOURCES=frozenset((
    "internal/runtime/current115_metadata_review_scope.py",
    "internal/runtime/current115_product_test_canonical_binding.py",
    "internal/runtime/current115_product_test_native_identity.py",
    "tests/deploy/current115_product_test_live_owner_current_continuation.py",
    "tests/deploy/current115_product_test_native_scratch.py",
    "tests/deploy/current115_product_test_old_public_custody.py",
    "tests/deploy/current115_product_test_post_start_a01.py",
    "tests/deploy/current115_product_test_post_start_a01_identity.py",
    "tests/deploy/current115_product_test_post_start_a01_identity_custody.py",
    "tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py",
    "tests/deploy/current115_product_test_post_start_a01_native_observer.py",
    "tests/deploy/current115_product_test_phase2_strict40_native_observation.py",
    "tests/deploy/current115_product_test_post_start_a01_native_host.py",
    "tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py"))|STRICT40_CONTAINER_PACKAGE_SOURCES
PREPARE_MARKER_NAME="phase2-identity-only-prepare-attempt-once"

@dataclass(frozen=True,slots=True,repr=False)
class BeforeInstructionObservation:
    intent:custody.IntentMetadata
    phase1:PhaseOne
    issuer:"NativeIssuerObservation"
    fresh_policy:FreshPolicyMetadata
    scope_reference:bytes
    scope_commitment_sha:str
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class StoppedScopeObservation:
    current:BeforeInstructionObservation
    stopped:"StoppedReviewerObservation"
    identity_instruction_sha:str
    identity_public_sha:str
    unsigned_scope:bytes
    unsigned_scope_sha:str
    execution_authorized:bool=False

def observation_gate():
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent","child"))
    _reviewed_recipe_manifest()
    need(False)

def recipe_pin_sha(pins):
    """Pure recipe metadata only; actual source pins still need readback."""
    need(type(pins) is tuple and len(pins)==len(RECIPE_SOURCES)
         and all(type(x) is tuple and len(x)==2 and type(x[0]) is str and hexn(x[1],40) for x in pins))
    need({p for p,_ in pins}==RECIPE_SOURCES)
    return digest(canonical(sorted([list(x) for x in pins])))

def _reviewed_recipe_manifest():
    pins=REVIEWED_PRELIMINARY_PROVENANCE_PINS
    result=recipe_pin_sha(pins)
    for path,want in pins:
        f=ROOT/path;need(f.is_file() and not f.is_symlink());raw=f.read_bytes()
        need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    return result

def read_reviewed_intent_fds(intent_fd,intent_pin_fd):
    """Fixed future launcher-owned root0400 stable descriptors only.

    Independent exact launcher/source provenance is required in addition to
    root ownership. Recipe is derived from the exact source set, never from
    caller expected-recipe input. No authority returned.
    """
    observation_gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent","child"),intent_fds=(intent_fd,intent_pin_fd))
    need(type(intent_fd) is int and type(intent_pin_fd) is int and intent_fd>=3 and intent_pin_fd>=3 and intent_fd!=intent_pin_fd)
    recipe=_reviewed_recipe_manifest()
    pin=_read_fd(intent_pin_fd,65);need(re.fullmatch(rb"[a-f0-9]{64}\n",pin) is not None)
    return custody.validate_intent(_read_fd(intent_fd,8192),expected_intent_sha=pin[:-1].decode("ascii"),expected_recipe_sha=recipe,now=int(time.time()))

def _exact_pairs(values,maximum=4):
    need(type(values) is tuple and 1<=len(values)<=maximum and all(type(x) is tuple and len(x)==2 and type(x[0]) is str and type(x[1]) is str for x in values))
    need(len({k for k,_ in values})==len(values) and tuple(sorted(values))==values)
    return dict(values)

def observe_before_instruction(*,s,binding,scratch,runtime,retired,native,intent_fd,intent_pin_fd):
    """Future actual read-only provenance; no instruction or key created.

    Exact release and native observer APIs re-read actual resources and
    canonical history. Their typed results are not accepted as user input.
    The same retired/current scope must still exist after issuer observation.
    """
    observation_gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent",))
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import RetiredIdentityOnlyContext,verify_retired_identity_only_current
    from tests.deploy.current115_product_test_post_start_a01_native_observer import NativeIssuerObservation
    from tests.deploy.current115_product_test_phase2_strict40_native_observation import observe_preliminary_issuer
    need(type(binding) is ProductTestCanonicalBinding and type(retired) is RetiredIdentityOnlyContext and retired.execution_authorized is False
         and type(retired.old_public) is OldPublicCustodyObservation and type(retired.old_identity) is NativePrecursorApproval)
    intent=read_reviewed_intent_fds(intent_fd,intent_pin_fd)
    phase=verify_retired_identity_only_current(s,binding,scratch,runtime,retired)
    need(type(phase) is PhaseOne and phase==retired.phase1.phase1 and phase.execution_authorized is False
         and exact_retired_metadata(retired.old_public,retired.facts,binding=binding,now=int(time.time()))==phase)
    observed=observe_preliminary_issuer(native)
    need(type(observed) is NativeIssuerObservation and observed.execution_authorized is False and type(observed.approval) is NativePrecursorApproval)
    encoded_keys=_exact_pairs(observed.public_keys)
    keys=child._keys(canonical(encoded_keys))
    public=child._public(keys)
    need(public==_exact_pairs(observed.public_spki) and child.native_key_policy(observed.approval,keys)==observed.native_key_policy_sha
         and hexn(observed.operator_policy_sha,64))
    old_spki=_exact_pairs(retired.facts.old_key_fingerprints)
    now=int(time.time())
    policy=fresh_policy(binding=binding,phase1=phase,old_identity=retired.old_identity,new_identity_raw=observed.approval.raw,
        expected_new_identity_sha=observed.approval.digest,keys=keys,old_public_spki=old_spki,now=now)
    need(type(policy) is FreshPolicyMetadata and policy.execution_authorized is False and now<policy.expires_at==observed.expires_at)
    b=binding.record()
    common=dict(binding_sha=binding.digest,scratch_sha=b["scratch_identity_commitment_sha"],phase1_commitment=phase.commitment,
        retirement_sha=retired.phase1.retirement_sha,phase1_permit_sha=retired.phase1.phase1_permit_sha,original_deadline_us=phase.deadline_us,
        a01_job=phase.a01_job,generation=0,tenant=b["tenant"],actor_map=b["actors"],reviewer_actor=policy.reviewer_actor,external_sub=policy.external_sub,
        fresh_identity_approval_sha=observed.approval.digest,fresh_native_key_policy_sha=observed.native_key_policy_sha,
        fresh_reviewer_policy_sha=policy.commitment,issuer=child.ISSUER,audience=child.AUDIENCE)
    need(set(common)==set(custody.SCOPE_REFERENCE_FIELDS) and custody.OPERATOR not in b["actors"].values())
    after=verify_retired_identity_only_current(s,binding,scratch,runtime,retired)
    need(after==phase and after.execution_authorized is False and int(time.time())<min(policy.expires_at,intent.expires_at))
    return BeforeInstructionObservation(intent,after,observed,policy,canonical(common),custody.scope_reference_sha(common))

def _read_issued_instruction(s,before,old):
    """Future read of exact issuer-owned public artifacts; no private bytes.

    A protected published inventory and verified signature do not prove
    actual issuer process origin by themselves. Exact independent custodian
    and measured-state route must remain part of the reviewed fixture.
    """
    observation_gate()
    p=custody.CUSTODY;a=p.lstat()
    need(p.resolve()==p and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    names=frozenset(os.listdir(p));need(names==custody.INSTRUCTION_ISSUED)
    work=s.work;w=work.lstat()
    need(work.is_absolute() and work.resolve()==work and work.name==s.prefix and stat.S_ISDIR(w.st_mode) and (w.st_uid,w.st_gid,stat.S_IMODE(w.st_mode))==(0,0,0o700))
    intent_raw=protected_read(p/"intent.json",8192)
    need(custody.validate_intent(intent_raw,expected_intent_sha=before.intent.intent_sha,expected_recipe_sha=before.intent.recipe_sha,now=int(time.time()))==before.intent)
    public=protected_read(p/"identity-public.key",32);raw=protected_read(p/"identity-instruction.json",8192);sig=protected_read(p/"identity-instruction.sig",64)
    seen=custody.validate_inventory(names=names,intent=before.intent,prepare_marker=protected_read(work/PREPARE_MARKER_NAME,8192),
        key_policy_raw=protected_read(p/"key-policy.json",8192),key_pin=protected_read(p/"policy-key.pin",65),
        public=public,old=old,expected_scope_sha=before.scope_commitment_sha,now=int(time.time()),
        instruction_raw=raw,instruction_signature=sig,instruction_marker=protected_read(p/"instruction-attempt-once",8192))
    need(type(seen) is custody.InventoryMetadata and seen.stage=="INSTRUCTION_ISSUED" and seen.execution_authorized is False)
    need(seen.instruction_sha==digest(raw) and seen.public_sha==digest(public) and seen.instruction_signature_sha==digest(sig))
    try:Ed25519PublicKey.from_public_bytes(public).verify(sig,child.INSTRUCTION_DOMAIN+raw)
    except Exception:raise ValueError("preliminary public instruction HOLD") from None
    need(frozenset(os.listdir(p))==names)
    return seen,raw

def observe_stopped_before_scope(*,s,binding,scratch,runtime,retired,native,dir,state,intent_fd,intent_pin_fd):
    """Future exact stopped-app read; derives pins from protected files.

    No caller expected public/instruction SHA, no arbitrary callback. No
    scope signature, key access, issuance, launch, claim or provider.
    """
    observation_gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent",))
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import verify_retired_identity_only_current
    from tests.deploy.current115_product_test_post_start_a01_native_observer import StoppedReviewerObservation
    from tests.deploy.current115_product_test_phase2_strict40_native_observation import observe_stopped_reviewer
    before=observe_before_instruction(s=s,binding=binding,scratch=scratch,runtime=runtime,retired=retired,native=native,intent_fd=intent_fd,intent_pin_fd=intent_pin_fd)
    seen,raw=_read_issued_instruction(s,before,retired.old_public)
    stopped=observe_stopped_reviewer(native,dir,state,seen.public_sha,seen.instruction_sha)
    need(type(stopped) is StoppedReviewerObservation and stopped.execution_authorized is False and stopped.issuer==before.issuer
         and (stopped.identity_public_sha,stopped.identity_instruction_sha)==(seen.public_sha,seen.instruction_sha))
    need((stopped.ui_network_id,stopped.reviewer_ip,stopped.reviewer_ui_ca_sha,stopped.reviewer_ui_cert_sha)==
         (before.issuer.ui_network_id,before.issuer.reviewer_ip,before.issuer.reviewer_ui_ca_sha,before.issuer.reviewer_ui_cert_sha))
    current=verify_retired_identity_only_current(s,binding,scratch,runtime,retired)
    need(current==before.phase1 and current.execution_authorized is False)
    reread,raw_after=_read_issued_instruction(s,before,retired.old_public)
    need(reread==seen and raw_after==raw)
    ins=child._record(raw,child.INSTRUCTION_FIELDS)
    now=int(time.time());until=min(ins["expires_at"],before.fresh_policy.expires_at,before.intent.expires_at)
    need(now<until and until*1000000<=current.deadline_us)
    common=json.loads(before.scope_reference.decode("ascii"));need(custody.scope_reference_sha(common)==before.scope_commitment_sha)
    scope=dict(purpose=child.PURPOSE,identity_instruction_sha=seen.instruction_sha,public_sha=seen.public_sha,**common,
        independent_authorizer_actor=custody.OPERATOR,ui_network_id=stopped.ui_network_id,ui_cidr=before.issuer.ui_cidr,
        reviewer_ip=stopped.reviewer_ip,reviewer_app_id=stopped.app_id,reviewer_image_id=stopped.app_image_id,
        reviewer_ui_ca_sha=stopped.reviewer_ui_ca_sha,reviewer_ui_cert_sha=stopped.reviewer_ui_cert_sha,
        expires_at=until,fixture_only=True,identity_only=True,**{k:False for k in custody.FALSE_FLAGS})
    unsigned=canonical(scope);child._record(unsigned,child.FIELDS)
    return StoppedScopeObservation(before,stopped,seen.instruction_sha,seen.public_sha,unsigned,digest(unsigned))
