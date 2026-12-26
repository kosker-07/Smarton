"""Dormant historical public-custody capture for the exact synthetic fixture.

The separately pinned revalidation-only setup route may capture only after
actual old policy, actor, owner and host verification, before its original
private-key finally. The existing strict29 route and cleanup remain
unchanged. No general phase2 operation is enabled. Captured metadata
does not establish START, retirement, actor consent, source/funding, current
phase2 permission, claim or execution. No private-key file is read.
"""
from dataclasses import dataclass
from pathlib import Path
from hashlib import sha1
import os,re,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy import current115_product_test_continued_permit_issuer as issuer
from tests.deploy.current115_product_test_continued_authorizer import verify_external_policy
from tests.deploy.current115_product_test_owner_current_signer import verify_actor_authorization,_permission_bytes
from tests.deploy.current115_product_test_live_owner_current_continuation import need,digest,canonical,hexn,verify_owner_current_permission
from tests.deploy.current115_product_test_continued_phase_host import verify_host_approval
from tests.deploy.current115_product_test_native_scratch import protected_read
from tests.deploy.current115_product_test_continued_host import LiveContext,SignedFiles
from tests.deploy.current115_product_test_business_scratch import sha_scratch
from tests.deploy.current115_product_test_phase1_handoff import PhaseOneRetiredObservation
from tests.deploy.current115_product_test_post_start_a01_current_read import exact_historical

NAMES=("policy","authorizer","signer")
ISSUED=(issuer.PREPARED_FILES-{"policy-private.key"})|{"policy.json","policy.sig","policy-issue-once"}
RETIREMENT_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_PHASE1_RESTORED_OBSERVATION_V1"
ROOT=Path(__file__).resolve().parents[2]
REVALIDATION_ENV="SMARTON_PRODUCT_TEST_RETIRED_PHASE1_REVALIDATION_ONLY"
REVIEWED_OLD_PUBLIC_REVALIDATION_PINS=(
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","cda2888d5ddc4128881a89992f6e13fddd8f4b90"),
    ("tests/deploy/current115_product_test_continued_authorizer.py","1db67d37a102906c08e3edbdcfbd45aef17222ad"),
    ("tests/deploy/current115_product_test_owner_current_signer.py","27043b33af25c3d885378ff9c199b02397e0f22e"),
    ("tests/deploy/current115_product_test_live_owner_current_continuation.py","fefff2b3d814eb39f6ee7f43d3a27e10c54ad34a"),
    ("tests/deploy/current115_product_test_continued_phase_host.py","1f74a559db3340c7585b6f4d98795deb59df1445"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_continued_host.py","f40143e8410014062886c0c1891082259edff619"),
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
    ("tests/deploy/current115_product_test_phase1_handoff.py","f68a64e685acf3a363d1214c0c463dc889ecf7c6"),
    ("tests/deploy/current115_product_test_post_start_a01_current_read.py","9a8e997d05d5face76f4455b9e8b29523b381fbe"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
)
# The outer dedicated setup/supervisor/launcher pins this file and the
# retirement helper independently. Do not pin either importer here.
_REQUIRED_REVALIDATION_SOURCES=frozenset((
    "tests/deploy/current115_product_test_continued_permit_issuer.py",
    "tests/deploy/current115_product_test_continued_authorizer.py",
    "tests/deploy/current115_product_test_owner_current_signer.py",
    "tests/deploy/current115_product_test_live_owner_current_continuation.py",
    "tests/deploy/current115_product_test_continued_phase_host.py",
    "tests/deploy/current115_product_test_native_scratch.py",
    "tests/deploy/current115_product_test_continued_host.py",
    "tests/deploy/current115_product_test_business_scratch.py",
    "tests/deploy/current115_product_test_phase1_handoff.py",
    "tests/deploy/current115_product_test_post_start_a01_current_read.py",
    "internal/runtime/current115_metadata_review_scope.py",
    "internal/runtime/current115_product_test_canonical_binding.py"))

@dataclass(frozen=True,slots=True,repr=False)
class OldPublicCustodyObservation:
    binding_sha:str
    scratch_sha:str
    instruction_sha:str
    policy_sha:str
    actor_decision_sha:str
    owner_permission_sha:str
    host_approval_sha:str
    fingerprints:tuple
    execution_authorized:bool=False


@dataclass(frozen=True,slots=True,repr=False)
class OldPublicSetupResult:
    live:LiveContext
    old_public:OldPublicCustodyObservation

def operational_gate():
    # General phase2 issuer/admission operation remains unconditionally HOLD.
    need(False)

def revalidation_gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
        and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes"
        and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes"
        and os.getenv("SMARTON_PRODUCT_TEST_PHASE1_ONLY_DISPOSABLE_ONLY")=="yes"
        and os.getenv(REVALIDATION_ENV)=="yes" and bool(REVIEWED_OLD_PUBLIC_REVALIDATION_PINS))
    pins=REVIEWED_OLD_PUBLIC_REVALIDATION_PINS
    need(type(pins) is tuple and len(pins)==len(_REQUIRED_REVALIDATION_SOURCES) and {p for p,_ in pins}==_REQUIRED_REVALIDATION_SOURCES)
    for path,want in pins:
        f=ROOT/path;need(f.is_file() and not f.is_symlink());raw=f.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    # The retirement helper verifies its own exact pins and phase1 mode.
    # Lazy fixed import avoids a reciprocal source/import dependency.
    from tests.deploy.current115_product_test_phase1_retired_revalidation import gate
    gate()

def _mode_gate(revalidation_only):
    need(type(revalidation_only) is bool)
    if revalidation_only:revalidation_gate()
    else:operational_gate()

def _revalidate(*,s,binding,scratch,runtime,facts):
    from tests.deploy.current115_product_test_phase1_retired_revalidation import _revalidate as read_retired
    return read_retired(s,binding,scratch,runtime,facts)

def _fingerprint(raw):
    need(type(raw) is bytes and len(raw)==32)
    spki=Ed25519PublicKey.from_public_bytes(raw).public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    return digest(raw),digest(spki)

def public_fingerprints(publics,key_policy):
    """Pure metadata comparison, not actual source provenance."""
    need(type(publics) is dict and set(publics)==set(NAMES) and type(key_policy) is dict)
    result=tuple((name,*_fingerprint(publics[name])) for name in NAMES)
    need(all(raw_sha==key_policy[name+"_public_sha"] for name,raw_sha,_ in result))
    need(len({x[1] for x in result})==len({x[2] for x in result})==3)
    return result

def _validate_observation(old):
    need(type(old) is OldPublicCustodyObservation and old.execution_authorized is False)
    need(all(hexn(x,64) for x in (old.binding_sha,old.scratch_sha,old.instruction_sha,old.policy_sha,
        old.actor_decision_sha,old.owner_permission_sha,old.host_approval_sha)))
    f=old.fingerprints;need(type(f) is tuple and len(f)==3 and all(type(x) is tuple and len(x)==3 for x in f))
    need(tuple(x[0] for x in f)==NAMES and all(hexn(x[1],64) and hexn(x[2],64) for x in f))
    need(len({x[1] for x in f})==len({x[2] for x in f})==3)

def require_new_public_disjoint(old,raw):
    """Pure negative check; apply to every independently observed fresh key.
    Does not establish key custody or authorization. No key generation here.
    """
    _validate_observation(old);new_raw,new_spki=_fingerprint(raw)
    need(all(new_raw!=x[1] and new_spki!=x[2] for x in old.fingerprints))
    return (new_raw,new_spki)

def _issued_inventory():
    p=issuer._directory()
    need(set(os.listdir(p))==ISSUED and not os.path.lexists(p/"policy-private.key"))
    return p

def _scope_work(live):
    need(type(live) is LiveContext and type(live.binding) is ProductTestCanonicalBinding and type(live.owner) is SignedFiles and type(live.host) is SignedFiles)
    work=live.work;need(isinstance(work,Path))
    a=work.lstat()
    need(work.is_absolute() and work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    need(re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work.name) is not None and live.runtime_name==work.name+"-runtime")
    need((live.owner.approval,live.owner.signature,live.owner.public)==(work/"owner-current-approval.json",work/"owner-current-approval.sig",work/"owner-current-public.key"))
    need((live.host.approval,live.host.signature,live.host.public)==(work/"continued-host-approval.json",work/"continued-host-approval.sig",live.owner.public))
    need(sha_scratch(live.scratch)==live.binding.record()["scratch_identity_commitment_sha"])
    return work

def _capture_before_retirement(live,*,revalidation_only):
    """Exact private setup hook; current old signed chain only.

    Use actual root-owned issued inventory and exact protected signed files,
    not caller supplied key-policy/decision digests. Reuse existing internal
    session digest solely for verification, never read or return credentials.
    Capture must precede old setup's private-file cleanup and expiry. No old
    validation or authority renewal after retirement.
    """
    _mode_gate(revalidation_only)
    work=_scope_work(live)
    p=_issued_inventory()
    instruction,kp=issuer.read_prepared_key_policy(allow_issued=True)
    publics={name:issuer._read(name+"-public.key",32) for name in NAMES}
    fingerprints=public_fingerprints(publics,kp)
    candidate=protected_read(work/"independent-owner-current-candidate.json",16384)
    decision=protected_read(work/"independent-owner-current-decision.json",16384)
    actor_sha=digest(decision)
    need(candidate==decision and issuer._read("policy-issue-once",64)==actor_sha.encode("ascii"))
    for name in ("independent-owner-current-authorize-once","owner-current-sign-once","owner-current-host-sign-once"):
        need(protected_read(work/name,64)==actor_sha.encode("ascii"))
    need(protected_read(work/"independent-owner-current-authorizer-public.key",32)==publics["authorizer"])
    binding=live.binding;scratch=live.scratch;current=int(time.time())
    actor=verify_actor_authorization(raw=decision,expected_sha=actor_sha,signature=protected_read(work/"independent-owner-current-decision.sig",64),
        public=publics["authorizer"],expected_public_sha=kp["authorizer_public_sha"],expected_signer_public_sha=kp["signer_public_sha"],
        binding=binding,scratch=scratch,session_digest=live.session_digest,now=current)
    policy_raw=issuer._read("policy.json",16384);policy_sha=digest(policy_raw)
    need(protected_read(work/"independent-external-policy-used",64)==policy_sha.encode("ascii"))
    policy=verify_external_policy(raw=policy_raw,expected_sha=policy_sha,signature=issuer._read("policy.sig",64),public=publics["policy"],
        expected_public_sha=kp["policy_public_sha"],candidate=actor,binding=binding,now=current)
    a=actor.record();need(instruction["operator_actor"]==policy["independent_authorizer_actor"]==a["independent_authorizer_actor"]==live.owner.authorizer==live.host.authorizer)
    owner_raw=protected_read(live.owner.approval,16384);host_raw=protected_read(live.host.approval,16384)
    owner_sha=digest(owner_raw);host_sha=digest(host_raw)
    need(owner_raw==_permission_bytes(actor) and owner_sha==live.owner.approval_sha and host_sha==live.host.approval_sha)
    need(protected_read(live.owner.public,32)==publics["signer"] and live.owner.public_sha==live.host.public_sha==kp["signer_public_sha"])
    permission=verify_owner_current_permission(raw=owner_raw,expected_sha=owner_sha,signature=protected_read(live.owner.signature,64),public=publics["signer"],
        expected_public_sha=kp["signer_public_sha"],binding=binding,scratch=scratch,session_digest=live.session_digest,
        expected_authorizer=a["independent_authorizer_actor"],expected_client_policy=live.phase_pki.client_policy,now=current)
    host=verify_host_approval(raw=host_raw,expected_sha=host_sha,signature=protected_read(live.host.signature,64),public=publics["signer"],
        expected_public_sha=kp["signer_public_sha"],binding=binding,scratch=scratch,expected_permission_sha=owner_sha,
        expected_authorizer=a["independent_authorizer_actor"],client_policy=live.phase_pki.client_policy,now=current)
    need(permission.execution_authorized is False and permission.approval_sha==owner_sha and host.sha==host_sha)
    need(_issued_inventory()==p and issuer.read_prepared_key_policy(allow_issued=True)==(instruction,kp))
    need(int(time.time())<min(permission.expires_at,host.record()["expires_at"],a["expires_at"],policy["expires_at"],instruction["expires_at"]))
    old=OldPublicCustodyObservation(binding.digest,sha_scratch(scratch),kp["instruction_sha"],policy_sha,actor_sha,owner_sha,host_sha,fingerprints)
    _validate_observation(old)
    return old

def capture_before_retirement(live):
    return _capture_before_retirement(live,revalidation_only=False)

def capture_old_public_revalidation(live):
    return _capture_before_retirement(live,revalidation_only=True)

def exact_retired_metadata(old,facts,*,binding,now):
    """Pure required linkage only; a matching hash is not retirement proof."""
    from tests.deploy.current115_product_test_phase1_retired_revalidation import RetiredPhaseOneFacts
    _validate_observation(old)
    need(type(facts) is RetiredPhaseOneFacts and facts.execution_authorized is False and type(facts.phase1) is PhaseOneRetiredObservation and facts.phase1.execution_authorized is False)
    phase=exact_historical(facts.phase1.phase1,binding=binding,now=now)
    need(old.binding_sha==binding.digest and old.scratch_sha==binding.record()["scratch_identity_commitment_sha"])
    need(facts.phase1.phase1_permit_sha==old.owner_permission_sha and type(facts.old_identity_binding) is tuple and len(facts.old_identity_binding)==5 and facts.old_identity_binding[4]==old.actor_decision_sha)
    # The prior phase1 restoration record includes the exact signed host
    # commitment but does not, by itself, establish actual current absence.
    retirement=digest(canonical(dict(purpose=RETIREMENT_PURPOSE,binding_sha=binding.digest,phase1_commitment=phase.commitment,original_deadline_us=phase.deadline_us,
        phase1_permit_sha=old.owner_permission_sha,host_approval_sha=old.host_approval_sha,initial_hashes=dict(facts.initial_hashes),initial_ident_sha=facts.initial_ident_sha,
        role_baseline_sha=facts.role_baseline_sha,catalogue_sha=facts.catalogue_sha,external_custody_absent=True,execution_authorized=False)))
    need(retirement==facts.phase1.retirement_sha)
    return phase

def _confirm_retired_current(*,s,binding,scratch,runtime,old,facts,revalidation_only):
    """Exact root-only re-observation; no combined authority path.

    The reviewed release observer must actually revalidate owned topology,
    prior authority/identity/custody absence and unchanged canonical state.
    No old signature/expiry verification after retirement. No locks,
    replay/consumption evidence, current source or funding approval here.
    """
    _mode_gate(revalidation_only)
    expected=exact_retired_metadata(old,facts,binding=binding,now=int(time.time()))
    need(old.scratch_sha==sha_scratch(scratch) and not os.path.lexists(issuer.CUSTODY))
    after=_revalidate(s=s,binding=binding,scratch=scratch,runtime=runtime,facts=facts)
    need(after==expected and after.execution_authorized is False and not os.path.lexists(issuer.CUSTODY))
    need(exact_retired_metadata(old,facts,binding=binding,now=int(time.time()))==after)
    return old

def confirm_retired_current(*,s,binding,scratch,runtime,old,facts):
    return _confirm_retired_current(s=s,binding=binding,scratch=scratch,runtime=runtime,old=old,facts=facts,revalidation_only=False)

def confirm_old_public_retired_revalidation(*,s,binding,scratch,runtime,old,facts):
    return _confirm_retired_current(s=s,binding=binding,scratch=scratch,runtime=runtime,old=old,facts=facts,revalidation_only=True)
