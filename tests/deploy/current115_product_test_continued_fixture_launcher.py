"""Separate explicit root-reviewed one-shot synthetic fixture launcher.
Only prepares the fixed source-review-approved instruction via independent
permit issuer before running new customer supervisor. Never signs a policy,
generates authority keys itself, creates a customer/request/role or accepts
caller-selected actor/action/binding. Default HOLD and no production.
"""
from hashlib import sha1,sha256
from dataclasses import dataclass
from contextlib import nullcontext
import fcntl
from pathlib import Path
import json,os,re,signal,stat,subprocess,sys,tempfile,time
from tests.deploy.current115_product_test_continued_permit_issuer import (
 CUSTODY,PREPARED_FILES,REVIEWED_PERMIT_ISSUER_PINS,INSTRUCTION_PURPOSE,ACTION,recipe_manifest_sha,validate_instruction
)
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_FIXTURE_LAUNCHER_PINS=(
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","122916808a5e6d673e35bfbd80952b92b8e7e2e9"),
    ("tests/deploy/current115_product_test_continued_authorizer.py","d38f20c9a9b15d362a94d5cba31e105f2e2e4c8f"),
    ("tests/deploy/current115_product_test_owner_current_signer.py","fcb0612ef96c0ff052d85b9269bc10e921c0e7d9"),
    ("tests/deploy/current115_product_test_continued_signer_setup.py","9b63cc4a1b005c5be978cb287853e565304b2ef0"),
    ("tests/deploy/current115_product_test_continued_supervisor.py","0e942c28c09dcbdcbb75952d36d45507f96768d6"),
    ("tests/deploy/current115_product_test_owner_current_panel.py","648a762326602894fe6ac6e59fc2aa6b9faff570"),
    ("tests/deploy/current115_product_test_live_owner_current_continuation.py","1530b430aebca27ad3f39d77cdedf7eedefd5abf"),
    ("tests/deploy/current115_product_test_continued_host.py","ebfc1bf976a923aca097839bd96740cb94e3344c"),
    ("tests/deploy/current115_product_test_continued_phase_host.py","85bec5712f8b5b7717ce3b4acb1446938515debc"),
    ("tests/deploy/current115_product_test_continued_runtime_profile.py","a958cdfe957bc2e252b474ca6e5d97c48d43c372"),
    ("tests/deploy/current115_product_test_private_phase_relay.py","d226da82b03bbac15d6ed6218978ec279e0c16ee"),
    ("deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json","625089199faa525489f965122324b4d1ace72af3"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
)
REVIEWED_FIXTURE_RECIPE_SHA="d012fa507f9ffc7ae56ae8402dcfb70c2e58644fd3d26c884fadfe613aad56b8"
REVIEWED_PHASE1_LAUNCHER_PINS=(
    ("tests/deploy/current115_product_test_phase1_fixture_launcher.py","9ef38f83f7c6ae02789125e5b300e484be55c9b7"),
    ("tests/deploy/current115_product_test_phase1_fixture_entry.py","da5ce26580bbae81bc927154712213793b5af2f6"),
    ("tests/deploy/current115_product_test_phase1_handoff.py","54c4eea582f7c8a3c5da72a6de5a4b26bdc1dced"),
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","122916808a5e6d673e35bfbd80952b92b8e7e2e9"),
    ("tests/deploy/current115_product_test_continued_supervisor.py","0e942c28c09dcbdcbb75952d36d45507f96768d6"),
)
REVIEWED_REVALIDATION_LAUNCHER_PINS=(
    ("tests/deploy/current115_product_test_phase1_retired_revalidation_launcher.py","b2574782d919d0b0737b0707ab9fb2aa3153c444"),
    ("tests/deploy/current115_product_test_phase1_retired_revalidation_entry.py","e62f8c2a1d8db0dc9dffee819d023875a1502fa0"),
    ("tests/deploy/current115_product_test_phase1_retired_revalidation.py","0708aaca3ac6a69d147de9b359153bb13bd2e6cd"),
    ("tests/deploy/current115_product_test_old_public_custody.py","de4949163897116789cfa3717574079ae8abec25"),
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","122916808a5e6d673e35bfbd80952b92b8e7e2e9"),
    ("tests/deploy/current115_product_test_continued_signer_setup.py","9b63cc4a1b005c5be978cb287853e565304b2ef0"),
    ("tests/deploy/current115_product_test_continued_supervisor.py","0e942c28c09dcbdcbb75952d36d45507f96768d6"),
)
REVIEWED_PRELIMINARY_LAUNCHER_PINS=(
    ("deploy/smarton/customer-current115-product-test-phase2-reviewer-native/Strict40.Dockerfile","d448ac9d1b292e5f4e25160b585a8da0993b4204"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","122916808a5e6d673e35bfbd80952b92b8e7e2e9"),
    ("tests/deploy/current115_product_test_continued_signer_setup.py","9b63cc4a1b005c5be978cb287853e565304b2ef0"),
    ("tests/deploy/current115_product_test_continued_supervisor.py","0e942c28c09dcbdcbb75952d36d45507f96768d6"),
    ("tests/deploy/current115_product_test_live_owner_current_continuation.py","1530b430aebca27ad3f39d77cdedf7eedefd5abf"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_old_public_custody.py","de4949163897116789cfa3717574079ae8abec25"),
    ("tests/deploy/current115_product_test_phase2_child_runtime_locator.py","322eb9cab1f7b86e711e7caf1ab858418b644d51"),
    ("tests/deploy/current115_product_test_phase2_fresh_evidence_installer.py","216fdb6ed468f624f8d6779c288bfd6526c1cb21"),
    ("tests/deploy/current115_product_test_phase2_identity_preliminary_entry.py","6622ac803c88b70275d403ed4bda56585a1d848f"),
    ("tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py","1d2e5c81a222a00c3ba533290a108523fa6325ab"),
    ("tests/deploy/current115_product_test_phase2_identity_preliminary_launcher.py","3550671be283983a3df7446034b19ff01204b468"),
    ("tests/deploy/current115_product_test_phase2_native_identity_only_run.py","4634926921d63a5ab35a5c11d88968a8d01262ac"),
    ("tests/deploy/current115_product_test_phase2_observer_process.py","723a3de86e826025047e63996e3f6b23ce85c183"),
    ("tests/deploy/current115_product_test_phase2_old_native_live_observer.py","33fa57dff5fe040d5affc7bad06eac1cabe03fcb"),
    ("tests/deploy/current115_product_test_phase2_preliminary_child_custody.py","99dfb35b81beb1bd83a0f13ee6b666ae22b57a5e"),
    ("tests/deploy/current115_product_test_phase2_preliminary_child_observers.py","6280715e158d0dda430dc5b32eebe4300ee720ad"),
    ("tests/deploy/current115_product_test_phase2_preliminary_installer.py","cae58db42fb2c5c6225832f6e04fab3da4b96d15"),
    ("tests/deploy/current115_product_test_phase2_preliminary_observer.py","c318925a193f8af4223408e8789e74b43aee45d1"),
    ("tests/deploy/current115_product_test_phase2_preliminary_parent.py","c4b1acd22a73d16dd44409da1675b7b04f3b25ff"),
    ("tests/deploy/current115_product_test_phase2_public_history.py","7eb23a0b516bcf2f9b81c0efddbbcee72076b907"),
    ("tests/deploy/current115_product_test_phase2_strict40_container_profile.py","dc816740162deca34a1fa1dbd0de7438dd3c2385"),
    ("tests/deploy/current115_product_test_phase2_strict40_native_observation.py","991c0d557e0486579b5f97ee2ce48f19779a21d8"),
    ("tests/deploy/current115_product_test_phase2_strict40_native_resources.py","13cde599c93ec54251032cc370f308d3ba8c3896"),
    ("tests/deploy/current115_product_test_phase2_strict40_native_startup.py","924e06f2fa2eb7ee640c8eb2bcd81ca791f4d099"),
    ("tests/deploy/current115_product_test_phase2_strict40_reviewer_app_variant.py","467aa2a3ea0a7093598d86c3206ad2cf517e47ca"),
    ("tests/deploy/current115_product_test_phase2_strict40_reviewer_native_variant.py","c5d27f2f9e311890aa12209ab3d55fb2aa417f51"),
    ("tests/deploy/current115_product_test_phase2_strict40_reviewer_startup.py","911cecce68a969e5784643dfb30c7c638ad5bef4"),
    ("tests/deploy/current115_product_test_post_start_a01.py","94344301abc0b722661c4369bab986f86023989a"),
    ("tests/deploy/current115_product_test_post_start_a01_identity.py","27eb1a2d691d553d9913797a070f5af506385669"),
    ("tests/deploy/current115_product_test_post_start_a01_identity_custody.py","d6659998ccd93d915cf0f8367f5a3b22bab222e3"),
    ("tests/deploy/current115_product_test_post_start_a01_identity_custody_lock.py","f3e6a9158f70623731cc3117b46696e080e00784"),
    ("tests/deploy/current115_product_test_post_start_a01_identity_custody_operations.py","0f7ef299bde24660f332d3495318c56f70c8d27b"),
    ("tests/deploy/current115_product_test_post_start_a01_identity_provenance.py","8e49a3dbba02132fda8351944dfe96f0a4951342"),
    ("tests/deploy/current115_product_test_post_start_a01_native_host.py","ec9ea3aa0483a0f68de34820a6a3c0e7bcb6495a"),
    ("tests/deploy/current115_product_test_post_start_a01_native_observer.py","e3451ad71de5486b4f7ff806e2a3b16f3cf26d33"),
    ("tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","6410d32ceb5c3c1b5662a53d9342c23ef0ed31a2"),
    ("tests/deploy/customer_prospective115_host_compose_ci.py","c0c939435354e711cdde74543ca5be6b4f8734bd"),
)
REVIEWED_PRELIMINARY_RECIPE_SHA="fbecc7cfc2b6b0a80ab19b4d23036110fbd2ed0775469e0d1d3302dc43294d20"
REVIEWED_FRESH_EVIDENCE_LAUNCHER_PINS=()
REVIEWED_FRESH_EVIDENCE_RECIPE_SHA=None
ISSUER="tests/deploy/current115_product_test_continued_permit_issuer.py"
SUPERVISOR="tests/deploy/current115_product_test_continued_supervisor.py"
SETUP="tests/deploy/current115_product_test_continued_signer_setup.py"
PHASE1_LAUNCHER="tests/deploy/current115_product_test_phase1_fixture_launcher.py"
PHASE1_ENTRY="tests/deploy/current115_product_test_phase1_fixture_entry.py"
PHASE1_HANDOFF="tests/deploy/current115_product_test_phase1_handoff.py"
REVALIDATION_LAUNCHER="tests/deploy/current115_product_test_phase1_retired_revalidation_launcher.py"
REVALIDATION_ENTRY="tests/deploy/current115_product_test_phase1_retired_revalidation_entry.py"
REVALIDATION="tests/deploy/current115_product_test_phase1_retired_revalidation.py"
OLD_PUBLIC="tests/deploy/current115_product_test_old_public_custody.py"
PRELIMINARY_LAUNCHER="tests/deploy/current115_product_test_phase2_identity_preliminary_launcher.py"
PRELIMINARY_ENTRY="tests/deploy/current115_product_test_phase2_identity_preliminary_entry.py"
PRELIMINARY_HANDOFF="tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py"
PRELIMINARY_PROVENANCE="tests/deploy/current115_product_test_post_start_a01_identity_provenance.py"
PRELIMINARY_CUSTODY="tests/deploy/current115_product_test_post_start_a01_identity_custody.py"
FRESH_EVIDENCE_LAUNCHER="tests/deploy/current115_product_test_phase2_fresh_evidence_launcher.py"
FRESH_EVIDENCE_ENTRY="tests/deploy/current115_product_test_phase2_fresh_evidence_entry.py"
FRESH_EVIDENCE_MODE="tests/deploy/current115_product_test_phase2_fresh_issuer_evidence.py"
FRESH_EVIDENCE_OBSERVER="tests/deploy/current115_product_test_phase2_fresh_evidence_observer.py"
FRESH_ISSUER_ONLY="tests/deploy/current115_product_test_phase2_fresh_issuer_only_run.py"
FRESH_EVIDENCE_INSTALLER="tests/deploy/current115_product_test_phase2_fresh_evidence_installer.py"
FIXTURE_OPERATOR="synthetic-independent-product-test-fixture-authorizer"
def need(ok):
    if ok is not True:raise ValueError("explicit continued fixture launcher HOLD")
def digest(v):return sha256(v).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_FIXTURE_LAUNCHER_PINS))
    need({ISSUER,SUPERVISOR,SETUP}.issubset({p for p,_ in REVIEWED_FIXTURE_LAUNCHER_PINS}) and type(REVIEWED_FIXTURE_RECIPE_SHA) is str and re.fullmatch(r"[a-f0-9]{64}",REVIEWED_FIXTURE_RECIPE_SHA) is not None)
    for path,want in REVIEWED_FIXTURE_LAUNCHER_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    need(recipe_manifest_sha(REVIEWED_PERMIT_ISSUER_PINS)==REVIEWED_FIXTURE_RECIPE_SHA)
def instruction(recipe_sha,now):
    """Exact explicit root-reviewed fixture policy instruction only.
    Not a product policy or signed decision. Independent permit issuer still
    must observe actual locked new evidence before issuing a fresh decision.
    """
    need(type(recipe_sha) is str and re.fullmatch(r"[a-f0-9]{64}",recipe_sha) is not None and type(now) is int)
    return canonical(dict(purpose=INSTRUCTION_PURPOSE,action=ACTION,operator_actor=FIXTURE_OPERATOR,tenant="product-test-tenant",reviewed_recipe_manifest_sha=recipe_sha,expires_at=now+900,
        start_roles=sorted(START_ROLES),a01_roles=sorted(A01_ROLES),owner_cap_micro=50000,fixture_only=True,owner_current_only=True,provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False))
def _retire_owned_custody(raw):
    # Invoke the SAME independently reviewed permit issuer, not key deletion
    # or authority generation in the customer supervisor/launcher.
    if os.path.lexists(CUSTODY):
        a=CUSTODY.lstat();need(CUSTODY.resolve()==CUSTODY and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
        p=CUSTODY/"instruction.json";s=p.lstat();need(stat.S_ISREG(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_nlink)==(0,0,0o400,1) and p.read_bytes()==raw)
    result=subprocess.run([sys.executable,"-B",str(ROOT/ISSUER),"--operation","retire"],capture_output=True,timeout=15)
    need(result.returncode==0 and re.fullmatch(rb"[a-f0-9]{64}\n",result.stdout) is not None)
    return not os.path.lexists(CUSTODY)
def _wait_supervisor(process):
    """Do not hard-kill a live supervisor and bypass its owned cleanup.
    All actual fixture/request/lease bounds remain inside reviewed child.
    On interruption, signal the exact child once and await its finally.
    A second/abnormal interruption leaves custody unretired while it lives.
    """
    try:return process.wait()
    except KeyboardInterrupt:
        if process.poll() is None:process.send_signal(signal.SIGINT)
        process.wait()
        raise
def phase1_gate():
    gate()
    from tests.deploy.current115_product_test_phase1_handoff import gate as handoff_gate
    handoff_gate()
    need(bool(REVIEWED_PHASE1_LAUNCHER_PINS) and {PHASE1_LAUNCHER,PHASE1_ENTRY,PHASE1_HANDOFF,ISSUER,SUPERVISOR}.issubset({p for p,_ in REVIEWED_PHASE1_LAUNCHER_PINS}))
    for path,want in REVIEWED_PHASE1_LAUNCHER_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def revalidation_gate():
    phase1_gate()
    from tests.deploy.current115_product_test_phase1_retired_revalidation import gate as retired_gate
    retired_gate()
    need(bool(REVIEWED_REVALIDATION_LAUNCHER_PINS) and {REVALIDATION_LAUNCHER,REVALIDATION_ENTRY,REVALIDATION,OLD_PUBLIC,ISSUER,SETUP,SUPERVISOR}.issubset({p for p,_ in REVIEWED_REVALIDATION_LAUNCHER_PINS}))
    for path,want in REVIEWED_REVALIDATION_LAUNCHER_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

# Fixed current strict40 source leaves. This is a dormant manifest contract,
# not a pin activation. The four dedicated reviewer runtime package files
# enter through the exact provenance recipe; the profile is pinned externally.
PRELIMINARY_REQUIRED_LAUNCHER_SOURCES=frozenset((
    PRELIMINARY_LAUNCHER,PRELIMINARY_ENTRY,PRELIMINARY_HANDOFF,PRELIMINARY_PROVENANCE,PRELIMINARY_CUSTODY,ISSUER,SUPERVISOR,SETUP,
    "tests/deploy/current115_product_test_phase2_preliminary_parent.py",
    "tests/deploy/current115_product_test_phase2_preliminary_installer.py",
    "tests/deploy/current115_product_test_phase2_preliminary_observer.py",
    "tests/deploy/current115_product_test_phase2_preliminary_child_observers.py",
    "tests/deploy/current115_product_test_phase2_preliminary_child_custody.py",
    "tests/deploy/current115_product_test_phase2_strict40_native_observation.py",
    "tests/deploy/current115_product_test_phase2_strict40_native_resources.py",
    "tests/deploy/current115_product_test_phase2_strict40_native_startup.py",
    "tests/deploy/current115_product_test_phase2_strict40_reviewer_startup.py",
    "tests/deploy/current115_product_test_phase2_native_identity_only_run.py",
    "tests/deploy/current115_product_test_post_start_a01_identity_custody_operations.py",
    "tests/deploy/current115_product_test_post_start_a01_identity_custody_lock.py",
    "tests/deploy/current115_product_test_phase2_public_history.py",
    "tests/deploy/current115_product_test_phase2_child_runtime_locator.py",
    "tests/deploy/current115_product_test_phase2_old_native_live_observer.py",
    "tests/deploy/current115_product_test_phase2_observer_process.py",
    "tests/deploy/current115_product_test_phase2_fresh_evidence_installer.py",
    "tests/deploy/customer_prospective115_host_compose_ci.py"))

def preliminary_launcher_pin_paths():
    from tests.deploy.current115_product_test_post_start_a01_identity_provenance import RECIPE_SOURCES,STRICT40_CONTAINER_PACKAGE_SOURCES
    paths=PRELIMINARY_REQUIRED_LAUNCHER_SOURCES|RECIPE_SOURCES
    need(STRICT40_CONTAINER_PACKAGE_SOURCES<=RECIPE_SOURCES)
    need("tests/deploy/current115_product_test_continued_fixture_launcher.py" not in paths)
    return paths

def validate_preliminary_launcher_pin_manifest(pins,recipe_pins):
    """Pure exact set/duplicate/hash agreement, no actual pin permission."""
    from tests.deploy.current115_product_test_post_start_a01_identity_provenance import RECIPE_SOURCES,recipe_pin_sha
    need(type(pins) is tuple and all(type(x) is tuple and len(x)==2 and type(x[0]) is str and type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need(len(pins)==len(preliminary_launcher_pin_paths()) and {p for p,_ in pins}==preliminary_launcher_pin_paths())
    recipe_sha=recipe_pin_sha(recipe_pins)
    need({p for p,_ in recipe_pins}==RECIPE_SOURCES and all(dict(pins)[p]==want for p,want in recipe_pins))
    return recipe_sha

def preliminary_gate():
    revalidation_gate()
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import gate as handoff_gate
    from tests.deploy.current115_product_test_post_start_a01_identity_provenance import _reviewed_recipe_manifest,REVIEWED_PRELIMINARY_PROVENANCE_PINS
    handoff_gate()
    from tests.deploy.current115_product_test_phase2_preliminary_parent import gate as parent_gate
    parent_gate()
    recipe=validate_preliminary_launcher_pin_manifest(REVIEWED_PRELIMINARY_LAUNCHER_PINS,REVIEWED_PRELIMINARY_PROVENANCE_PINS)
    for path,want in REVIEWED_PRELIMINARY_LAUNCHER_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    need(type(REVIEWED_PRELIMINARY_RECIPE_SHA) is str and re.fullmatch(r"[a-f0-9]{64}",REVIEWED_PRELIMINARY_RECIPE_SHA) is not None and _reviewed_recipe_manifest()==recipe==REVIEWED_PRELIMINARY_RECIPE_SHA)

def identity_preliminary_intent(recipe_sha,now):
    """Fixed non-authorizing synthetic identity-only root fixture intent."""
    from tests.deploy.current115_product_test_post_start_a01_identity_custody import INTENT_PURPOSE,OPERATOR,FALSE_FLAGS,validate_intent
    from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import INSTRUCTION_ACTION
    need(type(recipe_sha) is str and re.fullmatch(r"[a-f0-9]{64}",recipe_sha) is not None and type(now) is int)
    raw=canonical(dict(purpose=INTENT_PURPOSE,action=INSTRUCTION_ACTION,reviewed_recipe_sha=recipe_sha,independent_authorizer_actor=OPERATOR,tenant="product-test-tenant",expires_at=now+900,fixture_only=True,identity_only=True,**{k:False for k in FALSE_FLAGS}))
    need(validate_intent(raw,expected_intent_sha=digest(raw),expected_recipe_sha=recipe_sha,now=now).execution_authorized is False)
    return raw

@dataclass(frozen=True,slots=True,repr=False)
class _IdentityIntentFDPair:
    directory:Path
    directory_inode:tuple
    directory_fd:int
    intent_fd:int
    pin_fd:int
    intent_inode:tuple
    pin_inode:tuple

_INTENT_NAMES=frozenset(("identity-intent.json","identity-intent.pin"))

def _verify_intent_directory(directory,dirfd,inode):
    a=os.fstat(dirfd);b=directory.lstat()
    need(directory.parent==Path("/tmp") and directory.resolve()==directory and directory.name.startswith("smarton-preliminary-identity-intent-") and stat.S_ISDIR(a.st_mode) and stat.S_ISDIR(b.st_mode)
        and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,*inode)
        and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode),b.st_dev,b.st_ino)==(0,0,0o700,*inode)
        and fcntl.fcntl(dirfd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    return a

def _fixed_intent_stat(dirfd,name,inode):
    need(name in _INTENT_NAMES)
    a=os.stat(name,dir_fd=dirfd,follow_symlinks=False)
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink,a.st_dev,a.st_ino)==(0,0,0o400,1,*inode))
    return a

def _intent_file(directory,dirfd,directory_inode,name,raw,created):
    need(name in _INTENT_NAMES and name not in created)
    _verify_intent_directory(directory,dirfd,directory_inode)
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400,dir_fd=dirfd)
    try:
        # Capture the actual created inode immediately, before any write or
        # subsequent validation that can fail. Never infer ownership by name.
        a=os.fstat(fd);created[name]=(a.st_dev,a.st_ino)
        _verify_intent_directory(directory,dirfd,directory_inode)
        _fixed_intent_stat(dirfd,name,created[name])
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
        _verify_intent_directory(directory,dirfd,directory_inode)
        _fixed_intent_stat(dirfd,name,created[name]);os.fsync(dirfd)
    finally:os.close(fd)
    _verify_intent_directory(directory,dirfd,directory_inode)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=dirfd)
    try:
        a=os.fstat(fd);b=_fixed_intent_stat(dirfd,name,created[name])
        stable=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(fd>=3 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY and stable(a)==stable(b) and os.pread(fd,len(raw)+1,0)==raw and stable(a)==stable(os.fstat(fd))==stable(_fixed_intent_stat(dirfd,name,created[name])))
        _verify_intent_directory(directory,dirfd,directory_inode)
        return fd,created[name]
    except BaseException:os.close(fd);raise

def _prepare_identity_intent_pair():
    preliminary_gate()
    from tests.deploy.current115_product_test_post_start_a01_identity_custody import CUSTODY,validate_intent
    need(not os.path.lexists(CUSTODY))
    directory=Path(tempfile.mkdtemp(prefix="smarton-preliminary-identity-intent-",dir="/tmp"));directory.chmod(0o700)
    a=directory.lstat();inode=(a.st_dev,a.st_ino)
    dirfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    created={};fds=[]
    try:
        _verify_intent_directory(directory,dirfd,inode)
        raw=identity_preliminary_intent(REVIEWED_PRELIMINARY_RECIPE_SHA,int(time.time()));pin=(digest(raw)+"\n").encode("ascii")
        validate_intent(raw,expected_intent_sha=digest(raw),expected_recipe_sha=REVIEWED_PRELIMINARY_RECIPE_SHA,now=int(time.time()))
        fd,ino=_intent_file(directory,dirfd,inode,"identity-intent.json",raw,created);fds.append(fd)
        pinfd,pinino=_intent_file(directory,dirfd,inode,"identity-intent.pin",pin,created);fds.append(pinfd)
        need(fd!=pinfd and ino!=pinino and set(created)==_INTENT_NAMES)
        _verify_intent_directory(directory,dirfd,inode)
        return _IdentityIntentFDPair(directory,inode,dirfd,fd,pinfd,ino,pinino)
    except BaseException:
        for fd in fds:os.close(fd)
        try:_retire_intent_directory(directory,dirfd,inode,created)
        finally:os.close(dirfd)
        raise

def _retire_intent_directory(directory,dirfd,inode,created):
    _verify_intent_directory(directory,dirfd,inode)
    need(type(created) is dict and set(created)<=_INTENT_NAMES and all(type(v) is tuple and len(v)==2 for v in created.values()))
    # An unrecorded name (including a partially created but unobserved
    # inode) is foreign for cleanup purposes. Preserve HOLD, never guess.
    need(set(os.listdir(dirfd))==set(created))
    _verify_intent_directory(directory,dirfd,inode)
    for name in sorted(created):
        _verify_intent_directory(directory,dirfd,inode)
        _fixed_intent_stat(dirfd,name,created[name])
    for name in sorted(created):
        _verify_intent_directory(directory,dirfd,inode)
        _fixed_intent_stat(dirfd,name,created[name])
        os.unlink(name,dir_fd=dirfd)
        try:os.stat(name,dir_fd=dirfd,follow_symlinks=False)
        except FileNotFoundError:pass
        else:need(False)
        _verify_intent_directory(directory,dirfd,inode);os.fsync(dirfd)
    need(not os.listdir(dirfd));os.fsync(dirfd)
    _verify_intent_directory(directory,dirfd,inode)
    directory.rmdir()
    need(not os.path.lexists(directory) and os.fstat(dirfd).st_nlink==0)

def _retire_identity_intent_pair(pair,process):
    from tests.deploy.current115_product_test_post_start_a01_identity_custody import CUSTODY
    # No success or removal while the exact child remains live or actual new
    # custody is present. Unknown custody is never deleted by this launcher.
    need(type(pair) is _IdentityIntentFDPair and (process is None or process.poll() is not None) and not os.path.lexists(CUSTODY))
    _verify_intent_directory(pair.directory,pair.directory_fd,pair.directory_inode)
    created={"identity-intent.json":pair.intent_inode,"identity-intent.pin":pair.pin_inode}
    for fd,ino in ((pair.intent_fd,pair.intent_inode),(pair.pin_fd,pair.pin_inode)):
        a=os.fstat(fd);need((a.st_dev,a.st_ino)==ino)
    try:
        for fd in (pair.intent_fd,pair.pin_fd):os.close(fd)
        _retire_intent_directory(pair.directory,pair.directory_fd,pair.directory_inode,created)
    finally:os.close(pair.directory_fd)

def fresh_evidence_gate():
    revalidation_gate()
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import gate as evidence_gate
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import reviewed_recipe_manifest_sha
    evidence_gate()
    need(bool(REVIEWED_FRESH_EVIDENCE_LAUNCHER_PINS) and {FRESH_EVIDENCE_LAUNCHER,FRESH_EVIDENCE_ENTRY,FRESH_EVIDENCE_MODE,FRESH_EVIDENCE_OBSERVER,FRESH_ISSUER_ONLY,FRESH_EVIDENCE_INSTALLER,ISSUER,SETUP,SUPERVISOR}.issubset({p for p,_ in REVIEWED_FRESH_EVIDENCE_LAUNCHER_PINS}))
    for path,want in REVIEWED_FRESH_EVIDENCE_LAUNCHER_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    need(type(REVIEWED_FRESH_EVIDENCE_RECIPE_SHA) is str and re.fullmatch(r"[a-f0-9]{64}",REVIEWED_FRESH_EVIDENCE_RECIPE_SHA) is not None and reviewed_recipe_manifest_sha()==REVIEWED_FRESH_EVIDENCE_RECIPE_SHA)

def fresh_evidence_intent(recipe_sha,now):
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import INTENT_PURPOSE,INTENT_ACTION,INTENT_ACTOR,validate_fresh_evidence_intent
    need(type(recipe_sha) is str and re.fullmatch(r"[a-f0-9]{64}",recipe_sha) is not None and type(now) is int)
    raw=canonical(dict(purpose=INTENT_PURPOSE,action=INTENT_ACTION,observer_actor=INTENT_ACTOR,tenant="product-test-tenant",reviewed_recipe_manifest_sha=recipe_sha,expires_at=now+900,fixture_only=True,read_only_evidence_only=True,execution_authorized=False,identity_authorized=False,signing_authorized=False,issuance_authorized=False,provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False,role_authorized=False,reviewer_authorized=False,consent_authorized=False))
    need(validate_fresh_evidence_intent(raw,expected_sha=digest(raw),expected_recipe_sha=recipe_sha,now=now).execution_authorized is False)
    return raw

@dataclass(frozen=True,slots=True,repr=False)
class _FreshEvidenceIntentFDPair:
    directory:Path
    directory_inode:tuple
    directory_fd:int
    intent_fd:int
    pin_fd:int
    intent_inode:tuple
    pin_inode:tuple

_EVIDENCE_INTENT_NAMES=frozenset(("evidence-intent.json","evidence-intent.pin"))

def _verify_evidence_intent_directory(directory,dirfd,inode):
    a=os.fstat(dirfd);b=directory.lstat()
    need(directory.parent==Path("/tmp") and directory.resolve()==directory and directory.name.startswith("smarton-fresh-issuer-evidence-intent-") and stat.S_ISDIR(a.st_mode) and stat.S_ISDIR(b.st_mode)
        and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,*inode)
        and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode),b.st_dev,b.st_ino)==(0,0,0o700,*inode)
        and fcntl.fcntl(dirfd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    return a

def _fixed_evidence_intent_stat(dirfd,name,inode):
    need(name in _EVIDENCE_INTENT_NAMES)
    a=os.stat(name,dir_fd=dirfd,follow_symlinks=False)
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink,a.st_dev,a.st_ino)==(0,0,0o400,1,*inode))
    return a

def _evidence_intent_file(directory,dirfd,directory_inode,name,raw,created):
    need(name in _EVIDENCE_INTENT_NAMES and name not in created)
    _verify_evidence_intent_directory(directory,dirfd,directory_inode)
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400,dir_fd=dirfd)
    try:
        # Capture the actual created inode immediately, before any write or
        # subsequent validation that can fail. Never infer ownership by name.
        a=os.fstat(fd);created[name]=(a.st_dev,a.st_ino)
        _verify_evidence_intent_directory(directory,dirfd,directory_inode)
        _fixed_evidence_intent_stat(dirfd,name,created[name])
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
        _verify_evidence_intent_directory(directory,dirfd,directory_inode)
        _fixed_evidence_intent_stat(dirfd,name,created[name]);os.fsync(dirfd)
    finally:os.close(fd)
    _verify_evidence_intent_directory(directory,dirfd,directory_inode)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=dirfd)
    try:
        a=os.fstat(fd);b=_fixed_evidence_intent_stat(dirfd,name,created[name])
        stable=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(fd>=3 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY and stable(a)==stable(b) and os.pread(fd,len(raw)+1,0)==raw and stable(a)==stable(os.fstat(fd))==stable(_fixed_evidence_intent_stat(dirfd,name,created[name])))
        _verify_evidence_intent_directory(directory,dirfd,directory_inode)
        return fd,created[name]
    except BaseException:os.close(fd);raise

def _prepare_fresh_evidence_intent_pair():
    fresh_evidence_gate()
    from tests.deploy.current115_product_test_post_start_a01_identity_custody import CUSTODY
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import validate_fresh_evidence_intent
    need(not os.path.lexists(CUSTODY))
    directory=Path(tempfile.mkdtemp(prefix="smarton-fresh-issuer-evidence-intent-",dir="/tmp"));directory.chmod(0o700)
    a=directory.lstat();inode=(a.st_dev,a.st_ino)
    dirfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    created={};fds=[]
    try:
        _verify_evidence_intent_directory(directory,dirfd,inode)
        raw=fresh_evidence_intent(REVIEWED_FRESH_EVIDENCE_RECIPE_SHA,int(time.time()));pin=(digest(raw)+"\n").encode("ascii")
        validate_fresh_evidence_intent(raw,expected_sha=digest(raw),expected_recipe_sha=REVIEWED_FRESH_EVIDENCE_RECIPE_SHA,now=int(time.time()))
        fd,ino=_evidence_intent_file(directory,dirfd,inode,"evidence-intent.json",raw,created);fds.append(fd)
        pinfd,pinino=_evidence_intent_file(directory,dirfd,inode,"evidence-intent.pin",pin,created);fds.append(pinfd)
        need(fd!=pinfd and ino!=pinino and set(created)==_EVIDENCE_INTENT_NAMES)
        _verify_evidence_intent_directory(directory,dirfd,inode)
        return _FreshEvidenceIntentFDPair(directory,inode,dirfd,fd,pinfd,ino,pinino)
    except BaseException:
        for fd in fds:os.close(fd)
        try:_retire_evidence_intent_directory(directory,dirfd,inode,created)
        finally:os.close(dirfd)
        raise

def _retire_evidence_intent_directory(directory,dirfd,inode,created):
    _verify_evidence_intent_directory(directory,dirfd,inode)
    need(type(created) is dict and set(created)<=_EVIDENCE_INTENT_NAMES and all(type(v) is tuple and len(v)==2 for v in created.values()))
    # An unrecorded name (including a partially created but unobserved
    # inode) is foreign for cleanup purposes. Preserve HOLD, never guess.
    need(set(os.listdir(dirfd))==set(created))
    _verify_evidence_intent_directory(directory,dirfd,inode)
    for name in sorted(created):
        _verify_evidence_intent_directory(directory,dirfd,inode)
        _fixed_evidence_intent_stat(dirfd,name,created[name])
    for name in sorted(created):
        _verify_evidence_intent_directory(directory,dirfd,inode)
        _fixed_evidence_intent_stat(dirfd,name,created[name])
        os.unlink(name,dir_fd=dirfd)
        try:os.stat(name,dir_fd=dirfd,follow_symlinks=False)
        except FileNotFoundError:pass
        else:need(False)
        _verify_evidence_intent_directory(directory,dirfd,inode);os.fsync(dirfd)
    need(not os.listdir(dirfd));os.fsync(dirfd)
    _verify_evidence_intent_directory(directory,dirfd,inode)
    directory.rmdir()
    need(not os.path.lexists(directory) and os.fstat(dirfd).st_nlink==0)

def _retire_fresh_evidence_intent_pair(pair,process):
    from tests.deploy.current115_product_test_post_start_a01_identity_custody import CUSTODY
    # No success or removal while the exact child remains live or actual new
    # custody is present. Unknown custody is never deleted by this launcher.
    need(type(pair) is _FreshEvidenceIntentFDPair and (process is None or process.poll() is not None) and not os.path.lexists(CUSTODY))
    _verify_evidence_intent_directory(pair.directory,pair.directory_fd,pair.directory_inode)
    created={"evidence-intent.json":pair.intent_inode,"evidence-intent.pin":pair.pin_inode}
    for fd,ino in ((pair.intent_fd,pair.intent_inode),(pair.pin_fd,pair.pin_inode)):
        a=os.fstat(fd);need((a.st_dev,a.st_ino)==ino)
    try:
        for fd in (pair.intent_fd,pair.pin_fd):os.close(fd)
        _retire_evidence_intent_directory(pair.directory,pair.directory_fd,pair.directory_inode,created)
    finally:os.close(pair.directory_fd)

def _evidence_supervisor_cleanup_known(attempted,process,result):
    need(type(attempted) is bool)
    if not attempted:return process is None and result is None
    return process is not None and type(result) is int and result==0 and process.poll()==0

def _fresh_evidence_instruction_directory():
    d=Path(tempfile.mkdtemp(prefix="smarton-explicit-fresh-evidence-fixture-",dir="/tmp"));a=d.lstat()
    fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);inode=(a.st_dev,a.st_ino)
    try:
        _verify_fresh_evidence_instruction_directory(d,fd,inode)
        return d,fd,inode
    except BaseException:os.close(fd);raise

def _verify_fresh_evidence_instruction_directory(d,fd,inode):
    a=d.lstat();b=os.fstat(fd)
    need(d.parent==Path("/tmp") and d.resolve()==d and d.name.startswith("smarton-explicit-fresh-evidence-fixture-") and stat.S_ISDIR(a.st_mode) and stat.S_ISDIR(b.st_mode)
        and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,*inode)==(b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode),b.st_dev,b.st_ino))
def _evidence_root_instruction_stat(dirfd,inode):
    a=os.stat("root-instruction.json",dir_fd=dirfd,follow_symlinks=False)
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink,a.st_dev,a.st_ino)==(0,0,0o400,1,*inode))
    return a

def _retire_fresh_evidence_instruction_directory(directory,created):
    d,fd,inode=directory
    try:
        _verify_fresh_evidence_instruction_directory(d,fd,inode)
        need(set(os.listdir(fd))==({"root-instruction.json"} if created is not None else set()))
        if created is not None:
            _evidence_root_instruction_stat(fd,created)
            _verify_fresh_evidence_instruction_directory(d,fd,inode)
            os.unlink("root-instruction.json",dir_fd=fd);os.fsync(fd)
        need(not os.listdir(fd));_verify_fresh_evidence_instruction_directory(d,fd,inode)
        d.rmdir();need(not os.path.lexists(d) and os.fstat(fd).st_nlink==0)
    finally:os.close(fd)

def _preliminary_instruction_directory():
    d=Path(tempfile.mkdtemp(prefix="smarton-explicit-preliminary-fixture-",dir="/tmp"));a=d.lstat()
    fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);inode=(a.st_dev,a.st_ino)
    try:
        _verify_preliminary_instruction_directory(d,fd,inode)
        return d,fd,inode
    except BaseException:os.close(fd);raise

def _verify_preliminary_instruction_directory(d,fd,inode):
    a=d.lstat();b=os.fstat(fd)
    need(d.parent==Path("/tmp") and d.resolve()==d and d.name.startswith("smarton-explicit-preliminary-fixture-") and stat.S_ISDIR(a.st_mode) and stat.S_ISDIR(b.st_mode)
        and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,*inode)==(b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode),b.st_dev,b.st_ino))
def _retire_preliminary_instruction_directory(directory,created):
    d,fd,inode=directory
    try:
        _verify_preliminary_instruction_directory(d,fd,inode)
        need(set(os.listdir(fd))==({"root-instruction.json"} if created is not None else set()))
        if created is not None:
            _evidence_root_instruction_stat(fd,created)
            _verify_preliminary_instruction_directory(d,fd,inode)
            os.unlink("root-instruction.json",dir_fd=fd);os.fsync(fd)
        need(not os.listdir(fd));_verify_preliminary_instruction_directory(d,fd,inode)
        d.rmdir();need(not os.path.lexists(d) and os.fstat(fd).st_nlink==0)
    finally:os.close(fd)

def _launch_once(phase1_only,retired_revalidation=False,identity_preliminary=False,evidence_only=False):
    gate();need(type(phase1_only) is bool and type(retired_revalidation) is bool and type(identity_preliminary) is bool and type(evidence_only) is bool and (not retired_revalidation or phase1_only) and (not identity_preliminary or retired_revalidation) and (not evidence_only or (retired_revalidation and not identity_preliminary)))
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import require_evidence_mode
    require_evidence_mode(evidence_only)
    if evidence_only:fresh_evidence_gate()
    else:need(not REVIEWED_FRESH_EVIDENCE_LAUNCHER_PINS and REVIEWED_FRESH_EVIDENCE_RECIPE_SHA is None)
    from tests.deploy.current115_product_test_phase1_retired_revalidation import require_revalidation_mode
    require_revalidation_mode(retired_revalidation)
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import require_preliminary_mode
    require_preliminary_mode(identity_preliminary)
    if identity_preliminary:preliminary_gate()
    else:
        require_preliminary_mode(False)
        need(not REVIEWED_PRELIMINARY_LAUNCHER_PINS and REVIEWED_PRELIMINARY_RECIPE_SHA is None)
    if retired_revalidation:revalidation_gate()
    else:need(not REVIEWED_REVALIDATION_LAUNCHER_PINS)
    if phase1_only:phase1_gate()
    else:
        from tests.deploy.current115_product_test_phase1_handoff import require_mode
        require_mode(False);need(not REVIEWED_PHASE1_LAUNCHER_PINS)
    need(not os.path.lexists(CUSTODY));raw=instruction(REVIEWED_FIXTURE_RECIPE_SHA,int(time.time()));validate_instruction(raw,digest(raw),REVIEWED_FIXTURE_RECIPE_SHA,int(time.time()))
    result=None;process=None;pair=None;supervisor_attempted=False;evidence_instruction=None;evidence_instruction_inode=None;permit_attempted=False;permit_retired=False
    try:
        if evidence_only:pair=_prepare_fresh_evidence_intent_pair()
        elif identity_preliminary:pair=_prepare_identity_intent_pair()
        if evidence_only:evidence_instruction=_fresh_evidence_instruction_directory()
        elif identity_preliminary:evidence_instruction=_preliminary_instruction_directory()
        with (nullcontext(str(evidence_instruction[0])) if evidence_only or identity_preliminary else tempfile.TemporaryDirectory(prefix="smarton-explicit-continued-fixture-")) as td:
            d=Path(td);p=d/"root-instruction.json"
            if not evidence_only and not identity_preliminary:d.chmod(0o700)
            if evidence_only or identity_preliminary:
                (_verify_preliminary_instruction_directory if identity_preliminary else _verify_fresh_evidence_instruction_directory)(*evidence_instruction)
                fd=os.open("root-instruction.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400,dir_fd=evidence_instruction[1])
            else:fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
            try:
                if evidence_only or identity_preliminary:
                    a=os.fstat(fd);evidence_instruction_inode=(a.st_dev,a.st_ino)
                    _evidence_root_instruction_stat(evidence_instruction[1],evidence_instruction_inode)
                with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
            finally:os.close(fd)
            try:
                if evidence_only or identity_preliminary:
                    (_verify_preliminary_instruction_directory if identity_preliminary else _verify_fresh_evidence_instruction_directory)(*evidence_instruction)
                    fd=os.open("root-instruction.json",os.O_RDONLY|os.O_NOFOLLOW,dir_fd=evidence_instruction[1])
                else:fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
                try:
                    if evidence_only or identity_preliminary:
                        a=os.fstat(fd);need((a.st_dev,a.st_ino)==evidence_instruction_inode);_evidence_root_instruction_stat(evidence_instruction[1],evidence_instruction_inode)
                    if evidence_only or identity_preliminary:permit_attempted=True
                    prepared=subprocess.run([sys.executable,"-B",str(ROOT/ISSUER),"--operation","prepare","--instruction-fd",str(fd),"--expected-instruction-sha",digest(raw)],pass_fds=(fd,),capture_output=True,timeout=30)
                finally:os.close(fd)
                need(prepared.returncode==0 and re.fullmatch(rb"[a-f0-9]{64}\n",prepared.stdout) is not None)
                a=CUSTODY.lstat();need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and (CUSTODY/"policy-key.pin").read_bytes()==prepared.stdout)
                print("EXPLICIT_ROOT_SYNTHETIC_INSTRUCTION_PREPARED_ONCE",flush=True)
                # Root fixture process starts customer supervisor only after the
                # actual independent issuer prepared custody. No retry or key
                # access from launcher. Fixed supervisor emits redacted checks.
                if evidence_only:
                    need(type(pair) is _FreshEvidenceIntentFDPair)
                    supervisor_attempted=True
                    process=subprocess.Popen([sys.executable,"-B",str(ROOT/FRESH_EVIDENCE_ENTRY),"--intent-fd",str(pair.intent_fd),"--intent-pin-fd",str(pair.pin_fd)],pass_fds=(pair.intent_fd,pair.pin_fd),start_new_session=True)
                elif pair is not None:
                    need(type(pair) is _IdentityIntentFDPair)
                    supervisor_attempted=True
                    process=subprocess.Popen([sys.executable,"-B",str(ROOT/PRELIMINARY_ENTRY),"--intent-fd",str(pair.intent_fd),"--intent-pin-fd",str(pair.pin_fd)],pass_fds=(pair.intent_fd,pair.pin_fd),start_new_session=True)
                else:process=subprocess.Popen([sys.executable,"-B",str(ROOT/REVALIDATION_ENTRY if retired_revalidation else ROOT/PHASE1_ENTRY if phase1_only else ROOT/SUPERVISOR)],start_new_session=True)
                result=_wait_supervisor(process)
            finally:
                # Never claim cleanup or retire keys needed by a still-live
                # supervised child. Actual business cleanup is its own terminal.
                need(process is None or process.poll() is not None)
                if evidence_only or identity_preliminary:need(_evidence_supervisor_cleanup_known(supervisor_attempted,process,result))
                need(_retire_owned_custody(raw));permit_retired=True;print("EXPLICIT_SYNTHETIC_PERMIT_CUSTODY_RETIRED",flush=True)
    finally:
        if evidence_only:
            # Unknown/failed exact supervisor outcome may conceal a live
            # observer. Preserve both intent and permit custody (including
            # the owned original instruction), no cleanup-success assertion.
            need(_evidence_supervisor_cleanup_known(supervisor_attempted,process,result))
            need((not permit_attempted or permit_retired) and not os.path.lexists(CUSTODY))
            if evidence_instruction is not None:_retire_fresh_evidence_instruction_directory(evidence_instruction,evidence_instruction_inode)
            if pair is not None:_retire_fresh_evidence_intent_pair(pair,process)
        elif identity_preliminary:
            need(_evidence_supervisor_cleanup_known(supervisor_attempted,process,result))
            need((not permit_attempted or permit_retired) and not os.path.lexists(CUSTODY))
            from tests.deploy.current115_product_test_post_start_a01_identity_custody import CUSTODY as PRELIMINARY_IDENTITY_CUSTODY
            need(not os.path.lexists(PRELIMINARY_IDENTITY_CUSTODY))
            if evidence_instruction is not None:_retire_preliminary_instruction_directory(evidence_instruction,evidence_instruction_inode)
            if pair is not None:_retire_identity_intent_pair(pair,process)
        elif pair is not None:_retire_identity_intent_pair(pair,process)
    need(result==0)
def launch_once():return _launch_once(False)

def launch_phase1_once():
    phase1_gate()
    return _launch_once(True)

def launch_retired_revalidation_once():
    revalidation_gate()
    return _launch_once(True,retired_revalidation=True)

def launch_identity_preliminary_once():
    preliminary_gate()
    return _launch_once(True,retired_revalidation=True,identity_preliminary=True)

def launch_fresh_evidence_once():
    fresh_evidence_gate()
    return _launch_once(True,retired_revalidation=True,evidence_only=True)

if __name__=="__main__":
    try:need(len(sys.argv)==1);launch_once()
    except Exception:print("EXPLICIT_CONTINUED_FIXTURE_LAUNCHER_HOLD",file=sys.stderr,flush=True);raise SystemExit(78)
