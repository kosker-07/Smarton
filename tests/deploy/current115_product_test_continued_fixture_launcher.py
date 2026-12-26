"""Separate explicit root-reviewed one-shot synthetic fixture launcher.
Only prepares the fixed source-review-approved instruction via independent
permit issuer before running new customer supervisor. Never signs a policy,
generates authority keys itself, creates a customer/request/role or accepts
caller-selected actor/action/binding. Default HOLD and no production.
"""
from hashlib import sha1,sha256
from dataclasses import dataclass
import fcntl
from pathlib import Path
import json,os,re,signal,stat,subprocess,sys,tempfile,time
from tests.deploy.current115_product_test_continued_permit_issuer import (
 CUSTODY,PREPARED_FILES,REVIEWED_PERMIT_ISSUER_PINS,INSTRUCTION_PURPOSE,ACTION,recipe_manifest_sha,validate_instruction
)
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_FIXTURE_LAUNCHER_PINS=()
REVIEWED_FIXTURE_RECIPE_SHA=None
REVIEWED_PHASE1_LAUNCHER_PINS=()
REVIEWED_REVALIDATION_LAUNCHER_PINS=()
REVIEWED_PRELIMINARY_LAUNCHER_PINS=()
REVIEWED_PRELIMINARY_RECIPE_SHA=None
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

def preliminary_gate():
    revalidation_gate()
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import gate as handoff_gate
    from tests.deploy.current115_product_test_post_start_a01_identity_provenance import _reviewed_recipe_manifest
    handoff_gate()
    need(bool(REVIEWED_PRELIMINARY_LAUNCHER_PINS) and {PRELIMINARY_LAUNCHER,PRELIMINARY_ENTRY,PRELIMINARY_HANDOFF,PRELIMINARY_PROVENANCE,PRELIMINARY_CUSTODY,ISSUER,SUPERVISOR}.issubset({p for p,_ in REVIEWED_PRELIMINARY_LAUNCHER_PINS}))
    for path,want in REVIEWED_PRELIMINARY_LAUNCHER_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    need(type(REVIEWED_PRELIMINARY_RECIPE_SHA) is str and re.fullmatch(r"[a-f0-9]{64}",REVIEWED_PRELIMINARY_RECIPE_SHA) is not None and _reviewed_recipe_manifest()==REVIEWED_PRELIMINARY_RECIPE_SHA)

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
    intent_fd:int
    pin_fd:int
    intent_inode:tuple
    pin_inode:tuple

def _intent_file(directory,name,raw):
    p=directory/name;fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);b=p.lstat();stable=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(fd>=3 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY and stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and stable(a)==stable(b) and os.pread(fd,len(raw)+1,0)==raw and stable(a)==stable(os.fstat(fd))==stable(p.lstat()))
        return fd,(a.st_dev,a.st_ino)
    except BaseException:os.close(fd);raise

def _prepare_identity_intent_pair():
    preliminary_gate()
    from tests.deploy.current115_product_test_post_start_a01_identity_custody import CUSTODY,validate_intent
    need(not os.path.lexists(CUSTODY))
    directory=Path(tempfile.mkdtemp(prefix="smarton-preliminary-identity-intent-",dir="/tmp"));directory.chmod(0o700)
    a=directory.lstat();need(directory.parent==Path("/tmp") and directory.resolve()==directory and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    fds=[]
    try:
        raw=identity_preliminary_intent(REVIEWED_PRELIMINARY_RECIPE_SHA,int(time.time()));pin=(digest(raw)+"\n").encode("ascii")
        validate_intent(raw,expected_intent_sha=digest(raw),expected_recipe_sha=REVIEWED_PRELIMINARY_RECIPE_SHA,now=int(time.time()))
        fd,ino=_intent_file(directory,"identity-intent.json",raw);fds.append(fd)
        pinfd,pinino=_intent_file(directory,"identity-intent.pin",pin);fds.append(pinfd)
        need(fd!=pinfd and ino!=pinino)
        return _IdentityIntentFDPair(directory,(a.st_dev,a.st_ino),fd,pinfd,ino,pinino)
    except BaseException:
        for fd in fds:os.close(fd)
        # Exact owned partial creation only; unknown inventory is HOLD.
        _retire_intent_directory(directory,(a.st_dev,a.st_ino),None)
        raise

def _retire_intent_directory(directory,inode,pair):
    a=directory.lstat();need(directory.parent==Path("/tmp") and directory.resolve()==directory and directory.name.startswith("smarton-preliminary-identity-intent-") and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,*inode))
    names=set(os.listdir(directory));expected={"identity-intent.json","identity-intent.pin"}
    need(names<=expected and (pair is None or names==expected))
    expected_inodes={} if pair is None else {"identity-intent.json":pair.intent_inode,"identity-intent.pin":pair.pin_inode}
    for name in sorted(names):
        p=directory/name;b=p.lstat();need(stat.S_ISREG(b.st_mode) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode),b.st_nlink)==(0,0,0o400,1))
        if pair is not None:need((b.st_dev,b.st_ino)==expected_inodes[name])
    for name in sorted(names):(directory/name).unlink()
    directory.rmdir();need(not os.path.lexists(directory))

def _retire_identity_intent_pair(pair,process):
    from tests.deploy.current115_product_test_post_start_a01_identity_custody import CUSTODY
    # No success or removal while the exact child remains live or actual new
    # custody is present. Unknown custody is never deleted by this launcher.
    need(type(pair) is _IdentityIntentFDPair and (process is None or process.poll() is not None) and not os.path.lexists(CUSTODY))
    for fd,ino in ((pair.intent_fd,pair.intent_inode),(pair.pin_fd,pair.pin_inode)):
        a=os.fstat(fd);need((a.st_dev,a.st_ino)==ino);os.close(fd)
    _retire_intent_directory(pair.directory,pair.directory_inode,pair)

def _launch_once(phase1_only,retired_revalidation=False,identity_preliminary=False):
    gate();need(type(phase1_only) is bool and type(retired_revalidation) is bool and type(identity_preliminary) is bool and (not retired_revalidation or phase1_only) and (not identity_preliminary or retired_revalidation))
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
    result=None;process=None;pair=None
    try:
        if identity_preliminary:pair=_prepare_identity_intent_pair()
        with tempfile.TemporaryDirectory(prefix="smarton-explicit-continued-fixture-") as td:
            d=Path(td);d.chmod(0o700);p=d/"root-instruction.json";fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
            try:
                with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
            finally:os.close(fd)
            try:
                fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
                try:
                    prepared=subprocess.run([sys.executable,"-B",str(ROOT/ISSUER),"--operation","prepare","--instruction-fd",str(fd),"--expected-instruction-sha",digest(raw)],pass_fds=(fd,),capture_output=True,timeout=30)
                finally:os.close(fd)
                need(prepared.returncode==0 and re.fullmatch(rb"[a-f0-9]{64}\n",prepared.stdout) is not None)
                a=CUSTODY.lstat();need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and (CUSTODY/"policy-key.pin").read_bytes()==prepared.stdout)
                print("EXPLICIT_ROOT_SYNTHETIC_INSTRUCTION_PREPARED_ONCE",flush=True)
                # Root fixture process starts customer supervisor only after the
                # actual independent issuer prepared custody. No retry or key
                # access from launcher. Fixed supervisor emits redacted checks.
                if pair is not None:
                    need(type(pair) is _IdentityIntentFDPair)
                    process=subprocess.Popen([sys.executable,"-B",str(ROOT/PRELIMINARY_ENTRY),"--intent-fd",str(pair.intent_fd),"--intent-pin-fd",str(pair.pin_fd)],pass_fds=(pair.intent_fd,pair.pin_fd),start_new_session=True)
                else:process=subprocess.Popen([sys.executable,"-B",str(ROOT/REVALIDATION_ENTRY if retired_revalidation else ROOT/PHASE1_ENTRY if phase1_only else ROOT/SUPERVISOR)],start_new_session=True)
                result=_wait_supervisor(process)
            finally:
                # Never claim cleanup or retire keys needed by a still-live
                # supervised child. Actual business cleanup is its own terminal.
                need(process is None or process.poll() is not None)
                need(_retire_owned_custody(raw));print("EXPLICIT_SYNTHETIC_PERMIT_CUSTODY_RETIRED",flush=True)
    finally:
        if pair is not None:_retire_identity_intent_pair(pair,process)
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

if __name__=="__main__":
    try:need(len(sys.argv)==1);launch_once()
    except Exception:print("EXPLICIT_CONTINUED_FIXTURE_LAUNCHER_HOLD",file=sys.stderr,flush=True);raise SystemExit(78)
