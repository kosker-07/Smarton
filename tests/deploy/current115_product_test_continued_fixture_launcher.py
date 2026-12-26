"""Separate explicit root-reviewed one-shot synthetic fixture launcher.
Only prepares the fixed source-review-approved instruction via independent
permit issuer before running new customer supervisor. Never signs a policy,
generates authority keys itself, creates a customer/request/role or accepts
caller-selected actor/action/binding. Default HOLD and no production.
"""
from hashlib import sha1,sha256
from pathlib import Path
import json,os,re,signal,stat,subprocess,sys,tempfile,time
from tests.deploy.current115_product_test_continued_permit_issuer import (
 CUSTODY,PREPARED_FILES,REVIEWED_PERMIT_ISSUER_PINS,INSTRUCTION_PURPOSE,ACTION,recipe_manifest_sha,validate_instruction
)
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_FIXTURE_LAUNCHER_PINS=(
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","cda2888d5ddc4128881a89992f6e13fddd8f4b90"),
    ("tests/deploy/current115_product_test_continued_authorizer.py","1db67d37a102906c08e3edbdcfbd45aef17222ad"),
    ("tests/deploy/current115_product_test_owner_current_signer.py","27043b33af25c3d885378ff9c199b02397e0f22e"),
    ("tests/deploy/current115_product_test_continued_signer_setup.py","2cf0130116d3a2ad7fba1c7c96a7677a45abd4f1"),
    ("tests/deploy/current115_product_test_continued_supervisor.py","f877440926cf23a6685ebb759d2014c205fb3bf9"),
    ("tests/deploy/current115_product_test_owner_current_panel.py","325f359dea26fc2e13f4c636b7cb218115966932"),
    ("tests/deploy/current115_product_test_live_owner_current_continuation.py","fefff2b3d814eb39f6ee7f43d3a27e10c54ad34a"),
    ("tests/deploy/current115_product_test_continued_host.py","f40143e8410014062886c0c1891082259edff619"),
    ("tests/deploy/current115_product_test_continued_phase_host.py","1f74a559db3340c7585b6f4d98795deb59df1445"),
    ("tests/deploy/current115_product_test_continued_runtime_profile.py","7a836cc2e2c05a600145cbc16c11ae5c431a002e"),
    ("tests/deploy/current115_product_test_private_phase_relay.py","d226da82b03bbac15d6ed6218978ec279e0c16ee"),
    ("deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json","625089199faa525489f965122324b4d1ace72af3"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
)
REVIEWED_FIXTURE_RECIPE_SHA="127c6e11f937886cc7cfecd73e4015ae7c8d0bb5070ff8eb0a3cd7bc6bc6a67b"
REVIEWED_PHASE1_LAUNCHER_PINS=(
    ("tests/deploy/current115_product_test_phase1_fixture_launcher.py","9ef38f83f7c6ae02789125e5b300e484be55c9b7"),
    ("tests/deploy/current115_product_test_phase1_fixture_entry.py","da5ce26580bbae81bc927154712213793b5af2f6"),
    ("tests/deploy/current115_product_test_phase1_handoff.py","f68a64e685acf3a363d1214c0c463dc889ecf7c6"),
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","cda2888d5ddc4128881a89992f6e13fddd8f4b90"),
    ("tests/deploy/current115_product_test_continued_supervisor.py","f877440926cf23a6685ebb759d2014c205fb3bf9"),
)
REVIEWED_REVALIDATION_LAUNCHER_PINS=(
    ("tests/deploy/current115_product_test_phase1_retired_revalidation_launcher.py","b2574782d919d0b0737b0707ab9fb2aa3153c444"),
    ("tests/deploy/current115_product_test_phase1_retired_revalidation_entry.py","e62f8c2a1d8db0dc9dffee819d023875a1502fa0"),
    ("tests/deploy/current115_product_test_phase1_retired_revalidation.py","c02310ab102b61ea4bcb8147cbc3f4a98cce71d9"),
    ("tests/deploy/current115_product_test_old_public_custody.py","68005368a0b394ef3378c4f5d5adc966ce25fa2b"),
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","cda2888d5ddc4128881a89992f6e13fddd8f4b90"),
    ("tests/deploy/current115_product_test_continued_signer_setup.py","2cf0130116d3a2ad7fba1c7c96a7677a45abd4f1"),
    ("tests/deploy/current115_product_test_continued_supervisor.py","f877440926cf23a6685ebb759d2014c205fb3bf9"),
)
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

def _launch_once(phase1_only,retired_revalidation=False):
    gate();need(type(phase1_only) is bool and type(retired_revalidation) is bool and (not retired_revalidation or phase1_only))
    from tests.deploy.current115_product_test_phase1_retired_revalidation import require_revalidation_mode
    require_revalidation_mode(retired_revalidation)
    if retired_revalidation:revalidation_gate()
    else:need(not REVIEWED_REVALIDATION_LAUNCHER_PINS)
    if phase1_only:phase1_gate()
    else:
        from tests.deploy.current115_product_test_phase1_handoff import require_mode
        require_mode(False);need(not REVIEWED_PHASE1_LAUNCHER_PINS)
    need(not os.path.lexists(CUSTODY));raw=instruction(REVIEWED_FIXTURE_RECIPE_SHA,int(time.time()));validate_instruction(raw,digest(raw),REVIEWED_FIXTURE_RECIPE_SHA,int(time.time()))
    result=None;process=None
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
            process=subprocess.Popen([sys.executable,"-B",str(ROOT/REVALIDATION_ENTRY if retired_revalidation else ROOT/PHASE1_ENTRY if phase1_only else ROOT/SUPERVISOR)],start_new_session=True)
            result=_wait_supervisor(process)
        finally:
            # Never claim cleanup or retire keys needed by a still-live
            # supervised child. Actual business cleanup is its own terminal.
            need(process is None or process.poll() is not None)
            need(_retire_owned_custody(raw));print("EXPLICIT_SYNTHETIC_PERMIT_CUSTODY_RETIRED",flush=True)
    need(result==0)
def launch_once():return _launch_once(False)

def launch_phase1_once():
    phase1_gate()
    return _launch_once(True)

def launch_retired_revalidation_once():
    revalidation_gate()
    return _launch_once(True,retired_revalidation=True)

if __name__=="__main__":
    try:need(len(sys.argv)==1);launch_once()
    except Exception:print("EXPLICIT_CONTINUED_FIXTURE_LAUNCHER_HOLD",file=sys.stderr,flush=True);raise SystemExit(78)
