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
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","ecfc7284a0ff3fc3d8baaf554ab4b786d0d199df"),
    ("tests/deploy/current115_product_test_continued_authorizer.py","7e28c5fe4bf92807c820893e9201b116928adde5"),
    ("tests/deploy/current115_product_test_owner_current_signer.py","0504819cdad5e4aae2a7bc5198a068e68eff5d2a"),
    ("tests/deploy/current115_product_test_continued_signer_setup.py","2d580de5aefe776b95074eaeebac1c853a62bba3"),
    ("tests/deploy/current115_product_test_continued_supervisor.py","cba3697f54499802d2259d98774b470317894c9e"),
    ("tests/deploy/current115_product_test_owner_current_panel.py","8e60813d0fd22fe90ec574e388ee299ee1cc1d7a"),
    ("tests/deploy/current115_product_test_live_owner_current_continuation.py","f9daa26daa3f817f98a249fb92e20a8316e25377"),
    ("tests/deploy/current115_product_test_continued_host.py","f14a55d0a29c2f9d2c62f012cb3c03227267f233"),
    ("tests/deploy/current115_product_test_continued_phase_host.py","db14bc31511bd40db426840e44abe0cfc45bea6b"),
    ("tests/deploy/current115_product_test_continued_runtime_profile.py","23513584e6ee79e76590ef66114200d9fbbd5321"),
    ("tests/deploy/current115_product_test_private_phase_relay.py","d226da82b03bbac15d6ed6218978ec279e0c16ee"),
    ("deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json","625089199faa525489f965122324b4d1ace72af3"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
)
REVIEWED_FIXTURE_RECIPE_SHA="f96510b04682bd781066d7a7d5604f75eae13bc80dbdf374dfbcd5b3de4b788b"
ISSUER="tests/deploy/current115_product_test_continued_permit_issuer.py"
SUPERVISOR="tests/deploy/current115_product_test_continued_supervisor.py"
SETUP="tests/deploy/current115_product_test_continued_signer_setup.py"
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
def launch_once():
    gate();need(not os.path.lexists(CUSTODY));raw=instruction(REVIEWED_FIXTURE_RECIPE_SHA,int(time.time()));validate_instruction(raw,digest(raw),REVIEWED_FIXTURE_RECIPE_SHA,int(time.time()))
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
            process=subprocess.Popen([sys.executable,"-B",str(ROOT/SUPERVISOR)],start_new_session=True)
            result=_wait_supervisor(process)
        finally:
            # Never claim cleanup or retire keys needed by a still-live
            # supervised child. Actual business cleanup is its own terminal.
            need(process is None or process.poll() is not None)
            need(_retire_owned_custody(raw));print("EXPLICIT_SYNTHETIC_PERMIT_CUSTODY_RETIRED",flush=True)
    need(result==0)
if __name__=="__main__":
    try:need(len(sys.argv)==1);launch_once()
    except Exception:print("EXPLICIT_CONTINUED_FIXTURE_LAUNCHER_HOLD",file=sys.stderr,flush=True);raise SystemExit(78)
