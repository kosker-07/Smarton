"""Dormant fixed fresh same-live preliminary reviewer identity-only coordinator.

No operational entry approved. The dedicated independent custody process/
publication/cleanup adapters and active dual-image pin graph are still missing.
Old retired approval is historical only. No A01 decision, role, claim, customer
request, actual owner consent, reviewer consent, provider or production route.
"""
from dataclasses import dataclass,asdict
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit
import json,os,pwd,re,select,stat,subprocess,sys,time
from internal.runtime.current115_product_test_native_identity import need,canonical,digest
from tests.deploy.current115_product_test_native_scratch import ROOT,cmd,mkdir,write,wait
from tests.deploy.current115_native_reviewer_e2e_host import preauth_network_stability,terminate_browser_group
from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import RetiredIdentityOnlyContext,verify_retired_identity_only_current
from tests.deploy.current115_product_test_phase2_dual_topology_observer import DualTopologyObservation,ISSUER_ONLY
from tests.deploy.current115_product_test_phase2_strict40_native_observation import (
    observe_dual_issuer_only,observe_dual_stopped_reviewer,observe_dual_live_transport,observe_after_identity_cleanup,_owned_reviewer,publish_native_public_locator)
from tests.deploy import current115_product_test_post_start_a01_native_host as host
from tests.deploy import current115_product_test_phase2_strict40_native_startup as startup
from tests.deploy import current115_product_test_phase2_strict40_reviewer_startup as reviewer_startup
from tests.deploy import current115_product_test_phase2_strict40_native_resources as native_resources
from tests.deploy import current115_product_test_post_start_a01_native_observer as observer
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as child
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody
from tests.deploy import current115_product_test_post_start_a01_identity_custody_operations as ops
from tests.deploy import current115_product_test_post_start_a01_identity_provenance as provenance
from tests.deploy.current115_product_test_reviewer_native import ReviewerPolicy,InitialIdentityObservation,observe_initial_identity
from tests.deploy.current115_product_test_reviewer_initial_browser_child import EVENT,PURPOSE as BROWSER_PURPOSE

REVIEWED_IDENTITY_ONLY_RUN_PINS=(
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("tests/deploy/current115_native_reviewer_e2e_host.py","ce9ebc90b3075a9409ac936fb676cc7154e52631"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_phase2_dual_topology_observer.py","c2cc16887cf3ea87eed75b117b4748aa926af057"),
    ("tests/deploy/current115_product_test_post_start_a01_native_host.py","ec9ea3aa0483a0f68de34820a6a3c0e7bcb6495a"),
    ("tests/deploy/current115_product_test_post_start_a01_native_observer.py","e3451ad71de5486b4f7ff806e2a3b16f3cf26d33"),
    ("tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","6410d32ceb5c3c1b5662a53d9342c23ef0ed31a2"),
    ("tests/deploy/current115_product_test_reviewer_initial_browser_child.py","055d329b5335d73c15a5ad5230cf9718244780b9"),
    ("tests/deploy/current115_product_test_reviewer_native.py","fd33527f87cc88ee961146f8095a233d235db168"),
)
BROWSER_CHILD="tests/deploy/current115_product_test_reviewer_initial_browser_child.py"

@dataclass(frozen=True,slots=True,repr=False)
class IdentityOnlyEvidence:
    phase1_commitment:str
    original_deadline_us:int
    identity_instruction_sha:str
    identity_public_sha:str
    reviewer_scope_sha:str
    reviewer_policy_sha:str
    reviewer_actor:str
    session_sha:str
    nonce_sha:str
    browser_witness_sha:str
    verified_until:int
    execution_authorized:bool=False

def _reviewed_leaf_sources():
    from hashlib import sha1
    from pathlib import Path
    import re
    root=Path(__file__).resolve().parents[2]
    pins=REVIEWED_IDENTITY_ONLY_RUN_PINS
    required=frozenset(["internal/runtime/current115_product_test_native_identity.py","internal/runtime/current115_product_test_profile.py","tests/deploy/current115_native_reviewer_e2e_host.py","tests/deploy/current115_product_test_native_scratch.py","tests/deploy/current115_product_test_phase2_dual_topology_observer.py","tests/deploy/current115_product_test_post_start_a01_native_host.py","tests/deploy/current115_product_test_post_start_a01_native_observer.py","tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","tests/deploy/current115_product_test_reviewer_initial_browser_child.py","tests/deploy/current115_product_test_reviewer_native.py"])
    need(type(pins) is tuple and len(pins)==len(required) and all(type(x) is tuple and len(x)==2 and type(x[0]) is type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==required and tuple(sorted(pins))==pins)
    for name,want in pins:
        p=root/name;need(p.is_file() and not p.is_symlink() and p.resolve()==p)
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def gate(*,intent_fds=None):
    # Dedicated parent profile; exact inherited intent pair when entering.
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent",),intent_fds=intent_fds)
    _reviewed_leaf_sources()

def _independent_instruction(*,controller,s,binding,scratch,runtime,context,prepared,native,expected):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import advance_preliminary_instruction
    need(type(expected) is DualTopologyObservation and expected.stage==ISSUER_ONLY and expected.execution_authorized is False)
    # Comparison target only: controller independently observes actual
    # provenance and checks issuer/phase equality BEFORE child SEND.
    before=advance_preliminary_instruction(controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,expected=expected)
    need(type(before) is provenance.BeforeInstructionObservation and before.execution_authorized is False and before.issuer==expected.native and before.phase1==expected.original)
    return before

def _independent_scope(*,controller,s,binding,scratch,runtime,context,prepared,native,dir,state):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import advance_preliminary_stopped_scope
    need(advance_preliminary_stopped_scope(controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,dir=dir,state=state) is None)
    _independent_custody_excluded(controller,s.work)

def _independent_custody_excluded(controller,work):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_signer_absent
    need(verify_preliminary_signer_absent(controller,work) is True)

def _independent_custody_retire(*,controller,s,binding,scratch,runtime):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import retire_preliminary_owned_custody,verify_preliminary_custody_absent
    need(retire_preliminary_owned_custody(controller,s=s,binding=binding,scratch=scratch,runtime=runtime) is True)
    need(verify_preliminary_custody_absent(s.work) is True)

def _public_stage(*,controller,s,binding,scratch,runtime,context,before,sealed):
    """Actual parent public inventory and signature reread, not child ACK hashes."""
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_public_quiescent
    from tests.deploy.current115_product_test_post_start_a01_identity_custody_lock import hold_operation_lock,assert_current
    need(type(sealed) is bool and type(before) is provenance.BeforeInstructionObservation and before.execution_authorized is False)
    with hold_operation_lock(s,binding,scratch,runtime) as lease:
        assert_current(lease)
        need(verify_preliminary_public_quiescent(controller,s.work,sealed=sealed) is True)
        if sealed:_independent_custody_excluded(controller,s.work)
        work=ops._work(s,runtime);owned,owner=ops._owned_from_record(work,binding,scratch);ops._matches_owner(owner,before)
        seen=ops._inventory(work,owned,before,context.old_public)
        stage="SCOPE_SEALED" if sealed else "INSTRUCTION_ISSUED"
        need(seen.stage==stage and seen.execution_authorized is False)
        publication=ops.PreliminaryScopePublication(seen.instruction_sha,seen.public_sha,seen.scope_sha) if sealed else ops.PreliminaryInstructionPublication(seen.instruction_sha,seen.public_sha)
        expected=custody.SCOPE_SEALED if sealed else custody.INSTRUCTION_ISSUED
        with ops._dir_fd(owned) as fd:
            need(ops._names(owned,fd)==expected)
            public=ops._read_at(owned,fd,"identity-public.key",32);instruction=ops._read_at(owned,fd,"identity-instruction.json",8192)
            sig=ops._read_at(owned,fd,"identity-instruction.sig",64)
            need(digest(public)==seen.public_sha and digest(instruction)==seen.instruction_sha and digest(sig)==seen.instruction_signature_sha)
            ops._verify_signature(public,child.INSTRUCTION_DOMAIN,instruction,sig)
            out={"identity-public.key":public,"identity-instruction.json":instruction,"identity-instruction.sig":sig}
            if sealed:
                need(ops.PRIVATE not in ops._names(owned,fd) and not os.path.lexists(custody.CUSTODY/ops.PRIVATE))
                scope=ops._read_at(owned,fd,"scope.json",8192);scope_sig=ops._read_at(owned,fd,"scope.sig",64)
                need(digest(scope)==seen.scope_sha and digest(scope_sig)==seen.scope_signature_sha)
                ops._verify_signature(public,child.DOMAIN,scope,scope_sig)
                out.update({"scope.json":scope,"scope.sig":scope_sig})
            need(ops._names(owned,fd)==expected)
        need(ops._inventory(work,owned,before,context.old_public)==seen)
        need(verify_preliminary_public_quiescent(controller,s.work,sealed=sealed) is True)
        assert_current(lease)
        return publication,out

def _scope_metadata(native,dir,state,publication,expected_app_id):
    gate()
    material=observer._material(dir,child.MOUNTS);m=child.verify_child_metadata(material,
        expected_identity_public_sha=publication.identity_public_sha,expected_identity_instruction_sha=publication.identity_instruction_sha,now=int(time.time()))
    need(type(m) is child.ChildMetadata and m.execution_authorized is False and m.scope_sha==publication.identity_scope_sha)
    v=json.loads(m.scope);need(v["reviewer_app_id"]==expected_app_id and v["expires_at"]<=native["until"])
    return m,v,material

def _start_exact_reserved(*,controller,s,binding,scratch,runtime,context,native,dir,state,publication,expected_app_id):
    """Fixed strict40-only actual startup profile, still hard HOLD."""
    gate()
    return reviewer_startup.start_exact_reserved(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,
        context=context,native=native,dir=dir,state=state,publication=publication,expected_app_id=expected_app_id)

def _reviewed_browsers_path(runner_temp,browsers_path,account_home,uid):
    """Only the reviewed hosted-runner local stack-browsers directory."""
    need(all(type(v) is str and bool(v) for v in (runner_temp,browsers_path,account_home)) and type(uid) is int)
    home=Path(account_home);tmp=Path(runner_temp);browsers=Path(browsers_path)
    need(home.is_absolute() and home.resolve(strict=True)==home and tmp==home/"work"/"_temp" and browsers==tmp/"stack-browsers")
    for path in (tmp,browsers):
        need(path.resolve(strict=True)==path)
        a=path.lstat();need(stat.S_ISDIR(a.st_mode) and a.st_uid==uid and not stat.S_IMODE(a.st_mode)&0o022)
    return browsers

def _launch_browser(native,scope,*,controller,work):
    """Exact unchanged native initial-only browser child, fresh plan."""
    gate();n=native["prepared"].resource
    pw=pwd.getpwnam(os.environ["SUDO_USER"]);need(pw.pw_uid not in (0,65534) and pw.pw_gid!=0)
    browsers=_reviewed_browsers_path(os.environ["RUNNER_TEMP"],os.environ["PLAYWRIGHT_BROWSERS_PATH"],pw.pw_dir,pw.pw_uid)
    d=n.browser_dir;need(d==Path("/tmp")/(n.prefix+"-browser") and not os.path.lexists(d));mkdir(d,0o750,0,pw.pw_gid)
    native_resources.register_browser_directory(native["prepared"],work=work,controller=controller)
    raw=canonical(dict(purpose=BROWSER_PURPOSE,issuer_ip=native["issuer_ip"],reviewer_ip=native["reviewer_ip"],ui_cidr=native["ui_cidr"],
        issuer_pin=native["issuer_pin"],reviewer_pin=native["reviewer_pin"],reviewer=asdict(native["reviewer"]),expires_at=scope["expires_at"]))
    plan=d/"reviewer-plan.json";write(plan,raw,gid=pw.pw_gid,mode=0o440);pin=digest(raw)
    # No ambient provider/account tokens or old browser state inherited.
    env={"PATH":os.environ["PATH"],"HOME":pw.pw_dir,"PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres"),
        "PYTHONDONTWRITEBYTECODE":"1","PYTHONNOUSERSITE":"1","PLAYWRIGHT_BROWSERS_PATH":str(browsers),"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton",
        "SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes","SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_NATIVE_ENABLE":"1"}
    native_resources.mark_browser_launch_attempt(native["prepared"],work=work)
    proc=subprocess.Popen(["setpriv","--reuid",str(pw.pw_uid),"--regid",str(pw.pw_gid),"--clear-groups",sys.executable,"-B",str(ROOT/BROWSER_CHILD),str(plan),pin],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,env=env)
    n.browser=proc;n.browser_created=True
    ticks=_browser_start_ticks(proc)
    expected=[x.encode("utf-8") for x in (sys.executable,"-B",str(ROOT/BROWSER_CHILD),str(plan),pin)]+[b""]
    def ready():
        need(proc.poll() is None and _browser_start_ticks(proc)==ticks)
        return (Path("/proc")/str(proc.pid)/"cmdline").read_bytes().split(b"\0")==expected
    wait(ready,min(time.time()+3,scope["expires_at"]))
    origin=_browser_origin(native,proc,pw.pw_uid,pw.pw_gid,plan,pin)
    need(origin[0]==ticks)
    native_resources.register_browser_process(native["prepared"],work=work,process=proc)
    return proc,pw.pw_uid,pw.pw_gid,plan,pin,origin

def _browser_start_ticks(browser):
    gate();need(type(browser) is subprocess.Popen and browser.poll() is None)
    fields=(Path("/proc")/str(browser.pid)/"stat").read_text().rsplit(")",1)[1].split()
    ticks=int(fields[19]);need(ticks>0 and int(fields[1])==os.getpid() and int(fields[2])==int(fields[3])==browser.pid and browser.poll() is None);return ticks

def _browser_origin(native,browser,uid,gid,plan,pin):
    gate();need(type(browser) is subprocess.Popen and browser.poll() is None)
    ticks=_browser_start_ticks(browser)
    n=native["prepared"].resource;need(plan==n.browser_dir/"reviewer-plan.json" and plan.resolve()==plan)
    d=plan.parent.lstat();a=plan.lstat();need(stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,gid,0o750)
        and stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,gid,0o440,1) and 0<a.st_size<=4096)
    fd=os.open(plan,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        b=os.fstat(fd);raw=os.pread(fd,4097,0);c=os.fstat(fd)
        ident=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_mtime_ns,x.st_ctime_ns)
        need(ident(a)==ident(b)==ident(c) and len(raw)==a.st_size and digest(raw)==pin)
    finally:os.close(fd)
    proc=Path("/proc")/str(browser.pid);status=(proc/"status").read_text().splitlines()
    for label,want in (("Uid:",uid),("Gid:",gid)):
        rows=[x for x in status if x.startswith(label)];need(len(rows)==1 and all(int(x)==want for x in rows[0].split()[1:]))
    argv=(proc/"cmdline").read_bytes().split(b"\0");need(argv==[x.encode("utf-8") for x in (sys.executable,"-B",str(ROOT/BROWSER_CHILD),str(plan),pin)]+[b""])
    need(browser.poll() is None and _browser_start_ticks(browser)==ticks and ident(plan.lstat())==ident(a))
    after=plan.parent.lstat();need((after.st_dev,after.st_ino,after.st_uid,after.st_gid,after.st_mode)==(d.st_dev,d.st_ino,d.st_uid,d.st_gid,d.st_mode))
    return ticks,d.st_dev,d.st_ino,a.st_dev,a.st_ino

def _browser_witness(native,browser,uid,gid,plan,pin,session_sha,scope_sha,launch_origin):
    gate();need(re.fullmatch(r"[a-f0-9]{64}",session_sha) is not None)
    ticks,dir_dev,dir_ino,plan_dev,plan_ino=_browser_origin(native,browser,uid,gid,plan,pin)
    need((ticks,dir_dev,dir_ino,plan_dev,plan_ino)==launch_origin)
    event=EVENT+session_sha.encode("ascii")+b"\n"
    return digest(canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_PHASE2_NATIVE_IDENTITY_ONLY_BROWSER_WITNESS_V1",
        scope_sha=scope_sha,browser_pid=browser.pid,browser_uid=uid,browser_gid=gid,browser_start_ticks=ticks,
        browser_source_sha=digest((ROOT/BROWSER_CHILD).read_bytes()),plan_dev=plan_dev,plan_ino=plan_ino,plan_sha=pin,event_sha=digest(event))))

def _observed_mfa(*,controller,s,binding,scratch,runtime,context,prepared,native,dir,state,publication,expected_app_id,browser,uid,gid,plan,pin,session_sha,launch_origin):
    gate()
    first=observe_dual_live_transport(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,dir=dir,state=state,
        identity_public_sha=publication.identity_public_sha,identity_instruction_sha=publication.identity_instruction_sha,expected_app_id=expected_app_id)
    need(type(first) is DualTopologyObservation and first.execution_authorized is False and type(first.native) is observer.LiveReviewerTransportObservation
        and first.native.execution_authorized is False and first.native.scope_sha==publication.identity_scope_sha)
    m,v,material=_scope_metadata(native,dir,state,publication,expected_app_id)
    keys=child._keys(material["keys.json"]);del material
    # Same exact native class/verifier, new scope; no expired phase1 policy.
    policy=ReviewerPolicy(m.scope_sha,v["fresh_reviewer_policy_sha"],v["tenant"],v["reviewer_actor"],v["external_sub"],v["expires_at"],MappingProxyType(keys))
    witness=_browser_witness(native,browser,uid,gid,plan,pin,session_sha,m.scope_sha,launch_origin)
    path=state/"initial.sqlite";a=path.lstat();inode=(a.st_dev,a.st_ino)
    identity=observe_initial_identity(path,policy,session_sha,file_identity=inode,now=int(time.time()))
    need(type(identity) is InitialIdentityObservation and (identity.binding_sha,identity.policy_sha,identity.session_sha)==(m.scope_sha,v["fresh_reviewer_policy_sha"],session_sha)
        and re.fullmatch(r"[a-f0-9]{64}",identity.nonce_sha) is not None and int(time.time())<identity.expires_at<=v["expires_at"]
        and identity.expires_at*1000000<=context.phase1.phase1.deadline_us)
    after=observe_dual_live_transport(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,dir=dir,state=state,
        identity_public_sha=publication.identity_public_sha,identity_instruction_sha=publication.identity_instruction_sha,expected_app_id=expected_app_id)
    need(after==first and observe_initial_identity(path,policy,session_sha,file_identity=inode,now=int(time.time()))==identity
        and _browser_witness(native,browser,uid,gid,plan,pin,session_sha,m.scope_sha,launch_origin)==witness)
    return IdentityOnlyEvidence(context.phase1.phase1.commitment,context.phase1.phase1.deadline_us,publication.identity_instruction_sha,
        publication.identity_public_sha,m.scope_sha,identity.policy_sha,v["reviewer_actor"],identity.session_sha,identity.nonce_sha,witness,identity.expires_at),after

def _retire_browser(browser):
    # No operation expiry requirement; cleanup always runs.
    if browser is None:return
    try:
        if browser.poll() is None:
            browser.stdin.write(b"RETIRE_ONLY\n");browser.stdin.flush()
            if bool(select.select([browser.stdout],[],[],3)[0]):need(browser.stdout.readline(256)==b"PRODUCT_TEST_REVIEWER_INITIAL_RETIRED\n")
    finally:
        terminate_browser_group(browser)
        need(browser.poll() is not None)
        for stream in (browser.stdin,browser.stdout):
            if stream is not None:stream.close()

_STRICT40_DIAGNOSTIC_STAGES=frozenset(("entry_gate","entry_shape","original_current","native_startup","locator_publication","before_instruction","child_instruction","public_instruction","reviewer_reserve","stopped_observation","child_scope","sealed_public_scope","stopped_scope_current","scope_mount","reviewer_start","live_observation","scope_metadata","browser_launch","browser_event","mfa_observation","sealed_repeat","child_reap","browser_retire","native_retire","custody_retire","cleanup_original"))

def _diagnostic_strict40_failure(stage,started_ns,deadline_us,exc):
    """Bounded stage/clock/category only; never emit exception text or IDs."""
    try:
        if stage not in _STRICT40_DIAGNOSTIC_STAGES:return
        elapsed=-1 if type(started_ns) is not int else max(0,min(900,(time.monotonic_ns()-started_ns)//1000000000))
        remaining=-1 if type(deadline_us) is not int else max(0,min(900,(deadline_us-time.time_ns()//1000)//1000000))
        from internal.runtime.current115_product_test_native_identity import Hold
        categories=((Hold,"guard_hold"),(TimeoutError,"timeout"),(ValueError,"value_error"),(TypeError,"type_error"),(KeyError,"key_error"),(OSError,"os_error"),(AssertionError,"assertion"))
        category=next((name for cls,name in categories if isinstance(exc,cls)),"other")
        print("STRICT40_NATIVE_PARENT_HOLD "+stage+" elapsed_seconds="+str(elapsed)+" remaining_seconds="+str(remaining)+" category="+category,flush=True)
    except Exception:
        # Diagnostics must not replace or suppress the original refusal.
        pass

def _diagnostic_fresh_approval_remaining(native):
    """Previously read synthetic approval expiry, relative seconds only."""
    try:
        if type(native) is dict and type(native.get("until")) is int:
            remaining=max(0,min(120,native["until"]-int(time.time())))
            print("STRICT40_NATIVE_FRESH_APPROVAL_REMAINING seconds="+str(remaining),flush=True)
    except Exception:
        pass

def run_identity_only(*,s,binding,scratch,runtime,context,prepared,intent_fd,intent_pin_fd,controller,check):
    """Fixed future caller only; returns no reusable identity or token."""
    started_ns=None;deadline_us=None;stage="entry_gate"
    try:started_ns=time.monotonic_ns()
    except Exception:pass
    try:
        gate(intent_fds=(intent_fd,intent_pin_fd))
        from tests.deploy.current115_product_test_phase2_preliminary_observer import PreliminaryObserverController,retire_preliminary_child,verify_preliminary_child_absent
        stage="entry_shape"
        need(type(controller) is PreliminaryObserverController)
        need(type(context) is RetiredIdentityOnlyContext and context.execution_authorized is False and type(prepared) is host.PreparedImages and callable(check))
        try:deadline_us=context.phase1.phase1.deadline_us
        except Exception:pass
    except Exception as exc:
        _diagnostic_strict40_failure(stage,started_ns,deadline_us,exc);raise
    browser=None;custody_attempted=False;last=None;evidence=None;native=None
    try:
        stage="original_current"
        need(verify_retired_identity_only_current(s,binding,scratch,runtime,context)==context.phase1.phase1)
        # Separate strict40 startup preserves partial ownership until the
        # controller is reaped; strict37/full host source unchanged.
        stage="native_startup"
        native=startup.fresh_native_after_preliminary_retirement(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared)
        stage="locator_publication"
        first=publish_native_public_locator(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native)
        need(type(first) is DualTopologyObservation and first.execution_authorized is False)
        # Controller performs actual parent before/after provenance and
        # current equality around the independent child exchange. Reuse its
        # typed actual result, not an ACK or caller-supplied digest.
        _diagnostic_fresh_approval_remaining(native)
        custody_attempted=True
        stage="child_instruction"
        before=_independent_instruction(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,expected=first)
        stage="before_instruction"
        need(type(before) is provenance.BeforeInstructionObservation and before.execution_authorized is False and before.issuer==first.native and before.phase1==first.original)
        check("actual_phase2_fresh_native_issuer_db_jwks_disjoint",True)
        stage="public_instruction"
        instruction,public_material=_public_stage(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,before=before,sealed=False)
        need(type(instruction) is ops.PreliminaryInstructionPublication and instruction.execution_authorized is False)
        check("actual_phase2_preliminary_identity_instruction_signature",True)
        stage="reviewer_reserve"
        item,dir,state=reviewer_startup.reserve_stopped_reviewer(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,
            native=native,before=before,publication=instruction,public_material=public_material)
        stage="stopped_observation"
        stopped=observe_dual_stopped_reviewer(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,dir=dir,state=state,
            identity_public_sha=instruction.identity_public_sha,identity_instruction_sha=instruction.identity_instruction_sha)
        need(type(stopped.native) is observer.StoppedReviewerObservation and stopped.native.execution_authorized is False and stopped.native.app_id==item["Id"] and stopped.native.issuer==first.native)
        stage="child_scope"
        _independent_scope(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,dir=dir,state=state)
        stage="sealed_public_scope"
        scope,sealed=_public_stage(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,before=before,sealed=True)
        need(type(scope) is ops.PreliminaryScopePublication and scope.execution_authorized is False and
            (scope.identity_instruction_sha,scope.identity_public_sha)==(instruction.identity_instruction_sha,instruction.identity_public_sha))
        need(all(sealed[k]==v for k,v in public_material.items()))
        # Native mount is fixed; before scope copy it must still be exactly
        # the independently observed stopped stage, but signer key now absent.
        stage="stopped_scope_current"
        need(observer._dirs(native,dir,state)==(stopped.native.material_inode,stopped.native.state_inode) and not any(state.iterdir()))
        need(_owned_reviewer(native,dir,state,scope.identity_public_sha,scope.identity_instruction_sha,running=False)["Id"]==item["Id"])
        need(verify_retired_identity_only_current(s,binding,scratch,runtime,context)==context.phase1.phase1)
        stage="scope_mount"
        for name in ("scope.json","scope.sig"):write(dir/name,sealed[name],gid=65534,mode=0o440)
        check("actual_phase2_preliminary_stopped_scope_signature_private_retired",True)
        stage="reviewer_start"
        _start_exact_reserved(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,native=native,
            dir=dir,state=state,publication=scope,expected_app_id=item["Id"])
        stage="live_observation"
        last=observe_dual_live_transport(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,dir=dir,state=state,
            identity_public_sha=scope.identity_public_sha,identity_instruction_sha=scope.identity_instruction_sha,expected_app_id=item["Id"])
        need(type(last.native) is observer.LiveReviewerTransportObservation and last.native.execution_authorized is False and last.native.scope_sha==scope.identity_scope_sha)
        stage="scope_metadata"
        _,v,_=_scope_metadata(native,dir,state,scope,item["Id"])
        stage="browser_launch"
        browser,uid,gid,plan,pin,launch_origin=_launch_browser(native,v,controller=controller,work=s.work)
        stage="browser_event"
        remaining=v["expires_at"]-time.time();need(remaining>0 and bool(select.select([browser.stdout],[],[],remaining)[0]))
        event=browser.stdout.readline(256);need(event.startswith(EVENT) and len(event)==len(EVENT)+65 and event.endswith(b"\n"))
        session_sha=event[len(EVENT):-1].decode("ascii");need(re.fullmatch(r"[a-f0-9]{64}",session_sha) is not None)
        stage="mfa_observation"
        evidence,after=_observed_mfa(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,dir=dir,state=state,
            publication=scope,expected_app_id=item["Id"],browser=browser,uid=uid,gid=gid,plan=plan,pin=pin,session_sha=session_sha,launch_origin=launch_origin)
        need(type(evidence) is IdentityOnlyEvidence and evidence.execution_authorized is False and after==last)
        stage="sealed_repeat"
        need(_public_stage(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,before=before,sealed=True)==(scope,sealed))
        check("actual_phase2_identity_only_dual_topology_and_native_mfa_nonce_session",True)
    except Exception as exc:
        _diagnostic_strict40_failure(stage,started_ns,deadline_us,exc);raise
    finally:
        # No native removal/clearing while the independent child is uncertain.
        stage="child_reap"
        try:
            retire_preliminary_child(controller)
            need(controller.process.poll() is not None and verify_preliminary_child_absent(s.work) is True)
        except Exception as exc:
            _diagnostic_strict40_failure(stage,started_ns,deadline_us,exc);raise
        try:
            stage="browser_retire"
            _retire_browser(browser if browser is not None else prepared.resource.browser)
        except Exception as exc:
            _diagnostic_strict40_failure(stage,started_ns,deadline_us,exc);raise
        finally:
            try:
                stage="native_retire"
                need(native_resources.retire_prepared_images(prepared,work=s.work) is True)
            except Exception as exc:
                _diagnostic_strict40_failure(stage,started_ns,deadline_us,exc);raise
            finally:
                try:
                    stage="custody_retire"
                    if custody_attempted:_independent_custody_retire(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime)
                except Exception as exc:
                    _diagnostic_strict40_failure(stage,started_ns,deadline_us,exc);raise
                finally:
                    if type(native) is dict:native.clear()
    try:
        stage="cleanup_original"
        need(type(evidence) is IdentityOnlyEvidence and evidence.execution_authorized is False and type(last) is DualTopologyObservation and last.execution_authorized is False)
        need(observe_after_identity_cleanup(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,last=last)==context.phase1.phase1)
        check("actual_phase2_identity_only_fresh_custody_and_native_cleanup",True)
        del evidence
    except Exception as exc:
        _diagnostic_strict40_failure(stage,started_ns,deadline_us,exc);raise
