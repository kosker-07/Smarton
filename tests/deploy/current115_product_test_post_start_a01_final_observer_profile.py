"""Dormant independent final decision process profile.

The final observer is distinct from the preliminary signer. It must retain
its own historical observations before retirement; neither an old successful
fixture nor caller-provided evidence is authority. No process launch.
"""
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
import fcntl,json,os,re,stat,sys,time
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,need
from tests.deploy import current115_product_test_phase2_observer_process as common
from tests.deploy import current115_product_test_post_start_a01_final_decision_custody as custody
ROOT=Path(__file__).resolve().parents[2]
PARENT=ROOT/"tests/deploy/current115_product_test_post_start_a01_final_entry.py"
CHILD=ROOT/"tests/deploy/current115_product_test_post_start_a01_final_observer.py"
FLAGS=("--final-intent-fd","--final-intent-pin-fd","--work-fd","--browser-event-fd","--customer-browser-event-fd","--prelogin-ack-fd")
ENV="SMARTON_PRODUCT_TEST_POST_START_A01_FINAL_DECISION_ONLY"
FINAL_SOURCE_MANIFEST="final-source-manifest.json"
# The externally compiled protected manifest includes this profile itself.
# Its digest must match the separately pinned final intent; no self-literal or
# mutable caller pin is accepted. Actual independent compiler/launch remains HOLD.
RECIPE_SOURCES=frozenset((
    "tests/deploy/current115_product_test_post_start_a01.py",
    "tests/deploy/current115_product_test_post_start_a01_continuation.py",
    "tests/deploy/current115_product_test_post_start_a01_final_decision_custody.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_customer_app.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_auth_host.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_customer_listener.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_customer_db_witness.py",
    "tests/deploy/current115_product_test_post_start_a01_final_customer_observer.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_customer_browser.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_customer_callback_bridge.py",
    "tests/deploy/current115_product_test_native_browser.py",
    "tests/deploy/current115_product_test_post_start_a01_final_observer.py",
    "tests/deploy/current115_product_test_post_start_a01_final_entry.py",
    "tests/deploy/current115_product_test_post_start_a01_final_observer_profile.py",
    "tests/deploy/current115_product_test_reviewer_initial_browser_child.py",
    "tests/deploy/current115_product_test_reviewer_native_browser.py",
    "tests/deploy/current115_product_test_reviewer_native.py",
    "tests/deploy/current115_product_test_post_start_a01_native_observer.py",
    "tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py",
    "tests/deploy/current115_product_test_post_start_a01_native_effective_config.py",
    "tests/deploy/current115_product_test_native_scratch.py",
    "tests/deploy/current115_product_test_native_scratch_operator.py",
    "tests/deploy/current115_product_test_phase2_observer_process.py",
    "tests/deploy/current115_product_test_phase2_child_runtime_locator.py",
    "tests/deploy/current115_product_test_phase2_public_history.py",
    "tests/deploy/current115_product_test_post_start_a01_final_history.py",
    "tests/deploy/current115_product_test_post_start_a01_final_expanded_native.py",
    "tests/deploy/current115_product_test_post_start_a01_native_locator.py",
    "tests/deploy/current115_product_test_post_start_a01_native_host.py",
    "tests/deploy/current115_product_test_post_start_a01_identity_custody.py",
    "tests/deploy/current115_product_test_post_start_a01_identity_custody_operations.py",
    "tests/deploy/current115_product_test_phase2_old_native_live_observer.py",
    "tests/deploy/current115_product_test_phase2_fresh_issuer_native_adapter.py",
    "tests/deploy/current115_product_test_continued_authorizer.py",
    "tests/deploy/current115_product_test_live_owner_current_continuation.py",
    "tests/deploy/current115_product_test_old_public_custody.py",
    "tests/deploy/current115_product_test_business_scratch.py",
    "tests/deploy/current115_product_test_original_source.py",
    "tests/deploy/current115_product_test_continued_phase_host.py",
    "tests/deploy/current115_product_test_continued_host.py",
    "tests/deploy/current115_product_test_short_socket_path.py",
    "tests/deploy/current115_product_test_phase2_dual_topology_observer.py",
    "tests/deploy/current115_product_test_phase1_retired_revalidation.py",
    "tests/deploy/current115_product_test_owner_current_bridge.py",
    "tests/deploy/current115_product_test_continued_permit_issuer.py",
    "tests/deploy/current115_product_test_owner_current_signer.py",
    "tests/deploy/current115_product_test_active_scope_contract.py",
    "internal/runtime/current115_metadata_review_scope.py",
    "internal/runtime/current115_product_test_native_identity.py",
    "internal/runtime/current115_product_test_canonical_binding.py",
    "internal/runtime/current115_product_test_profile.py",
    "internal/auth/oidc_identity.py",
    "internal/auth/oidc_challenge.py",
    "internal/auth/oidc_callback.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_customer_exchange.py",
    "internal/auth/session.py",
    "internal/contracts/service.py",
    "internal/runtime/a01_public_evidence.py",
    "internal/runtime/a01_source_plan.py",
    "internal/runtime/current115_a01_metadata_review_intent.py",
    "internal/runtime/openai_managed_preflight.py",
    "internal/runtime/profile_repository.py",
    "internal/runtime/railway_mtls_customer.py",
    "internal/skills/role_attempts.py",
    "internal/skills/role_envelope.py",
    "internal/skills/role_execution.py",
    "tests/deploy/current115_native_reviewer_e2e_host.py",
    "tests/deploy/current115_product_test_business_entitlement.py",
    "tests/deploy/current115_product_test_business_identity_only.py",
    "tests/deploy/current115_product_test_continued_diagnostic.py",
    "tests/deploy/current115_product_test_continued_runtime_profile.py",
    "tests/deploy/current115_product_test_continued_session_witness.py",
    "tests/deploy/current115_product_test_intent.py",
    "tests/deploy/current115_product_test_native_scratch_supervisor.py",
    "tests/deploy/current115_product_test_operator_prestage.py",
    "tests/deploy/current115_product_test_owner_current_diagnostic.py",
    "tests/deploy/current115_product_test_owner_current_lock.py",
    "tests/deploy/current115_product_test_owner_current_panel.py",
    "tests/deploy/current115_product_test_phase1_handoff.py",
    "tests/deploy/current115_product_test_phase2_fresh_evidence_observer.py",
    "tests/deploy/current115_product_test_phase2_fresh_issuer_evidence.py",
    "tests/deploy/current115_product_test_phase2_fresh_issuer_only_run.py",
    "tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py",
    "tests/deploy/current115_product_test_phase2_native_identity_only_run.py",
    "tests/deploy/current115_product_test_phase2_preliminary_observer.py",
    "tests/deploy/current115_product_test_post_start_a01_canonical.py",
    "tests/deploy/current115_product_test_post_start_a01_current_read.py",
    "tests/deploy/current115_product_test_post_start_a01_final_outer.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_auth_role_transition.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_customer_browser_host.py",
    "tests/deploy/current115_product_test_post_start_a01_identity_custody_lock.py",
    "tests/deploy/current115_product_test_post_start_a01_identity_provenance.py",
    "tests/deploy/current115_product_test_post_start_a01_source_import.py",
    "tests/deploy/current115_product_test_private_phase_relay.py",
    "tests/deploy/current115_product_test_profile_compiler.py",
    "tests/deploy/current115_product_test_post_start_a01_final_source_policy.py",
    "tests/deploy/current115_product_test_post_start_a01_final_signer_process.py",
    "tests/deploy/current115_product_test_post_start_a01_prepare_existing.py",
    "internal/runtime/a01_atomic_hold.py",
    "internal/runtime/a01_claim.py",
    "internal/runtime/worker.py",
    "internal/runtime/worker_authority.py",
    "internal/skills/openai_transport.py",
    "internal/budget/report.py",
    "internal/skills/role_rules.py",
    "tests/deploy/current115_product_test_post_start_a01_final_source_publisher.py",
    "tests/deploy/current115_product_test_post_start_a01_final_recipe_compiler.py",
    "tests/deploy/current115_product_test_post_start_a01_final_signer_scope_proof.py",
    "tests/deploy/current115_product_test_post_start_a01_source_publisher_process.py",
))

@dataclass(frozen=True,slots=True,repr=False)
class FinalOrigin:
    pid:int
    parent_pid:int
    ticks:int
    parent_ticks:int
    fds:tuple
    work:object
    execution_authorized:bool=False

def gate():
    # Separate independent root profile and parent/child source graph not
    # activated. Do not open this with preliminary flags or caller metadata.
    need(False)

def expected_argv(role,fds):
    need(role in ("parent","child") and type(fds) is tuple and len(fds)==(2 if role=="parent" else 6))
    need(all(type(x) is int and 3<=x<=999999999 for x in fds) and len(set(fds))==len(fds))
    source=PARENT if role=="parent" else CHILD
    return tuple(os.fsencode(x) for x in (sys.executable,"-B",str(source),*(y for flag,fd in zip(FLAGS,fds) for y in (flag,str(fd)))))

def exact_args(raw,role):
    need(type(raw) is bytes and raw.endswith(b"\0"))
    parts=tuple(raw[:-1].split(b"\0"));need(len(parts)==(7 if role=="parent" else 15) and role in ("parent","child"))
    numbers=parts[4::2];need(all(re.fullmatch(rb"[1-9][0-9]{0,8}",n) is not None for n in numbers))
    fds=tuple(int(x) for x in numbers);need(parts==expected_argv(role,fds))
    return fds

def _proc(pid,role):
    need(type(pid) is int and pid>1)
    p=Path("/proc")/str(pid);first=common._proc_stat((p/"stat").read_bytes(),pid)
    common._root_status((p/"status").read_bytes())
    fds=exact_args((p/"cmdline").read_bytes(),role)
    need(common._proc_stat((p/"stat").read_bytes(),pid)==first)
    return first,fds

def _remote_flags(path):
    rows=[x.split()[1:] for x in (path.parent.parent/"fdinfo"/path.name).read_bytes().splitlines() if x.startswith(b"flags:")]
    need(len(rows)==1 and len(rows[0])==1 and re.fullmatch(rb"[0-7]+",rows[0][0]) is not None)
    return int(rows[0][0],8)

def _fd_identity(fd,parent_pid):
    a=os.fstat(fd);path=Path("/proc")/str(parent_pid)/"fd"/str(fd);b=path.stat()
    ident=lambda v:(v.st_dev,v.st_ino,v.st_uid,v.st_gid,v.st_mode,v.st_nlink)
    need(ident(a)==ident(b) and (a.st_uid,a.st_gid)==(0,0))
    need((fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)==(_remote_flags(path)&os.O_ACCMODE)==os.O_RDONLY)
    return a

def _prelogin_ack_pipe(fd,parent_pid):
    """Fixed child write end, exactly one actual opposite root parent end."""
    gate();need(type(fd) is int and fd>=3)
    a=os.fstat(fd);flags=fcntl.fcntl(fd,fcntl.F_GETFL)
    need(stat.S_ISFIFO(a.st_mode) and (a.st_uid,a.st_gid)==(0,0) and flags&os.O_ACCMODE==os.O_WRONLY and flags&os.O_NONBLOCK)
    pipe=(a.st_dev,a.st_ino);wanted="pipe:["+str(a.st_ino)+"]"
    root=Path("/proc")/str(parent_pid)/"fd";found=[]
    for remote in root.iterdir():
        need(re.fullmatch(r"[0-9]{1,9}",remote.name) is not None)
        try:link=os.readlink(remote)
        except FileNotFoundError:continue
        if link!=wanted:continue
        st=remote.stat();need(stat.S_ISFIFO(st.st_mode) and (st.st_dev,st.st_ino)==pipe and _remote_flags(remote)&os.O_ACCMODE==os.O_RDONLY)
        need(os.readlink(remote)==wanted);found.append(int(remote.name))
    need(len(found)==1 and found[0]>=3 and (os.fstat(fd).st_dev,os.fstat(fd).st_ino)==pipe)
    return pipe,found[0]

def observe_final_child_origin(work_fd,intent_fd,intent_pin_fd):
    gate()
    need(os.geteuid()==os.getegid()==0 and os.getenv(ENV)=="yes")
    need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton")
    need(os.getenv("SMARTON_PRODUCT_TEST_PHASE2_IDENTITY_PRELIMINARY_ONLY") is None and os.getenv("SMARTON_PRODUCT_TEST_PHASE2_FRESH_ISSUER_EVIDENCE_ONLY") is None)
    pid=os.getpid();(ppid,ticks),fds=_proc(pid,"child")
    need(ppid==os.getppid() and fds[:3]==(intent_fd,intent_pin_fd,work_fd))
    (_,parent_ticks),parent_fds=_proc(ppid,"parent");need(parent_fds==fds[:2])
    for fd in fds[:2]:
        a=_fd_identity(fd,ppid);need(stat.S_ISREG(a.st_mode) and stat.S_IMODE(a.st_mode)==0o400 and a.st_nlink==1)
    a=_fd_identity(work_fd,ppid);need(stat.S_ISDIR(a.st_mode) and stat.S_IMODE(a.st_mode)==0o700)
    events=tuple(_fd_identity(fd,ppid) for fd in fds[3:5]);need(all(stat.S_ISFIFO(x.st_mode) for x in events) and len({(x.st_dev,x.st_ino) for x in events})==2 and all(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_NONBLOCK for fd in fds[3:5]))
    ack_pipe,_=_prelogin_ack_pipe(fds[5],ppid);need(ack_pipe not in {(x.st_dev,x.st_ino) for x in events})
    work,inode=common._scope_fd(work_fd);need(inode==(a.st_dev,a.st_ino))
    need(_proc(pid,"child")==((ppid,ticks),fds) and _proc(ppid,"parent")[0][1]==parent_ticks and _proc(ppid,"parent")[1]==parent_fds)
    return FinalOrigin(pid,ppid,ticks,parent_ticks,fds,custody.primitives.DirectoryIdentity(work,*inode))

def recipe_commitment(pins):
    need(type(pins) is tuple and len(pins)==len(RECIPE_SOURCES))
    need(all(type(x) is tuple and len(x)==2 and type(x[0]) is str and type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({x[0] for x in pins}==RECIPE_SOURCES and tuple(sorted(pins))==pins)
    return digest(canonical([list(x) for x in pins]))

def git_blob_sha(raw):
    need(type(raw) is bytes)
    return sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def parse_source_manifest(raw):
    need(type(raw) is bytes and 0<len(raw)<=65536)
    value=json.loads(raw)
    need(type(value) is list and all(type(x) is list and len(x)==2 for x in value))
    pins=tuple(tuple(x) for x in value)
    result=recipe_commitment(pins)
    need(canonical(value)==raw)
    return pins,result

def _read_manifest(origin):
    gate();fd=origin.fds[2];work=origin.work
    need(common._scope_fd(fd)==(work.path,(work.dev,work.ino)))
    identity=lambda v:(v.st_dev,v.st_ino,v.st_uid,v.st_gid,v.st_mode,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
    a=os.stat(FINAL_SOURCE_MANIFEST,dir_fd=fd,follow_symlinks=False)
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=65536)
    filefd=os.open(FINAL_SOURCE_MANIFEST,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    try:
        need(identity(os.fstat(filefd))==identity(a))
        raw=os.pread(filefd,65537,0)
        need(len(raw)==a.st_size and identity(os.fstat(filefd))==identity(a)==identity(os.stat(FINAL_SOURCE_MANIFEST,dir_fd=fd,follow_symlinks=False)))
    finally:os.close(filefd)
    need(common._scope_fd(fd)==(work.path,(work.dev,work.ino)))
    return raw

def _recipe(origin):
    gate();raw=_read_manifest(origin);pins,result=parse_source_manifest(raw)
    for name,want in pins:
        path=ROOT/name;need(path.is_file() and not path.is_symlink() and path.resolve()==path)
        need(git_blob_sha(path.read_bytes())==want)
    need(_read_manifest(origin)==raw)
    return result

def observe_final_intent(work_fd,intent_fd,intent_pin_fd):
    """Actual protected FD pair and exact root-owned work identity, no authority."""
    gate();origin=observe_final_child_origin(work_fd,intent_fd,intent_pin_fd)
    recipe=_recipe(origin);pin=_read_fd(intent_pin_fd,65);need(re.fullmatch(rb"[a-f0-9]{64}\n",pin) is not None)
    raw=_read_fd(intent_fd,8192)
    result=custody.validate_final_intent(raw,expected_sha=pin[:-1].decode("ascii"),expected_recipe_sha=recipe,now=int(time.time()))
    need(observe_final_child_origin(work_fd,intent_fd,intent_pin_fd)==origin)
    need(_read_fd(intent_pin_fd,65)==pin and _read_fd(intent_fd,8192)==raw and _recipe(origin)==recipe)
    return origin,result
