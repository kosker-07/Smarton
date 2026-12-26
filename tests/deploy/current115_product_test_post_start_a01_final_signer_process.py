"""Dormant exact short-lived final signer and resident-owned reap registry.

No scope DTO/receiver hash or generic signing API. The actual source-policy
and fixed resident-to-signer observation bridge are still missing; launch
and custody issuance remain HOLD before any process/key action.
"""
from dataclasses import dataclass
from pathlib import Path
import fcntl,os,re,select,stat,subprocess,sys,time
from tests.deploy.current115_product_test_owner_current_signer import need
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy import current115_product_test_post_start_a01_final_history as resident
from tests.deploy import current115_product_test_post_start_a01_final_observer as final
from tests.deploy import current115_product_test_post_start_a01_final_decision_custody as custody

SCRIPT=profile.ROOT/"tests/deploy/current115_product_test_post_start_a01_final_signer_process.py"
ENV="SMARTON_PRODUCT_TEST_POST_START_A01_FINAL_SIGNER_ONLY"
FLAGS=("--final-intent-fd","--final-intent-pin-fd","--work-fd","--resident-proof-fd")
PUBLISHED=b"FINAL_SIGNER_METADATA_PUBLICATION_COMPLETE\n"
RETIRE=b"FINAL_SIGNER_RETIRE_ONLY\n"
RETIRE_READY=b"FINAL_SIGNER_RETIRE_READY\n"
EXIT_ACK=b"FINAL_SIGNER_EXIT_ACK\n"

def gate():
    profile.gate()

def expected_argv(fds):
    need(type(fds) is tuple and len(fds)==4 and len(set(fds))==4 and all(type(x) is int and 3<=x<=999999999 for x in fds))
    return tuple(os.fsencode(x) for x in (sys.executable,"-B",str(SCRIPT),*(y for flag,fd in zip(FLAGS,fds) for y in (flag,str(fd)))))

def exact_args(raw):
    need(type(raw) is bytes and raw.endswith(bytes([0])))
    parts=tuple(raw[:-1].split(bytes([0])));need(len(parts)==11)
    numbers=parts[4::2];need(all(re.fullmatch(rb"[1-9][0-9]{0,8}",x) is not None for x in numbers))
    fds=tuple(int(x) for x in numbers);need(expected_argv(fds)==parts)
    return fds

def _fixed_env():
    return {"PATH":"/usr/bin:/bin","HOME":"/tmp","LC_ALL":"C","PYTHONPATH":str(profile.ROOT),
            "PYTHONNOUSERSITE":"1","PYTHONDONTWRITEBYTECODE":"1","GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton",
            profile.ENV:"yes",ENV:"yes"}

def _process(pid,fds,parent_pid):
    gate();need(type(pid) is int and pid>1)
    p=Path("/proc")/str(pid);first=profile.common._proc_stat((p/"stat").read_bytes(),pid)
    need(first[0]==parent_pid);profile.common._root_status((p/"status").read_bytes())
    need(exact_args((p/"cmdline").read_bytes())==fds and profile.common._proc_stat((p/"stat").read_bytes(),pid)==first)
    return first[1]

def _actual_signer_origin(fds):
    """Signer derives actual independent resident origin from the kernel."""
    gate();need(os.geteuid()==os.getegid()==0 and os.getenv(ENV)=="yes" and os.getenv(profile.ENV)=="yes")
    need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_PHASE2_IDENTITY_PRELIMINARY_ONLY") is None and os.getenv("SMARTON_PRODUCT_TEST_PHASE2_FRESH_ISSUER_EVIDENCE_ONLY") is None)
    pid=os.getpid();parent=os.getppid();ticks=_process(pid,fds,parent)
    (grandparent,parent_ticks),parent_fds=profile._proc(parent,"child")
    need(parent_fds[:3]==fds[:3]);(_,grand_ticks),grand_fds=profile._proc(grandparent,"parent");need(grand_fds==fds[:2])
    for fd in fds[:2]:
        a=profile._fd_identity(fd,parent);need(stat.S_ISREG(a.st_mode) and stat.S_IMODE(a.st_mode)==0o400 and a.st_nlink==1)
    a=profile._fd_identity(fds[2],parent);need(stat.S_ISDIR(a.st_mode) and stat.S_IMODE(a.st_mode)==0o700)
    from tests.deploy import current115_product_test_post_start_a01_final_signer_scope_proof as proof
    proof._sealed_identity(fds[3],parent_pid=parent)
    path,inode=profile.common._scope_fd(fds[2]);need(inode==(a.st_dev,a.st_ino))
    origin=profile.FinalOrigin(parent,grandparent,parent_ticks,grand_ticks,parent_fds,custody.primitives.DirectoryIdentity(path,*inode))
    need(_process(pid,fds,parent)==ticks and profile._proc(parent,"child")==((grandparent,parent_ticks),parent_fds) and profile._proc(grandparent,"parent")[0][1]==grand_ticks)
    return origin,ticks

def _actual_signer_intent(fds):
    gate();origin,ticks=_actual_signer_origin(fds)
    recipe=profile._recipe(origin);pin=profile._read_fd(fds[1],65);raw=profile._read_fd(fds[0],8192)
    need(re.fullmatch(rb"[a-f0-9]{64}\n",pin) is not None)
    intent=custody.validate_final_intent(raw,expected_sha=pin[:-1].decode("ascii"),expected_recipe_sha=recipe,now=int(time.time()))
    need(_actual_signer_origin(fds)==(origin,ticks) and profile._recipe(origin)==recipe and profile._read_fd(fds[1],65)==pin and profile._read_fd(fds[0],8192)==raw)
    return origin,ticks,intent

def _pipe(fd,direction,peer_pid,remote_fixed=None):
    """Both actual root pipe ends, sole kernel writer, no caller endpoint map."""
    gate();a=os.fstat(fd);flags=fcntl.fcntl(fd,fcntl.F_GETFL)
    need(stat.S_ISFIFO(a.st_mode) and (a.st_uid,a.st_gid)==(0,0) and flags&os.O_ACCMODE==direction and flags&os.O_NONBLOCK)
    ident=(a.st_dev,a.st_ino);want="pipe:["+str(a.st_ino)+"]";other=os.O_WRONLY if direction==os.O_RDONLY else os.O_RDONLY
    need(direction in (os.O_RDONLY,os.O_WRONLY));found=[]
    for p in (Path("/proc")/str(peer_pid)/"fd").iterdir():
        need(re.fullmatch(r"[0-9]{1,9}",p.name) is not None)
        try:link=os.readlink(p)
        except FileNotFoundError:continue
        if link!=want:continue
        st=p.stat();flags=profile._remote_flags(p)
        need(stat.S_ISFIFO(st.st_mode) and (st.st_dev,st.st_ino)==ident and flags&os.O_ACCMODE==other and flags&os.O_NONBLOCK and os.readlink(p)==want)
        found.append(int(p.name))
    need(len(found)==1 and (remote_fixed is None or found==[remote_fixed]))
    writer=(peer_pid,found[0]) if direction==os.O_RDONLY else (os.getpid(),fd)
    need(final._pipe_writer_inventory(ident)==(writer,) and (os.fstat(fd).st_dev,os.fstat(fd).st_ino)==ident)
    return ident,found[0]

def _exchange(fd,frame,*,send,peer_pid,remote_fixed,until,remaining=None):
    gate();need(frame in (PUBLISHED,RETIRE,RETIRE_READY,EXIT_ACK) and type(send) is bool and type(until) is int)
    direction,mask=(os.O_WRONLY,select.POLLOUT) if send else (os.O_RDONLY,select.POLLIN)
    identity=_pipe(fd,direction,peer_pid,remote_fixed)
    left=min(30000,max(0,int((until-time.time())*1000)))
    if remaining is not None:left=min(left,remaining())
    need(left>0);poll=select.poll();poll.register(fd,mask)
    need(poll.poll(left)==[(fd,mask)] and time.time()<until and _pipe(fd,direction,peer_pid,remote_fixed)==identity)
    if send:need(len(frame)<=os.fpathconf(fd,"PC_PIPE_BUF") and os.write(fd,frame)==len(frame))
    else:need(os.read(fd,max(map(len,(PUBLISHED,RETIRE,RETIRE_READY,EXIT_ACK)))+1)==frame)
    # Exit ACK is the only frame after which signer may exit; caller
    # proves exact EOF and successful reap. Others must remain live.
    if frame!=EXIT_ACK:need(_pipe(fd,direction,peer_pid,remote_fixed)==identity)
    need(time.time()<until)

def _signer_main():
    gate();fds=exact_args((Path("/proc")/"self"/"cmdline").read_bytes())
    origin,ticks,intent=_actual_signer_intent(fds)
    _pipe(0,os.O_RDONLY,origin.pid);_pipe(1,os.O_WRONLY,origin.pid)
    # Exact resident sealed memfd plus independent actual backend/phase/native
    # source readback. Full signer-side fresh PG/reviewer SQLite comparison
    # against retained event commitments still missing: hard HOLD.
    from tests.deploy import current115_product_test_post_start_a01_final_signer_scope_proof as proof
    proof.reobserve_signer_backend(origin,intent,fds[3])
    _require_signer_actual_bridge()
    publication=custody.issue_final_decision(fds[2],fds[0],fds[1])
    need(type(publication) is custody.FinalDecisionPublication and publication.execution_authorized is False)
    need(_actual_signer_intent(fds)==(origin,ticks,intent))
    _exchange(1,PUBLISHED,send=True,peer_pid=origin.pid,remote_fixed=None,until=intent.expires_at)
    _exchange(0,RETIRE,send=False,peer_pid=origin.pid,remote_fixed=None,until=intent.expires_at)
    need(_actual_signer_intent(fds)==(origin,ticks,intent))
    _exchange(1,RETIRE_READY,send=True,peer_pid=origin.pid,remote_fixed=None,until=intent.expires_at)
    _exchange(0,EXIT_ACK,send=False,peer_pid=origin.pid,remote_fixed=None,until=intent.expires_at)

@dataclass(slots=True,repr=False)
class _OwnedSigner:
    origin:profile.FinalOrigin
    intent:custody.FinalIntent
    process:subprocess.Popen
    ticks:int
    signer_fds:tuple
    proof_fd:int
    when_fd:int
    ack_fd:int
    when_identity:tuple
    ack_identity:tuple
    state:str="RUNNING"

_registry=None
_burned=False

def _require_signer_actual_bridge():
    # Exact independently reobserved fresh customer PG challenge/session and
    # reviewer SQLite actual row, bound to resident one-shot browser hashes
    # and original typed binding, still missing in signer. No issuance.
    need(False)

def _require_resident_signing_scope(work_fd,intent_fd,intent_pin_fd):
    """Fixed actual resident scoped proof only; gate before any launch."""
    origin=resident.require_final_history_origin(5,work_fd=work_fd)
    need(origin.fds[:3]==(intent_fd,intent_pin_fd,work_fd))
    from tests.deploy import current115_product_test_post_start_a01_final_signer_scope_proof as proof
    fd=proof.create_resident_scope_proof_fd(work_fd,intent_fd,intent_pin_fd)
    try:_require_signer_actual_bridge()
    except Exception:
        os.close(fd);raise
    return fd

def _close_owned(entry,name):
    fd=getattr(entry,name+"_fd");identity=getattr(entry,name+"_identity")
    if fd<0:return
    a=os.fstat(fd);need(stat.S_ISFIFO(a.st_mode) and (a.st_dev,a.st_ino)==identity)
    os.close(fd);setattr(entry,name+"_fd",-1)

def _reap_failure(entry):
    try:
        if entry.process.poll() is None:
            p=Path("/proc")/str(entry.process.pid)/"stat"
            need(profile.common._proc_stat(p.read_bytes(),entry.process.pid)==(entry.origin.pid,entry.ticks))
            entry.process.kill()
        entry.process.wait(timeout=5)
    finally:
        _close_owned(entry,"when");_close_owned(entry,"ack");entry.state="BURNED"

def launch_and_reap_final_signer(work_fd,intent_fd,intent_pin_fd):
    """Exact resident-only short-lived signer; positive ACK+EOF+zero reap."""
    gate();need(_registry is None and _burned is False)
    proof_fd=_require_resident_signing_scope(work_fd,intent_fd,intent_pin_fd)
    try:_launch_owned(work_fd,intent_fd,intent_pin_fd,proof_fd)
    finally:
        os.close(proof_fd)
        if _registry is not None:need(_registry.proof_fd==proof_fd);_registry.proof_fd=-1
    need(observe_exact_reaped_final_work(work_fd)==_registry.origin.work)

def _launch_owned(work_fd,intent_fd,intent_pin_fd,proof_fd):
    global _registry,_burned
    gate();_require_signer_actual_bridge()
    origin,intent=profile.observe_final_intent(work_fd,intent_fd,intent_pin_fd)
    from tests.deploy import current115_product_test_post_start_a01_final_signer_scope_proof as proof
    proof._sealed_identity(proof_fd)
    signer_fds=origin.fds[:3]+(proof_fd,)
    need(origin==resident.require_final_history_origin(5,work_fd=work_fd))
    _burned=True
    when_r,when_w=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK)
    try:ack_r,ack_w=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK)
    except Exception:
        os.close(when_r);os.close(when_w);raise
    allfds=(when_r,when_w,ack_r,ack_w)
    try:
        try:
            need(len(set(allfds))==4 and not set(allfds)&(set(origin.fds)|{proof_fd}))
            proc=subprocess.Popen(tuple(os.fsdecode(x) for x in expected_argv(signer_fds)),stdin=when_r,stdout=ack_w,stderr=subprocess.DEVNULL,env=_fixed_env(),close_fds=True,pass_fds=signer_fds,start_new_session=False)
        finally:os.close(when_r);os.close(ack_w)
    except Exception:
        os.close(when_w);os.close(ack_r);raise
    ticks=None;entry=None
    try:
        ticks=_process(proc.pid,signer_fds,origin.pid)
        wi=_pipe(when_w,os.O_WRONLY,proc.pid,0)[0];ai=_pipe(ack_r,os.O_RDONLY,proc.pid,1)[0]
        need(wi!=ai);entry=_OwnedSigner(origin,intent,proc,ticks,signer_fds,proof_fd,when_w,ack_r,wi,ai);_registry=entry
        until=intent.expires_at
        _exchange(ack_r,PUBLISHED,send=False,peer_pid=proc.pid,remote_fixed=1,until=until,remaining=resident._remaining)
        need(_process(proc.pid,signer_fds,origin.pid)==ticks)
        _exchange(when_w,RETIRE,send=True,peer_pid=proc.pid,remote_fixed=0,until=until,remaining=resident._remaining)
        _exchange(ack_r,RETIRE_READY,send=False,peer_pid=proc.pid,remote_fixed=1,until=until,remaining=resident._remaining)
        need(_process(proc.pid,signer_fds,origin.pid)==ticks)
        _exchange(when_w,EXIT_ACK,send=True,peer_pid=proc.pid,remote_fixed=0,until=until,remaining=resident._remaining)
        # Keep the command writer open until signer consumes EXIT_ACK and
        # closes stdout; otherwise an early HUP could race its final read.
        poll=select.poll();poll.register(ack_r,select.POLLIN|select.POLLHUP);events=poll.poll(resident._remaining())
        need(len(events)==1 and events[0][0]==ack_r and events[0][1]&(select.POLLIN|select.POLLHUP) and os.read(ack_r,1)==b"")
        _close_owned(entry,"when");_close_owned(entry,"ack")
        need(proc.wait(timeout=max(0.001,resident._remaining()/1000))==0);entry.state="REAPED"
        return None
    finally:
        if entry is not None and entry.state!="REAPED":_reap_failure(entry)
        elif entry is None:
            if proc.poll() is None:
                if ticks is not None:need(profile.common._proc_stat((Path("/proc")/str(proc.pid)/"stat").read_bytes(),proc.pid)==(origin.pid,ticks))
                proc.kill()
            proc.wait(timeout=5);os.close(when_w);os.close(ack_r)

def observe_exact_reaped_final_work(work_fd):
    """Expiry-independent actual registry and exact signer absence.

    This is resident-only after its own one-shot child was positively reaped;
    not an absence boolean, public receipt or caller path.
    """
    gate();entry=_registry
    need(type(entry) is _OwnedSigner and entry.state=="REAPED" and _burned is True and entry.process.poll()==0 and entry.when_fd==entry.ack_fd==entry.proof_fd==-1)
    origin=profile.observe_final_child_origin(work_fd,entry.origin.fds[0],entry.origin.fds[1]);need(origin==entry.origin)
    p=Path("/proc")/str(entry.process.pid)/"stat"
    if p.exists():need(profile.common._proc_stat(p.read_bytes(),entry.process.pid)[1]!=entry.ticks)
    for process in Path("/proc").iterdir():
        if not re.fullmatch(r"[1-9][0-9]{0,8}",process.name):continue
        try:parts=(process/"cmdline").read_bytes().split(bytes([0]))
        except FileNotFoundError:continue
        need(os.fsencode(SCRIPT) not in parts)
    need(profile.observe_final_child_origin(work_fd,entry.origin.fds[0],entry.origin.fds[1])==origin and entry.process.poll()==0)
    return origin.work

if __name__=="__main__":
    try:_signer_main()
    except Exception:raise SystemExit(78) from None
