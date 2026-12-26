"""Dormant fixed independent observer process transport, no evidence adapter.

Frames are WHEN/ack only. They are not facts, consent, authority, or a
substitute for independently measured current and native observations.
No process launch, child authority, key or custody operations are enabled.
"""
from dataclasses import dataclass
from pathlib import Path
import fcntl,math,os,re,select,stat,subprocess,sys,time
from tests.deploy.current115_product_test_phase2_public_history import WHEN,need

ROOT=Path(__file__).resolve().parents[2]
PARENT=ROOT/"tests/deploy/current115_product_test_phase2_identity_preliminary_entry.py"
CHILD=ROOT/"tests/deploy/current115_product_test_phase2_observer_process.py"
FLAGS=("--intent-fd","--intent-pin-fd","--work-fd","--when-read-fd","--when-write-fd")
ACK=(WHEN[0],b"STARTED_OBSERVED\n",b"RETIRED_OBSERVED\n",b"FRESH_ISSUER_OBSERVED\n",b"STOPPED_OBSERVED\n")
BOOT_READY=b"OBSERVER_BOOT_READY\n"
FINAL_RELEASE=b"OBSERVER_FINAL_RELEASE\n"
FINAL_RECEIVED=b"OBSERVER_FINAL_RECEIVED\n"
ALL_FRAMES=frozenset(WHEN+ACK+(BOOT_READY,FINAL_RELEASE,FINAL_RECEIVED))

def gate():
    need(False)

def exact_fd_args(argv):
    need(type(argv) is list and len(argv)==11 and tuple(argv[1::2])==FLAGS)
    values=argv[2::2]
    need(all(type(x) is str and re.fullmatch(r"[1-9][0-9]{0,8}",x) is not None for x in values))
    fds=tuple(map(int,values));need(len(set(fds))==5 and min(fds)>=3)
    return fds

def _expected_argv(role, fds):
    need(type(fds) is tuple and all(type(x) is int and 3<=x<=999999999 for x in fds) and len(set(fds))==len(fds))
    if role=="child":need(len(fds)==5);source=CHILD;flags=FLAGS
    elif role=="parent":need(len(fds)==2);source=PARENT;flags=FLAGS[:2]
    else:need(False)
    return tuple(os.fsencode(x) for x in (sys.executable,"-B",str(source),*(y for flag,fd in zip(flags,fds) for y in (flag,str(fd)))))

@dataclass(frozen=True,slots=True,repr=False)
class Peer:
    pid:int
    ppid:int
    startticks:int
    role:str
    fds:tuple

def _proc_stat(raw,pid):
    # comm may contain spaces and parentheses. Fields after the last ')' are
    # state(3), ppid(4), ... starttime(22).
    need(type(raw) is bytes and len(raw)<=4096 and raw.startswith(str(pid).encode()+b" ("))
    end=raw.rfind(b")");need(end>0 and raw[end+1:end+2]==b" ")
    fields=raw[end+2:].split();need(len(fields)>=20 and fields[0] not in (b"Z",b"X",b"x"))
    need(fields[1].isdigit() and fields[19].isdigit())
    ppid,ticks=int(fields[1]),int(fields[19]);need(ppid>0 and ticks>0)
    return ppid,ticks

def _root_status(raw):
    need(type(raw) is bytes and len(raw)<=65536)
    for name in (b"Uid:",b"Gid:"):
        items=[x.split()[1:] for x in raw.splitlines() if x.startswith(name)]
        need(items==[[b"0"]*4])

def _read_peer(pid,role,fds):
    need(type(pid) is int and pid>1 and pid!=os.getpid())
    p=Path("/proc")/str(pid)
    first=_proc_stat((p/"stat").read_bytes(),pid)
    _root_status((p/"status").read_bytes())
    argv=(p/"cmdline").read_bytes()
    need(argv==b"\0".join(_expected_argv(role,fds))+b"\0")
    need(_proc_stat((p/"stat").read_bytes(),pid)==first)
    return Peer(pid,*first,role,fds)

def _current(peer):
    need(type(peer) is Peer and _read_peer(peer.pid,peer.role,peer.fds)==peer)
    if peer.role=="parent":need(os.getppid()==peer.pid)
    else:need(peer.role=="child" and peer.ppid==os.getpid())

def _pipe_metadata(fd,direction):
    need(type(fd) is int and fd>=3 and direction in (os.O_RDONLY,os.O_WRONLY))
    s=os.fstat(fd);flags=fcntl.fcntl(fd,fcntl.F_GETFL)
    need(stat.S_ISFIFO(s.st_mode) and (flags&os.O_ACCMODE)==direction and (flags&os.O_NONBLOCK)!=0)
    return s.st_dev,s.st_ino

def _unclassified_fd_link(path):
    # A numeric FD may vanish while the peer interpreter starts. Only a
    # not-yet-classified entry may disappear; exact matching endpoints
    # must remain present and identical until the final recheck.
    try:return os.readlink(path)
    except FileNotFoundError:return None

def _peer_pipe(peer,local_fd,direction):
    _current(peer)
    need(direction in (os.O_RDONLY,os.O_WRONLY))
    ident=_pipe_metadata(local_fd,direction)
    root=Path("/proc")/str(peer.pid)
    entries=tuple((root/"fd").iterdir());need(len(entries)<=1024)
    matched=[]
    expected="pipe:["+str(ident[1])+"]"
    fixed=peer.fds[3 if direction==os.O_WRONLY else 4] if peer.role=="child" else None
    def verify(path):
        need(os.readlink(path)==expected)
        s=path.stat();need(stat.S_ISFIFO(s.st_mode) and (s.st_dev,s.st_ino)==ident)
        info=(root/"fdinfo"/path.name).read_bytes()
        vals=[x.split()[1:] for x in info.splitlines() if x.startswith(b"flags:")]
        need(len(vals)==1 and len(vals[0])==1 and re.fullmatch(rb"[0-7]+",vals[0][0]) is not None)
        flags=int(vals[0][0],8)
        need((flags&os.O_ACCMODE)==(os.O_WRONLY if direction==os.O_RDONLY else os.O_RDONLY) and (flags&os.O_NONBLOCK)!=0)
    for path in entries:
        if not re.fullmatch(r"[0-9]{1,9}",path.name):need(False)
        link=os.readlink(path) if int(path.name)==fixed else _unclassified_fd_link(path)
        if link!=expected:continue
        verify(path);matched.append(int(path.name))
    need(len(matched)==1)
    if peer.role=="child":need(matched[0]==peer.fds[3 if direction==os.O_WRONLY else 4])
    else:need(matched[0] not in peer.fds and matched[0]>=3)
    _current(peer);verify(root/"fd"/str(matched[0]));need(_pipe_metadata(local_fd,direction)==ident);_current(peer)
    return ident

def _validate_child_local_fds(fds,parent):
    gate()
    # Validate local endpoints before boot. Parent may still have inherited
    # duplicate ends until it closes them; do NOT inspect complementary
    # endpoints until the exact single boot frame has been received.
    need(type(fds) is tuple and len(fds)==5 and len(set(fds))==5 and os.geteuid()==os.getegid()==0)
    need(parent.role=="parent" and parent.pid==os.getppid())
    _current(parent)
    for fd in fds[:3]:
        s=os.fstat(fd);need((fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)==os.O_RDONLY and s.st_uid==s.st_gid==0)
        if fd==fds[2]:need(stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode)==0o700)
        else:need(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==0o400 and s.st_nlink==1)
    first=_pipe_metadata(fds[3],os.O_RDONLY);second=_pipe_metadata(fds[4],os.O_WRONLY);need(first!=second)
    for fd in fds:
        fcntl.fcntl(fd,fcntl.F_SETFD,fcntl.fcntl(fd,fcntl.F_GETFD)|fcntl.FD_CLOEXEC)
        need((fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC)!=0)
    _current(parent)
    need(_pipe_metadata(fds[3],os.O_RDONLY)==first and _pipe_metadata(fds[4],os.O_WRONLY)==second)
    return first,second

def _child_boot(parent,fds,local,budget,deadline):
    gate();_stage_check(budget,deadline);_current(parent)
    need((_pipe_metadata(fds[3],os.O_RDONLY),_pipe_metadata(fds[4],os.O_WRONLY))==local)
    _read_frame(fds[3],BOOT_READY,deadline,budget)
    _current(parent)
    # The parent writes BOOT only after closing its duplicate child ends.
    need((_peer_pipe(parent,fds[3],os.O_RDONLY),_peer_pipe(parent,fds[4],os.O_WRONLY))==local)
    _stage_check(budget,deadline)

def _new_pipes():
    gate()
    owned=[]
    try:
        for _ in range(2):
            pair=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK);owned.extend(pair)
        need(len(set(owned))==4 and min(owned)>=3)
        first=_pipe_metadata(owned[0],os.O_RDONLY);second=_pipe_metadata(owned[2],os.O_RDONLY)
        need(first!=second and _pipe_metadata(owned[1],os.O_WRONLY)==first and _pipe_metadata(owned[3],os.O_WRONLY)==second)
        return tuple(owned)
    except BaseException:
        errors=[]
        for fd in owned:
            try:os.close(fd)
            except OSError:errors.append(fd)
        if errors:raise RuntimeError("pipe retirement HOLD") from None
        raise

def _remaining(deadline):
    need(type(deadline) in (int,float) and math.isfinite(deadline))
    remaining=deadline-time.monotonic();need(0<remaining<=900)
    return remaining

def _ready(fd,event,deadline,budget):
    _stage_check(budget,deadline)
    remaining=_remaining(deadline);need(remaining>0)
    p=select.poll();p.register(fd,event)
    got=p.poll(max(1,int(remaining*1000)))
    _stage_check(budget,deadline);need(got==[(fd,event)])

def _read_frame(fd,expected,deadline,budget):
    need(expected in ALL_FRAMES)
    _stage_check(budget,deadline);_ready(fd,select.POLLIN,deadline,budget);_stage_check(budget,deadline)
    # One atomic writer, one read. EOF, partial frame, more than one frame,
    # malformed/replayed/out-of-order frame all fail closed, no retry.
    got=os.read(fd,max(map(len,ALL_FRAMES))+1)
    _stage_check(budget,deadline);need(got==expected)

def _write_frame(fd,frame,deadline,budget):
    need(frame in ALL_FRAMES)
    _stage_check(budget,deadline);_ready(fd,select.POLLOUT,deadline,budget);_stage_check(budget,deadline)
    written=os.write(fd,frame)
    _stage_check(budget,deadline);need(written==len(frame))

def _send(peer,fd,frame,deadline,budget):
    gate();_stage_check(budget,deadline);before=_peer_pipe(peer,fd,os.O_WRONLY)
    _stage_check(budget,deadline);_write_frame(fd,frame,deadline,budget)
    need(_peer_pipe(peer,fd,os.O_WRONLY)==before);_stage_check(budget,deadline)

def _receive(peer,fd,expected,deadline,budget):
    gate();_stage_check(budget,deadline);before=_peer_pipe(peer,fd,os.O_RDONLY)
    _stage_check(budget,deadline);_read_frame(fd,expected,deadline,budget)
    need(_peer_pipe(peer,fd,os.O_RDONLY)==before);_stage_check(budget,deadline)

def _receive_final_eof(parent,fd,budget,deadline):
    gate();_stage_check(budget,deadline);_current(parent)
    ident=_pipe_metadata(fd,os.O_RDONLY)
    p=select.poll();p.register(fd,select.POLLIN|select.POLLHUP)
    remaining=_remaining(deadline);need(remaining>0)
    got=p.poll(max(1,int(remaining*1000)));_stage_check(budget,deadline)
    need(got in ([(fd,select.POLLHUP)],[(fd,select.POLLIN|select.POLLHUP)]))
    _stage_check(budget,deadline);need(os.read(fd,1)==b"")
    _stage_check(budget,deadline);_current(parent);need(_pipe_metadata(fd,os.O_RDONLY)==ident)

def exact_exchange(stage,request,ack):
    """Pure frame contract only; does not acknowledge any real observation."""
    need(type(stage) is int and 1<=stage<len(WHEN))
    need(type(request) is bytes and request==WHEN[stage] and type(ack) is bytes and ack==ACK[stage])
    return stage+1

def _retire_owned_child(process,peer):
    # No process creation in this increment. Once a signer is enabled, a
    # forced kill never proves private retirement; burn/HOLD independently.
    gate()
    need(type(process) is subprocess.Popen and type(peer) is Peer and peer.role=="child" and process.pid==peer.pid)
    if process.poll() is None:
        _current(peer);process.terminate()
        try:process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _current(peer);process.kill();process.wait(timeout=5)
    need(process.poll() is not None)

@dataclass(frozen=True,slots=True,repr=False)
class ObserverBudget:
    wall_limit_us:int
    mono_limit_ns:int
    phase1_deadline_us:int|None=None
    phase1_commitment:str|None=None

def _initial_budget(intent,wall_us,mono_ns):
    from tests.deploy.current115_product_test_post_start_a01_identity_custody import IntentMetadata
    need(type(intent) is IntentMetadata and intent.execution_authorized is False and type(wall_us) is type(mono_ns) is int)
    expiry=intent.expires_at*1000000;remaining=expiry-wall_us
    need(type(intent.expires_at) is int and 0<remaining<=900000000 and mono_ns>=0)
    # Old phase1 binding/owner expiry is intentionally not a lifetime limit.
    # It is checked by initial public capture and never used as authority again.
    return ObserverBudget(expiry,mono_ns+remaining*1000)

def _budget_check(budget,wall_us,mono_ns):
    need(type(budget) is ObserverBudget and type(wall_us) is type(mono_ns) is int and 0<=mono_ns<budget.mono_limit_ns and 0<wall_us<budget.wall_limit_us)
    return min(budget.mono_limit_ns-mono_ns,(budget.wall_limit_us-wall_us)*1000)

def _clip_started(budget,phase1,wall_us,mono_ns):
    from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
    need(type(phase1) is PhaseOne and phase1.execution_authorized is False and type(phase1.deadline_us) is int and type(phase1.commitment) is str and re.fullmatch(r"[a-f0-9]{64}",phase1.commitment) is not None)
    _budget_check(budget,wall_us,mono_ns)
    need(budget.phase1_deadline_us is None and budget.phase1_commitment is None and phase1.deadline_us>wall_us)
    return ObserverBudget(min(budget.wall_limit_us,phase1.deadline_us),min(budget.mono_limit_ns,mono_ns+(phase1.deadline_us-wall_us)*1000),phase1.deadline_us,phase1.commitment)

def _same_started(budget,phase1,wall_us,mono_ns):
    from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
    need(type(phase1) is PhaseOne and phase1.execution_authorized is False and budget.phase1_deadline_us is not None and (phase1.deadline_us,phase1.commitment)==(budget.phase1_deadline_us,budget.phase1_commitment))
    _budget_check(budget,wall_us,mono_ns)

def _clock():
    return time.time_ns()//1000,time.monotonic_ns()

def _stage_deadline(budget):
    wall,mono=_clock()
    return (mono+min(_budget_check(budget,wall,mono),40000000000))/1000000000

def _stage_check(budget,deadline):
    wall,mono=_clock();_budget_check(budget,wall,mono);need(mono/1000000000<deadline)

def _scope_fd(work_fd):
    need(type(work_fd) is int and work_fd>=3)
    p=Path(os.readlink("/proc/self/fd/"+str(work_fd)))
    need(p.is_absolute() and p.parent.parent==Path("/tmp") and re.fullmatch(r"smarton-prospective115-[a-f0-9]{12}-[a-z0-9_]{8}",p.parent.name) is not None and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",p.name) is not None and p.resolve()==p)
    a=os.fstat(work_fd);b=p.lstat()
    need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and (a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid)==(b.st_dev,b.st_ino,b.st_mode,b.st_uid,b.st_gid))
    need((fcntl.fcntl(work_fd,fcntl.F_GETFL)&os.O_ACCMODE)==os.O_RDONLY)
    return p,(a.st_dev,a.st_ino)

def _peer_scope_fds(parent,fds):
    _current(parent);need(parent.role=="parent" and tuple(fds[:2])==parent.fds)
    # pass_fds preserves the actual descriptor numbers. Require the actual
    # parent still owns the same intent/pin/work objects; not a caller hash.
    for fd in fds[:3]:
        a=os.fstat(fd);remote=Path("/proc")/str(parent.pid)/"fd"/str(fd);b=remote.stat()
        need((a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid)==(b.st_dev,b.st_ino,b.st_mode,b.st_uid,b.st_gid))
        flags=[x.split()[1:] for x in (remote.parent.parent/"fdinfo"/str(fd)).read_bytes().splitlines() if x.startswith(b"flags:")]
        need(len(flags)==1 and len(flags[0])==1 and re.fullmatch(rb"[0-7]+",flags[0][0]) is not None and (int(flags[0][0],8)&os.O_ACCMODE)==os.O_RDONLY)
    _current(parent);return _scope_fd(fds[2])

def _close_exact(fds):
    errors=[]
    for fd in fds:
        try:os.close(fd)
        except OSError:errors.append(fd)
    if errors:raise RuntimeError("observer descriptor retirement HOLD") from None

@dataclass(slots=True,repr=False)
class ParentObserver:
    process:object
    peer:Peer
    read_fd:int
    write_fd:int
    work_fd:int
    budget:ObserverBudget
    stage:int=1

def run_parent_observer(*,intent_fd,intent_pin_fd,work_fd):
    # No actual launch until independently reviewed complete source graph and
    # same-live supervisor integration, including actual parent scope reader.
    gate()
    from tests.deploy.current115_product_test_post_start_a01_identity_provenance import read_reviewed_intent_fds
    fixed=(intent_fd,intent_pin_fd,work_fd);need(len(set(fixed))==3 and all(type(x) is int and x>=3 for x in fixed))
    _scope_fd(work_fd)
    intent=read_reviewed_intent_fds(intent_fd,intent_pin_fd);budget=_initial_budget(intent,*_clock())
    deadline=_stage_deadline(budget)
    child_read,parent_write,parent_read,child_write=_new_pipes()
    owned={child_read,parent_write,parent_read,child_write};process=None;peer=None
    try:
        pass_only=(*fixed,child_read,child_write);need(len(set(pass_only))==5)
        argv=[os.fsdecode(x) for x in _expected_argv("child",pass_only)]
        env={"PATH":"/usr/bin:/bin","HOME":"/tmp","PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres"),"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_PHASE2_IDENTITY_PRELIMINARY_ONLY":"yes"}
        process=subprocess.Popen(argv,pass_fds=pass_only,close_fds=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,env=env)
        for fd in (child_read,child_write):
            owned.remove(fd);os.close(fd)
        peer=_read_peer(process.pid,"child",pass_only);_current(peer)
        need(_peer_pipe(peer,parent_write,os.O_WRONLY)!=_peer_pipe(peer,parent_read,os.O_RDONLY))
        _send(peer,parent_write,BOOT_READY,deadline,budget)
        _receive(peer,parent_read,ACK[0],deadline,budget);_stage_check(budget,deadline)
        handle=ParentObserver(process,peer,parent_read,parent_write,work_fd,budget)
        owned.clear();return handle
    except BaseException:
        try:_close_exact(tuple(owned))
        finally:
            if process is not None:
                # If exact process identity could not be established, no
                # blind signal/claim of cleanup. Outer owned scratch HOLD.
                if peer is None:process.wait(timeout=5)
                else:_retire_owned_child(process,peer)
        raise

def advance_parent_observer(handle):
    # Parent must independently measure its own same live START/RETIRED scope
    # and clip/check original deadline before sending WHEN. Integration absent.
    gate();need(False)

def _finish_parent_observer(handle):
    # Called only after independently verified STOPPED exchange. The child
    # remains live until release receipt is checked and write EOF delivered.
    gate();need(type(handle) is ParentObserver and handle.stage==len(WHEN))
    deadline=_stage_deadline(handle.budget)
    _send(handle.peer,handle.write_fd,FINAL_RELEASE,deadline,handle.budget)
    _receive(handle.peer,handle.read_fd,FINAL_RECEIVED,deadline,handle.budget)
    _stage_check(handle.budget,deadline)
    fd=handle.write_fd;handle.write_fd=-1;os.close(fd)
    timeout=min(5,_remaining(deadline));need(timeout>0)
    need(handle.process.wait(timeout=timeout)==0)
    _stage_check(handle.budget,deadline)
    fd=handle.read_fd;handle.read_fd=-1;os.close(fd)
    # Read-only process termination is not proof of any custody retirement.

def retire_parent_observer(handle):
    gate();need(type(handle) is ParentObserver)
    try:
        fds=tuple(x for x in (handle.read_fd,handle.write_fd) if x>=3);handle.read_fd=handle.write_fd=-1;_close_exact(fds)
    finally:_retire_owned_child(handle.process,handle.peer)

def _require_old_native_live(work_fd,pre):
    # Historical approved SPKI is not a current TLS/JWKS/operator/cluster
    # observation. No independently reviewed child adapter yet.
    need(False)

def run_child_observer(fds):
    gate()
    # Imports are fixed, separately pinned by outer future integration. The
    # dormant source may not infer evidence if any actual adapter is absent.
    need(type(fds) is tuple and len(fds)==5 and len(set(fds))==5)
    intent_fd,pin_fd,work_fd,read_fd,write_fd=fds
    try:
        from tests.deploy.current115_product_test_post_start_a01_identity_provenance import read_reviewed_intent_fds
        from tests.deploy.current115_product_test_phase2_public_history import _capture,PublicHistory
        from tests.deploy.current115_product_test_phase2_child_runtime_locator import _resolve_work,_observe_start_before_retirement,verify_child_retired_current,verify_child_current_again
        from tests.deploy.current115_product_test_post_start_a01_native_locator import observe_independent_issuer,observe_independent_stopped_reviewer
        parent=_read_peer(os.getppid(),"parent",fds[:2]);local=_validate_child_local_fds(fds,parent)
        work,inode=_peer_scope_fds(parent,fds)
        intent=read_reviewed_intent_fds(intent_fd,pin_fd);budget=_initial_budget(intent,*_clock())
        deadline=_stage_deadline(budget)
        _child_boot(parent,fds,local,budget,deadline)
        located=_resolve_work(work_fd);need(located.path==work and located.inode==inode)
        history=_capture(work)
        need(type(history) is PublicHistory and history.execution_authorized is False and history.work_inode==inode and history.capture_time<history.original_binding_expiry)
        need(_peer_scope_fds(parent,fds)==(work,inode));_stage_check(budget,deadline)
        _send(parent,write_fd,ACK[0],deadline,budget)
        deadline=_stage_deadline(budget);_receive(parent,read_fd,WHEN[1],deadline,budget)
        pre=_observe_start_before_retirement(work_fd,history)
        need(pre.execution_authorized is False and pre.phase1.binding_sha==history.public.binding_sha)
        budget=_clip_started(budget,pre.phase1,*_clock())
        _require_old_native_live(work_fd,pre)
        need(_peer_scope_fds(parent,fds)==(work,inode));_stage_check(budget,deadline)
        _send(parent,write_fd,ACK[1],min(deadline,_stage_deadline(budget)),budget)
        deadline=_stage_deadline(budget);_receive(parent,read_fd,WHEN[2],deadline,budget)
        retired=verify_child_retired_current(work_fd,pre);need(retired.execution_authorized is False)
        _same_started(budget,retired.phase1,*_clock());need(_peer_scope_fds(parent,fds)==(work,inode));_stage_check(budget,deadline)
        _send(parent,write_fd,ACK[2],deadline,budget)
        deadline=_stage_deadline(budget);_receive(parent,read_fd,WHEN[3],deadline,budget)
        need(verify_child_current_again(work_fd,retired)==retired)
        fresh=observe_independent_issuer(work_fd,retired);need(fresh.execution_authorized is False)
        need(verify_child_current_again(work_fd,retired)==retired)
        _same_started(budget,retired.phase1,*_clock());need(_peer_scope_fds(parent,fds)==(work,inode));_stage_check(budget,deadline)
        _send(parent,write_fd,ACK[3],deadline,budget)
        deadline=_stage_deadline(budget);_receive(parent,read_fd,WHEN[4],deadline,budget)
        need(verify_child_current_again(work_fd,retired)==retired)
        stopped=observe_independent_stopped_reviewer(work_fd,retired);need(stopped.execution_authorized is False and stopped.issuer==fresh)
        need(verify_child_current_again(work_fd,retired)==retired)
        _same_started(budget,retired.phase1,*_clock());need(_peer_scope_fds(parent,fds)==(work,inode));_stage_check(budget,deadline)
        _send(parent,write_fd,ACK[4],deadline,budget)
        deadline=_stage_deadline(budget);_receive(parent,read_fd,FINAL_RELEASE,deadline,budget)
        _send(parent,write_fd,FINAL_RECEIVED,deadline,budget)
        _receive_final_eof(parent,read_fd,budget,deadline)
    finally:_close_exact(fds)

if __name__=="__main__":
    try:gate();run_child_observer(exact_fd_args(sys.argv))
    except Exception:raise SystemExit(78)
