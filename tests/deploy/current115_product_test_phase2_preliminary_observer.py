"""Dormant distinct strict40 preliminary identity-only child lifecycle.
Fixed preliminary intent and WHEN-only protocol; no evidence or authority
from strict37 FRESH-only profile. Actual gate and observation adapters HOLD.
"""
from dataclasses import dataclass,field,replace
from contextlib import contextmanager
from pathlib import Path
from hashlib import sha1
import errno,fcntl,json,os,re,select,stat,struct,subprocess,sys,termios,time
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,hexn,need,parse
from tests.deploy import current115_product_test_phase2_observer_process as common

ROOT=Path(__file__).resolve().parents[2]
PARENT=ROOT/"tests/deploy/current115_product_test_phase2_identity_preliminary_entry.py"
CHILD=ROOT/"tests/deploy/current115_product_test_phase2_preliminary_observer.py"
ENV="SMARTON_PRODUCT_TEST_PHASE2_IDENTITY_PRELIMINARY_ONLY"
from tests.deploy import current115_product_test_post_start_a01_identity_provenance as provenance
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody
from tests.deploy import current115_product_test_post_start_a01_identity_custody_lock as operation_lock
from tests.deploy import current115_product_test_post_start_a01_identity_custody_operations as operations

def _profile_preconditions(*,roles,intent_fds=None):
    # Fixed central source/env/root profile before kernel-origin read.
    from tests.deploy.current115_product_test_phase2_preliminary_parent import gate as parent_gate
    parent_gate()
    need(type(roles) is tuple and bool(roles) and all(x in ("parent","child") for x in roles))
    role,fds,pid,ticks=_self_profile()
    need(role in roles and type(fds) is tuple and len(fds)==(2 if role=="parent" else 5) and len(set(fds))==len(fds) and all(type(x) is int and x>=3 for x in fds))
    need(type(pid) is int and pid==os.getpid() and type(ticks) is int and ticks>0)
    if intent_fds is not None:
        need(type(intent_fds) is tuple and len(intent_fds)==2 and tuple(fds[:2])==intent_fds)
    return role,fds,pid,ticks

REVIEWED_STRICT40_CONTROLLER_PINS=(
    ("tests/deploy/current115_product_test_phase2_identity_preliminary_entry.py","a79c108579ec9ec88a5c34c86dfc6ab8f7cf0342"),
    ("tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py","d1a330c54c1e3586c2677ee2d856f9fe74130633"),
    ("tests/deploy/current115_product_test_phase2_observer_process.py","723a3de86e826025047e63996e3f6b23ce85c183"),
    ("tests/deploy/current115_product_test_phase2_preliminary_parent.py","ab6fee61a6b21f298988300ce382a01d13320ca3"),
)

def _reviewed_leaf_sources():
    from hashlib import sha1
    from pathlib import Path
    import re
    root=Path(__file__).resolve().parents[2]
    pins=REVIEWED_STRICT40_CONTROLLER_PINS
    required=frozenset(["tests/deploy/current115_product_test_phase2_identity_preliminary_entry.py","tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py","tests/deploy/current115_product_test_phase2_observer_process.py","tests/deploy/current115_product_test_phase2_preliminary_parent.py"])
    need(type(pins) is tuple and len(pins)==len(required) and all(type(x) is tuple and len(x)==2 and type(x[0]) is type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==required and tuple(sorted(pins))==pins)
    for name,want in pins:
        p=root/name;need(p.is_file() and not p.is_symlink() and p.resolve()==p)
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def gate():
    _profile_preconditions(roles=("parent","child"))
    _reviewed_leaf_sources()

def read_preliminary_intent_fds(intent_fd,intent_pin_fd):
    gate()
    _profile_preconditions(roles=("parent","child"),intent_fds=(intent_fd,intent_pin_fd))
    intent=provenance.read_reviewed_intent_fds(intent_fd,intent_pin_fd)
    need(type(intent) is custody.IntentMetadata and intent.execution_authorized is False)
    return intent

def _budget(intent):
    return common._initial_budget(intent,*common._clock())

FLAGS=common.FLAGS
BOOT=b"PRELIM_ONLY_BOOT\n"
WHEN=(b"PRELIM_ONLY_OLD_CAPTURED\n",b"PRELIM_ONLY_OBSERVE_STARTED\n",b"PRELIM_ONLY_OBSERVE_RETIRED\n",b"PRELIM_ONLY_ISSUE_IDENTITY_INSTRUCTION\n",b"PRELIM_ONLY_SEAL_STOPPED_IDENTITY_SCOPE\n")
ACK=(WHEN[0],b"PRELIM_ONLY_STARTED_OBSERVED\n",b"PRELIM_ONLY_RETIRED_OBSERVED\n",b"PRELIM_ONLY_INSTRUCTION_PUBLISHED\n",b"PRELIM_ONLY_SCOPE_PRIVATE_RETIRED\n")
FINAL_RELEASE=b"PRELIM_ONLY_FINAL_RELEASE\n"
FINAL_RECEIVED=b"PRELIM_ONLY_FINAL_RECEIVED\n"
FRAMES=frozenset(WHEN+ACK+(BOOT,FINAL_RELEASE,FINAL_RECEIVED))
def exact_exchange(stage,request,ack):
    need(type(stage) is int and 1<=stage<len(WHEN) and type(request) is type(ack) is bytes and request==WHEN[stage] and ack==ACK[stage])
    return stage+1

def _expected_argv(role,fds):
    need(type(fds) is tuple and all(type(x) is int and 3<=x<=999999999 for x in fds) and len(set(fds))==len(fds))
    if role=="child":need(len(fds)==5);source=CHILD;flags=FLAGS
    elif role=="parent":need(len(fds)==2);source=PARENT;flags=FLAGS[:2]
    else:need(False)
    return tuple(os.fsencode(x) for x in (sys.executable,"-B",str(source),*(y for flag,fd in zip(flags,fds) for y in (flag,str(fd)))))

def _self_profile():
    # Actual kernel-reported command line, not caller-provided argv/role.
    root=Path("/proc/self")
    common._root_status((root/"status").read_bytes())
    first=common._proc_stat((root/"stat").read_bytes(),os.getpid())
    raw=(root/"cmdline").read_bytes()
    parts=raw.split(b"\0");need(parts[-1]==b"" and len(parts) in (8,14))
    argv=tuple(parts[:-1]);role="parent" if len(argv)==7 else "child"
    numbers=argv[4::2]
    need(all(re.fullmatch(rb"[1-9][0-9]{0,8}",n) is not None for n in numbers))
    fds=tuple(int(n) for n in numbers)
    need(argv==_expected_argv(role,fds) and common._proc_stat((root/"stat").read_bytes(),os.getpid())==first)
    return role,fds,os.getpid(),first[1]


@dataclass(frozen=True,slots=True,repr=False)
class PreliminaryPeer:
    pid:int
    ppid:int
    startticks:int
    role:str
    fds:tuple

def _peer(pid,role,fds):
    need(type(pid) is int and pid>1 and pid!=os.getpid())
    p=Path("/proc")/str(pid);first=common._proc_stat((p/"stat").read_bytes(),pid)
    common._root_status((p/"status").read_bytes())
    need((p/"cmdline").read_bytes()==b"\0".join(_expected_argv(role,fds))+b"\0" and common._proc_stat((p/"stat").read_bytes(),pid)==first)
    return PreliminaryPeer(pid,*first,role,fds)

def _current(peer):
    need(type(peer) is PreliminaryPeer and _peer(peer.pid,peer.role,peer.fds)==peer)
    if peer.role=="parent":need(os.getppid()==peer.pid)
    else:need(peer.role=="child" and peer.ppid==os.getpid())

def _remote_flags(path):
    vals=[x.split()[1:] for x in (path.parent.parent/"fdinfo"/path.name).read_bytes().splitlines() if x.startswith(b"flags:")]
    need(len(vals)==1 and len(vals[0])==1 and re.fullmatch(rb"[0-7]+",vals[0][0]) is not None)
    return int(vals[0][0],8)

def _pipe(peer,fd,direction):
    _current(peer);ident=common._pipe_metadata(fd,direction);need(direction in (os.O_RDONLY,os.O_WRONLY))
    root=Path("/proc")/str(peer.pid)
    entries=tuple((root/"fd").iterdir());need(len(entries)<=1024)
    matched=[]
    expected="pipe:["+str(ident[1])+"]"
    fixed=peer.fds[3 if direction==os.O_WRONLY else 4] if peer.role=="child" else None
    def verify(path):
        need(os.readlink(path)==expected)
        a=path.stat();flags=_remote_flags(path)
        need(stat.S_ISFIFO(a.st_mode) and (a.st_dev,a.st_ino)==ident and (flags&os.O_ACCMODE)==(os.O_WRONLY if direction==os.O_RDONLY else os.O_RDONLY) and (flags&os.O_NONBLOCK)!=0)
    for path in entries:
        need(re.fullmatch(r"[0-9]{1,9}",path.name) is not None)
        link=os.readlink(path) if int(path.name)==fixed else common._unclassified_fd_link(path)
        if link!=expected:continue
        verify(path);matched.append(int(path.name))
    need(len(matched)==1)
    if peer.role=="child":need(matched[0]==peer.fds[3 if direction==os.O_WRONLY else 4])
    else:need(matched[0]>=3 and matched[0] not in peer.fds)
    _current(peer);verify(root/"fd"/str(matched[0]));need(common._pipe_metadata(fd,direction)==ident);_current(peer);return ident

def _local_child(parent,fds):
    _current(parent);need(os.geteuid()==os.getegid()==0 and parent.role=="parent" and tuple(fds[:2])==parent.fds)
    for fd in fds[:3]:
        a=os.fstat(fd);p=Path("/proc")/str(parent.pid)/"fd"/str(fd);b=p.stat()
        need((a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid)==(b.st_dev,b.st_ino,b.st_mode,b.st_uid,b.st_gid) and (a.st_uid,a.st_gid)==(0,0))
        need((fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)==(_remote_flags(p)&os.O_ACCMODE)==os.O_RDONLY)
        if fd==fds[2]:need(stat.S_ISDIR(a.st_mode) and stat.S_IMODE(a.st_mode)==0o700)
        else:need(stat.S_ISREG(a.st_mode) and stat.S_IMODE(a.st_mode)==0o400 and a.st_nlink==1)
    return common._scope_fd(fds[2])

@dataclass(frozen=True,slots=True,repr=False)
class _ChildOrigin:
    parent:PreliminaryPeer
    fds:tuple
    pid:int
    startticks:int
    work:Path
    inode:tuple
    pipes:tuple
    budget:object
    deadline:float
    stage:int
    old_expiry_wall_us:int|None=None
    old_expiry_mono_ns:int|None=None

_CHILD_ORIGIN=None
_CHILD_ORIGIN_STATE="UNUSED"

def _reobserve_child_origin(*,stage_deadline=True):
    need(_CHILD_ORIGIN_STATE=="BOUND" and type(_CHILD_ORIGIN) is _ChildOrigin)
    origin=_CHILD_ORIGIN
    role,fds,pid,startticks=_self_profile()
    need(role=="child" and (fds,pid,startticks)==(origin.fds,origin.pid,origin.startticks))
    need(_local_child(origin.parent,origin.fds)==(origin.work,origin.inode))
    need((_pipe(origin.parent,origin.fds[3],os.O_RDONLY),_pipe(origin.parent,origin.fds[4],os.O_WRONLY))==origin.pipes)
    common._stage_check(origin.budget,origin.deadline if stage_deadline else common._stage_deadline(origin.budget))
    if origin.stage==1:
        wall,mono=common._clock()
        need(type(origin.old_expiry_wall_us) is type(origin.old_expiry_mono_ns) is int and wall<origin.old_expiry_wall_us and mono<origin.old_expiry_mono_ns)
    need(_CHILD_ORIGIN is origin and _CHILD_ORIGIN_STATE=="BOUND")
    return origin

def require_preliminary_child_origin(*,stages,work_fd=None,work_path=None):
    # An actual fixed child stage and owned work descriptor are mandatory;
    # no caller-supplied observation or state can establish origin.
    gate();need(type(stages) is tuple and bool(stages) and all(type(n) is int and 0<=n<=4 for n in stages))
    origin=_reobserve_child_origin()
    need(origin.stage in stages)
    if work_fd is not None:need(type(work_fd) is int and work_fd==origin.fds[2])
    if work_path is not None:need(type(work_path) is type(Path()) and work_path==origin.work)
    return None

def require_preliminary_cleanup_child_origin(work_fd):
    # Expiry-independent cleanup: exact same child/work only. No peer
    # liveness or prior permission can confer new authority.
    gate();role,fds,pid,ticks=_profile_preconditions(roles=("child",))
    need(_CHILD_ORIGIN_STATE=="BOUND" and type(_CHILD_ORIGIN) is _ChildOrigin)
    origin=_CHILD_ORIGIN
    need((role,fds,pid,ticks)==("child",origin.fds,origin.pid,origin.startticks) and work_fd==origin.fds[2])
    need(common._scope_fd(work_fd)==(origin.work,origin.inode))
    need(_CHILD_ORIGIN is origin and _CHILD_ORIGIN_STATE=="BOUND")

def _bind_child_origin(parent,fds,work,inode,budget,deadline):
    global _CHILD_ORIGIN,_CHILD_ORIGIN_STATE
    need(_CHILD_ORIGIN_STATE=="STARTING" and _CHILD_ORIGIN is None)
    role,actual,pid,startticks=_self_profile();need(role=="child" and actual==fds)
    need(_local_child(parent,fds)==(work,inode))
    pipes=(_pipe(parent,fds[3],os.O_RDONLY),_pipe(parent,fds[4],os.O_WRONLY));need(pipes[0]!=pipes[1])
    common._stage_check(budget,deadline)
    _CHILD_ORIGIN=_ChildOrigin(parent,fds,pid,startticks,work,inode,pipes,budget,deadline,0)
    _CHILD_ORIGIN_STATE="BOUND"

def _bind_historical_wait_cap(history):
    # This is locally retained public history read by this exact child,
    # never an externally supplied timeout or a new permission.
    global _CHILD_ORIGIN
    from tests.deploy.current115_product_test_phase2_public_history import PublicHistory
    origin=_reobserve_child_origin()
    need(origin.stage==0 and origin.old_expiry_wall_us is None and origin.old_expiry_mono_ns is None)
    need(type(history) is PublicHistory and history.execution_authorized is False and history.work_inode==origin.inode and
        type(history.old_public_expiry) is type(history.original_binding_expiry) is type(history.capture_time) is int and
        history.capture_time<history.old_public_expiry<=history.original_binding_expiry)
    wall,mono=common._clock();expiry=history.old_public_expiry*1000000
    common._budget_check(origin.budget,wall,mono)
    need(history.capture_time*1000000<=wall<expiry)
    # Paired wall/monotonic ceiling is fixed once at actual capture; a
    # wall rollback cannot lengthen it, and the outer budget is unchanged.
    _CHILD_ORIGIN=replace(origin,old_expiry_wall_us=min(expiry,origin.budget.wall_limit_us),
        old_expiry_mono_ns=min(origin.budget.mono_limit_ns,mono+(expiry-wall)*1000))

def _old_transfer_budget(origin):
    # A temporary transfer-only projection, never stored as the outer
    # lifecycle budget. Preserve canonical START identity fields.
    need(type(origin) is _ChildOrigin and type(origin.budget) is common.ObserverBudget)
    need(type(origin.old_expiry_wall_us) is type(origin.old_expiry_mono_ns) is int)
    return replace(origin.budget,wall_limit_us=min(origin.budget.wall_limit_us,origin.old_expiry_wall_us),
        mono_limit_ns=min(origin.budget.mono_limit_ns,origin.old_expiry_mono_ns))

def _first_old_window_deadline(origin,*,passive):
    need(type(passive) is bool and type(origin) is _ChildOrigin)
    need(type(origin.old_expiry_wall_us) is type(origin.old_expiry_mono_ns) is int)
    wall,mono=common._clock()
    remaining=min(common._budget_check(origin.budget,wall,mono),
        (origin.old_expiry_wall_us-wall)*1000,origin.old_expiry_mono_ns-mono,
        100000000000 if passive else 40000000000)
    need(remaining>0)
    return (mono+remaining)/1000000000

def _retired_passive_deadline(origin):
    # After exact START observation/ACK, passive retirement wait uses
    # only the already retained original phase1/intent paired ceiling.
    # It grants nothing, changes no deadline, and never starts observation.
    need(type(origin) is _ChildOrigin and origin.stage==1)
    budget=origin.budget
    need(type(budget) is common.ObserverBudget and type(budget.phase1_deadline_us) is int
        and type(budget.phase1_commitment) is str and re.fullmatch(r"[a-f0-9]{64}",budget.phase1_commitment) is not None
        and budget.wall_limit_us<=budget.phase1_deadline_us)
    wall,mono=common._clock()
    remaining=min(common._budget_check(budget,wall,mono),100000000000)
    need(remaining>0)
    return (mono+remaining)/1000000000

def _fresh_passive_deadline(origin):
    # Fresh DB (45s readiness) and issuer (90s readiness) are fixed
    # preceding parent work. Passive wait cannot confer authority or
    # exceed the original paired phase1/intent, nor start observation.
    need(type(origin) is _ChildOrigin and origin.stage==2)
    budget=origin.budget
    need(type(budget) is common.ObserverBudget and type(budget.phase1_deadline_us) is int
        and type(budget.phase1_commitment) is str and re.fullmatch(r"[a-f0-9]{64}",budget.phase1_commitment) is not None
        and budget.wall_limit_us<=budget.phase1_deadline_us)
    wall,mono=common._clock()
    remaining=min(common._budget_check(budget,wall,mono),180000000000)
    need(remaining>0)
    return (mono+remaining)/1000000000

def _child_when(stage):
    global _CHILD_ORIGIN
    origin=_reobserve_child_origin(stage_deadline=False)
    need(type(stage) is int and stage==origin.stage+1 and 1<=stage<=4)
    # Reuse measured strict37 paired passive START/retirement/fresh-parent
    # windows only; actual observation stays max40s and clipped to the same
    # original immutable phase1/intent. Stage4 remains the existing 40s.
    if stage==1:deadline=_first_old_window_deadline(origin,passive=True)
    elif stage==2:deadline=_retired_passive_deadline(origin)
    elif stage==3:deadline=_fresh_passive_deadline(origin)
    else:deadline=common._stage_deadline(origin.budget)
    transfer_budget=_old_transfer_budget(origin) if stage==1 else origin.budget
    _exchange_frame(origin.parent,origin.fds[3],WHEN[stage],transfer_budget,deadline,False)
    if stage==1:deadline=_first_old_window_deadline(origin,passive=False)
    elif stage in (2,3):
        common._stage_check(origin.budget,deadline)
        deadline=common._stage_deadline(origin.budget)
    need(_CHILD_ORIGIN is origin and _CHILD_ORIGIN_STATE=="BOUND")
    _CHILD_ORIGIN=replace(origin,stage=stage,deadline=deadline)
    _reobserve_child_origin();return deadline


def _clip_child_started(phase):
    global _CHILD_ORIGIN
    origin=_reobserve_child_origin();need(origin.stage==1)
    budget=common._clip_started(origin.budget,phase,*common._clock())
    need(budget.wall_limit_us<=origin.budget.wall_limit_us and budget.mono_limit_ns<=origin.budget.mono_limit_ns)
    _CHILD_ORIGIN=replace(origin,budget=budget);_reobserve_child_origin()
    return budget


def _read_frame(fd,frame,budget,deadline):
    _instruction_ack_checkpoint("ready")
    need(frame in FRAMES);common._stage_check(budget,deadline);common._ready(fd,select.POLLIN,deadline,budget);common._stage_check(budget,deadline)
    _instruction_ack_checkpoint("read");raw=os.read(fd,max(map(len,FRAMES))+1);common._stage_check(budget,deadline);_instruction_ack_checkpoint("frame_match");need(raw==frame)

def _write_frame(fd,frame,budget,deadline):
    need(frame in FRAMES);common._stage_check(budget,deadline);common._ready(fd,select.POLLOUT,deadline,budget);common._stage_check(budget,deadline)
    n=os.write(fd,frame);common._stage_check(budget,deadline);need(n==len(frame))

def _exchange_frame(peer,fd,frame,budget,deadline,send):
    _instruction_ack_checkpoint("gate")
    gate();need(type(send) is bool);direction=os.O_WRONLY if send else os.O_RDONLY
    common._stage_check(budget,deadline);_instruction_ack_checkpoint("pre_pipe");before=_pipe(peer,fd,direction)
    (_write_frame if send else _read_frame)(fd,frame,budget,deadline)
    _instruction_ack_checkpoint("post_pipe");need(_pipe(peer,fd,direction)==before);_instruction_ack_checkpoint("final_budget");common._stage_check(budget,deadline)

def _child_boot(parent,fds,budget,deadline):
    local=common._pipe_metadata(fds[3],os.O_RDONLY),common._pipe_metadata(fds[4],os.O_WRONLY);need(local[0]!=local[1])
    for fd in fds:
        fcntl.fcntl(fd,fcntl.F_SETFD,fcntl.fcntl(fd,fcntl.F_GETFD)|fcntl.FD_CLOEXEC);need((fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC)!=0)
    _current(parent);_read_frame(fds[3],BOOT,budget,deadline);_current(parent)
    need((_pipe(parent,fds[3],os.O_RDONLY),_pipe(parent,fds[4],os.O_WRONLY))==local)
    common._stage_check(budget,deadline)

def _final_eof(parent,fd,budget,deadline):
    _current(parent);common._stage_check(budget,deadline);ident=common._pipe_metadata(fd,os.O_RDONLY)
    p=select.poll();p.register(fd,select.POLLIN|select.POLLHUP);remaining=common._remaining(deadline)
    got=p.poll(max(1,int(remaining*1000)));common._stage_check(budget,deadline)
    need(got in ([(fd,select.POLLHUP)],[(fd,select.POLLIN|select.POLLHUP)]))
    common._stage_check(budget,deadline);need(os.read(fd,1)==b"")
    common._stage_check(budget,deadline);_current(parent);need(common._pipe_metadata(fd,os.O_RDONLY)==ident)

@dataclass(slots=True,repr=False)
class PreliminaryObserverController:
    process:object
    peer:PreliminaryPeer
    read_fd:int
    write_fd:int
    work_fd:int
    budget:common.ObserverBudget
    stage:int=1
    phase1:object=None

@dataclass(slots=True,repr=False)
class _OwnedLaunch:
    work:Path
    inode:tuple
    parent_pid:int
    parent_start:int
    state:str="NOT_ATTEMPTED"
    launched:bool=False
    fd_uncertain:bool=False
    process:object=None
    pid:int|None=None
    startticks:int|None=None
    peer:PreliminaryPeer|None=None
    work_fd:int|None=None
    owned:dict=field(default_factory=dict)
    controller:PreliminaryObserverController|None=None
    removal_verified:bool=False

# Cooperative dedicated root parent only; no restart/recovery or arbitrary
# same-process/root security assertion. A missing entry never proves absence.
_OWNED_WORK={}

@dataclass(slots=True,repr=False)
class _OwnedInstallerRoot:
    root:Path
    inode:tuple
    parent_pid:int
    parent_start:int
    work:Path|None=None

_OWNED_ROOTS={}

def _parent_identity():
    pid=os.getpid();p=Path("/proc")/str(pid)
    common._root_status((p/"status").read_bytes());return pid,common._proc_stat((p/"stat").read_bytes(),pid)[1]

def _work_identity(work):
    need(type(work) is type(Path()) and work.is_absolute())
    fd=os.open(work,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        path,inode=common._scope_fd(fd);need(path==work);return inode
    finally:os.close(fd)

def _installer_identity(root):
    need(type(root) is type(Path()) and root.is_absolute() and root.parent==Path("/tmp") and root.resolve()==root and re.fullmatch(r"smarton-prospective115-[a-f0-9]{12}-[a-z0-9_]{8}",root.name) is not None)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        a=os.fstat(fd);b=root.lstat()
        need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and (a.st_dev,a.st_ino,a.st_uid,a.st_gid,a.st_mode)==(b.st_dev,b.st_ino,b.st_uid,b.st_gid,b.st_mode))
        need(Path(os.readlink("/proc/self/fd/"+str(fd)))==root and (fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)==os.O_RDONLY)
        return a.st_dev,a.st_ino
    finally:os.close(fd)

def register_preliminary_installer_root(root):
    gate();inode=_installer_identity(root);pid,start=_parent_identity()
    need(root not in _OWNED_ROOTS)
    _OWNED_ROOTS[root]=_OwnedInstallerRoot(root,inode,pid,start)

def _root_entry(root):
    need(root in _OWNED_ROOTS);entry=_OWNED_ROOTS[root]
    need(type(entry) is _OwnedInstallerRoot and entry.root==root and entry.inode==_installer_identity(root) and (entry.parent_pid,entry.parent_start)==_parent_identity())
    return entry

def register_preliminary_work(work):
    gate();owner=_root_entry(work.parent);need(owner.work is None and work not in _OWNED_WORK)
    # A failed registration is retained as unknown rather than permitting
    # outer Compose/root cleanup using a missing work record.
    owner.work=work
    inode=_work_identity(work);pid,start=_parent_identity();need((pid,start)==(owner.parent_pid,owner.parent_start))
    _OWNED_WORK[work]=_OwnedLaunch(work,inode,pid,start)

def _entry(work):
    need(work in _OWNED_WORK);entry=_OWNED_WORK[work]
    need(type(entry) is _OwnedLaunch and entry.work==work and entry.inode==_work_identity(work) and (entry.parent_pid,entry.parent_start)==_parent_identity())
    root=_root_entry(work.parent);need(root.work==work and (root.parent_pid,root.parent_start)==(entry.parent_pid,entry.parent_start))
    return entry

def _controller_entry(c):
    need(type(c) is PreliminaryObserverController)
    entries=[x for x in _OWNED_WORK.values() if x.controller is c];need(len(entries)==1)
    entry=_entry(entries[0].work);need(entry.controller is c and entry.process is c.process and entry.peer==c.peer)
    return entry

def _fd_ident(fd):
    a=os.fstat(fd);return (a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid,fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)

def _track(entry,fd):
    need(type(fd) is int and fd>=3 and fd not in entry.owned)
    # Preserve uncertainty even if fstat itself fails.
    entry.owned[fd]=None;entry.owned[fd]=_fd_ident(fd)

def _close_tracked(entry,fd):
    need(fd in entry.owned and entry.owned[fd] is not None and _fd_ident(fd)==entry.owned[fd])
    os.close(fd)
    try:os.fstat(fd)
    except OSError as exc:need(exc.errno==errno.EBADF)
    else:need(False)
    del entry.owned[fd]
    if fd==entry.work_fd:entry.work_fd=None

def _close_tracked_many(entry,fds):
    errors=[]
    for fd in fds:
        try:_close_tracked(entry,fd)
        except BaseException:errors.append(fd)
    if errors:raise RuntimeError("fresh evidence owned FD retirement HOLD") from None

def _spawn_ticks(pid):
    return common._proc_stat((Path("/proc")/str(pid)/"stat").read_bytes(),pid)[1]

def _exact_reaped(entry):
    need(entry.launched is True and type(entry.process) is subprocess.Popen and type(entry.pid) is int and entry.pid==entry.process.pid and type(entry.startticks) is int and entry.startticks>0)
    need(entry.process.poll() is not None)
    # If PID has been recycled, never signal it. Original exact child must
    # be reaped by its retained Popen, and original startticks absent.
    path=Path("/proc")/str(entry.pid)/"stat"
    try:raw=path.read_bytes()
    except FileNotFoundError:return
    need(common._proc_stat(raw,entry.pid)[1]!=entry.startticks)

def _verify_entry_absence(entry):
    need(type(entry) is _OwnedLaunch and not entry.owned and entry.work_fd is None and entry.fd_uncertain is False)
    if entry.state in ("NOT_ATTEMPTED","CLOSED_NO_LAUNCH"):
        need(entry.launched is False and entry.process is None and entry.pid is None and entry.startticks is None and entry.peer is None and entry.controller is None)
    else:
        need(entry.state=="REAPED");_exact_reaped(entry)
        if entry.controller is not None:
            c=entry.controller;need(c.process is entry.process and c.peer==entry.peer and (c.read_fd,c.write_fd,c.work_fd)==(-1,-1,-1))

def verify_preliminary_child_absent(work):
    gate();entry=_entry(work);_verify_entry_absence(entry)
    # Record actual checked removal boundary; root guard later runs after
    # inner work path is gone and must not infer absence from that fact alone.
    entry.removal_verified=True;return True

def verify_preliminary_installer_absent(root):
    gate();owner=_root_entry(root)
    associated=tuple(k for k in _OWNED_WORK if k.parent==root)
    # No unknown remaining business scratch directory can be removed by
    # enclosing Compose/root finally, even if no controller was returned.
    need(not any(re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",p.name) is not None for p in root.iterdir()))
    if owner.work is None:
        need(not associated and _root_entry(root) is owner)
        return True
    need(associated==(owner.work,) and owner.work.parent==root and not os.path.lexists(owner.work))
    entry=_OWNED_WORK[owner.work]
    need(type(entry) is _OwnedLaunch and entry.work==owner.work and (entry.parent_pid,entry.parent_start)==(owner.parent_pid,owner.parent_start) and entry.removal_verified is True)
    _verify_entry_absence(entry)
    need(_root_entry(root) is owner and not os.path.lexists(owner.work))
    return True

def _retire_process(process,peer):
    need(type(process) is subprocess.Popen and type(peer) is PreliminaryPeer and peer.role=="child" and process.pid==peer.pid)
    if process.poll() is None:
        _current(peer);process.terminate()
        try:process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _current(peer);process.kill();process.wait(timeout=5)
    need(process.poll() is not None)

def _make_pipes(entry):
    gate();fds=[]
    for _ in range(2):
        pair=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK);entry.fd_uncertain=True
        # Reserve both exact returned numbers before per-FD observation.
        for fd in pair:
            need(type(fd) is int and fd>=3 and fd not in entry.owned)
            entry.owned[fd]=None;fds.append(fd)
        for fd in pair:entry.owned[fd]=_fd_ident(fd)
        entry.fd_uncertain=False
    need(len(set(fds))==4 and min(fds)>=3)
    a=common._pipe_metadata(fds[0],os.O_RDONLY);b=common._pipe_metadata(fds[2],os.O_RDONLY)
    need(a!=b and common._pipe_metadata(fds[1],os.O_WRONLY)==a and common._pipe_metadata(fds[3],os.O_WRONLY)==b)
    return tuple(fds)

def _finish_registry(entry):
    # Work descriptor can be closed only after exact reaping proof.
    _exact_reaped(entry)
    _report_child_hold(entry.process)
    need(set(entry.owned)<=({entry.work_fd} if entry.work_fd is not None else set()))
    if entry.work_fd is not None:_close_tracked(entry,entry.work_fd)
    need(not entry.owned and entry.work_fd is None and entry.fd_uncertain is False)
    if entry.controller is not None:
        entry.controller.read_fd=entry.controller.write_fd=entry.controller.work_fd=-1
    entry.state="REAPED"

def _failed_launch(entry):
    # Retain uncertainty on any identity/close/reap failure. Never release
    # work locator while an exact launched child may still be alive.
    entry.state="HOLD"
    try:_close_tracked_many(entry,tuple(fd for fd in entry.owned if fd!=entry.work_fd))
    finally:
        if entry.launched:
            need(entry.process is not None)
            if entry.peer is None:entry.process.wait(timeout=5)
            else:_retire_process(entry.process,entry.peer)
            _finish_registry(entry)
        else:
            need(entry.process is None and not (set(entry.owned)-{entry.work_fd}))
            if entry.work_fd is not None:_close_tracked(entry,entry.work_fd)
            need(not entry.owned and entry.fd_uncertain is False);entry.state="CLOSED_NO_LAUNCH"

def start_preliminary_child(*,work_fd,intent_fd,intent_pin_fd):
    gate();role,actual,_,_=_self_profile();need(role=="parent" and actual==(intent_fd,intent_pin_fd));need(len({intent_fd,intent_pin_fd,work_fd})==3 and all(type(x) is int and x>=3 for x in (intent_fd,intent_pin_fd,work_fd)))
    original=common._scope_fd(work_fd);entry=_entry(original[0]);need(entry.inode==original[1] and entry.state=="NOT_ATTEMPTED")
    entry.state="STARTING"
    try:
        owned_work=os.dup(work_fd);entry.fd_uncertain=True;entry.work_fd=owned_work;_track(entry,owned_work);entry.fd_uncertain=False
        need(common._scope_fd(owned_work)==original and (fcntl.fcntl(owned_work,fcntl.F_GETFD)&fcntl.FD_CLOEXEC)!=0)
        fixed=(intent_fd,intent_pin_fd,owned_work)
        budget=_budget(read_preliminary_intent_fds(intent_fd,intent_pin_fd));deadline=common._stage_deadline(budget)
        child_read,parent_write,parent_read,child_write=_make_pipes(entry)
        fds=(*fixed,child_read,child_write);need(len(set(fds))==5)
        argv=[os.fsdecode(x) for x in _expected_argv("child",fds)]
        env={"PATH":"/usr/bin:/bin","HOME":"/tmp","PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres"),"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes","SMARTON_PRODUCT_TEST_PHASE1_ONLY_DISPOSABLE_ONLY":"yes","SMARTON_PRODUCT_TEST_RETIRED_PHASE1_REVALIDATION_ONLY":"yes",ENV:"yes"}
        # Mark unknown before invoking Popen. A failure without a returned
        # exact child is not proof that no child was created.
        entry.launched=True;entry.state="LAUNCH_UNKNOWN"
        entry.process=subprocess.Popen(argv,pass_fds=fds,close_fds=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,env=env)
        entry.pid=entry.process.pid;entry.startticks=_spawn_ticks(entry.pid)
        for fd in (child_read,child_write):_close_tracked(entry,fd)
        peer=_peer(entry.pid,"child",fds);need(peer.startticks==entry.startticks);entry.peer=peer;_current(peer)
        need(_pipe(peer,parent_write,os.O_WRONLY)!=_pipe(peer,parent_read,os.O_RDONLY))
        _exchange_frame(peer,parent_write,BOOT,budget,deadline,True);_exchange_frame(peer,parent_read,ACK[0],budget,deadline,False)
        result=PreliminaryObserverController(entry.process,peer,parent_read,parent_write,owned_work,budget)
        entry.controller=result;entry.state="RUNNING";return result
    except BaseException:
        _failed_launch(entry);raise

def _parent_scope(c,s):
    entry=_controller_entry(c);work,inode=common._scope_fd(c.work_fd);need(entry.state=="RUNNING" and work==s.work==entry.work and inode==entry.inode)

# Fixed diagnostic labels only; no exception text, identifier, nonce, hash,
# approval value or IPC payload. Every mapped nonzero child exit is refusal.
_CHILD_STAGES=("entry","boot","history","wait_started","start_read","start_clip","old_live","old_policy","started_ack","wait_retired","retired_read","retired_ack","wait_instruction","instruction","instruction_ack","wait_stopped","stopped_scope","scope_ack","final_receipt","failure_cleanup","descriptor_cleanup")
_CATEGORIES=("value_error","os_error","timeout","other")
_CHILD_STAGE="entry"
_PARENT_LABELS=frozenset(("started_send","started_ack","retired_send","retired_ack","instruction_send","instruction_ack","scope_send","scope_ack","started_current","started_recheck","retired_current","retired_recheck","instruction_current","instruction_recheck","scope_current","scope_recheck","final_release","final_receipt"))

def _category(exc):
    if isinstance(exc,(TimeoutError,subprocess.TimeoutExpired)):return "timeout"
    if isinstance(exc,OSError):return "os_error"
    if isinstance(exc,ValueError):return "value_error"
    return "other"

def _mark_child(stage):
    global _CHILD_STAGE
    need(stage in _CHILD_STAGES);_CHILD_STAGE=stage

def _child_exit(stage,category):
    need(stage in _CHILD_STAGES and category in _CATEGORIES)
    return 80+4*_CHILD_STAGES.index(stage)+_CATEGORIES.index(category)

def _decode_child_exit(code):
    if type(code) is not int or not 80<=code<80+4*len(_CHILD_STAGES):return None
    stage,cat=divmod(code-80,4)
    return _CHILD_STAGES[stage],_CATEGORIES[cat]

def _report_child_hold(process):
    # Caller establishes actual exact reaped ownership first. Unknown exit
    # remains unclassified, never converted to success or raw output.
    try:
        decoded=_decode_child_exit(process.poll())
        if decoded is not None:
            print(json.dumps(dict(preliminary_child_hold=True,stage=decoded[0],category=decoded[1]),sort_keys=True),flush=True)
    except Exception:pass

def _report_parent_hold(label,budget,started,exc):
    try:
        if label not in _PARENT_LABELS:return
        wall,mono=common._clock()
        elapsed=max(0,min(900000,(mono-started)//1000000)) if type(started) is int else None
        remaining=None
        if type(budget) is common.ObserverBudget:
            remaining=max(0,min(900000,(budget.wall_limit_us-wall)//1000,(budget.mono_limit_ns-mono)//1000000))
        print(json.dumps(dict(preliminary_parent_hold=True,stage=label,category=_category(exc),elapsed_ms=elapsed,outer_remaining_ms=remaining),sort_keys=True),flush=True)
    except Exception:pass

@contextmanager
def _diagnostic_boundary(label,budget):
    try:started=time.monotonic_ns()
    except Exception:started=None
    try:yield
    except Exception as exc:
        _report_parent_hold(label,budget,started,exc);raise

_INSTRUCTION_ACK_POINTS=frozenset(("gate","pre_pipe","ready","read","frame_match","post_pipe","final_budget"))

def _instruction_remaining_snapshot(budget,deadline,fresh_until):
    # Diagnostics only; never changes any polling/authority ceiling.
    try:
        wall,mono=common._clock()
        return dict(outer_remaining_ms=max(0,min(900000,(budget.wall_limit_us-wall)//1000,(budget.mono_limit_ns-mono)//1000000)),
            stage_remaining_ms=max(0,min(40000,int(deadline*1000)-mono//1000000)),
            fresh_remaining_ms=max(0,min(900000,fresh_until*1000-wall//1000)) if type(fresh_until) is int else None)
    except Exception:return None

def _report_instruction_ack_hold(point,budget,deadline,fresh_until,before_send,after_send,exc):
    try:
        if point not in _INSTRUCTION_ACK_POINTS:return
        print(json.dumps(dict(preliminary_instruction_ack_hold=True,stage=point,category=_category(exc),
            before_send=before_send,after_send=after_send,at_failure=_instruction_remaining_snapshot(budget,deadline,fresh_until)),sort_keys=True),flush=True)
    except Exception:pass

_INSTRUCTION_ACK_ACTIVE=False
_INSTRUCTION_ACK_POINT="gate"

def _instruction_ack_checkpoint(point):
    global _INSTRUCTION_ACK_POINT
    try:
        if _INSTRUCTION_ACK_ACTIVE and point in _INSTRUCTION_ACK_POINTS:_INSTRUCTION_ACK_POINT=point
    except Exception:pass

def _instruction_ack_frame(peer,fd,budget,deadline,fresh_until,before_send,after_send):
    # Existing exact receive path unchanged; diagnostics only.
    global _INSTRUCTION_ACK_ACTIVE,_INSTRUCTION_ACK_POINT
    _INSTRUCTION_ACK_ACTIVE=True;_INSTRUCTION_ACK_POINT="gate"
    try:_exchange_frame(peer,fd,ACK[3],budget,deadline,False)
    except Exception as exc:
        _report_instruction_ack_hold(_INSTRUCTION_ACK_POINT,budget,deadline,fresh_until,before_send,after_send,exc);raise
    finally:_INSTRUCTION_ACK_ACTIVE=False;_INSTRUCTION_ACK_POINT="gate"


def _parent_stage(c,stage,*,fresh_until=None):
    # Parent has no independently retained earliest signed old-public cap.
    # The child enforces its exact observed old cap on stage1 transfer and
    # ACK. Never fabricate a parent expiry or extend the original budget.
    need(type(c) is PreliminaryObserverController and type(stage) is int and 1<=stage<len(WHEN) and c.stage==stage)
    need(_controller_entry(c).state=="RUNNING")
    deadline=common._stage_deadline(c.budget)
    label={1:"started",2:"retired",3:"instruction",4:"scope"}[stage]
    before_send=_instruction_remaining_snapshot(c.budget,deadline,fresh_until) if stage==3 else None
    with _diagnostic_boundary(label+"_send",c.budget):_exchange_frame(c.peer,c.write_fd,WHEN[stage],c.budget,deadline,True)
    after_send=_instruction_remaining_snapshot(c.budget,deadline,fresh_until) if stage==3 else None
    with _diagnostic_boundary(label+"_ack",c.budget):
        if stage==3:_instruction_ack_frame(c.peer,c.read_fd,c.budget,deadline,fresh_until,before_send,after_send)
        else:_exchange_frame(c.peer,c.read_fd,ACK[stage],c.budget,deadline,False)
    c.stage=exact_exchange(stage,WHEN[stage],ACK[stage])

def advance_preliminary_started(controller,*,s,binding,scratch,runtime):
    gate();need(type(controller) is PreliminaryObserverController and controller.stage==1 and controller.phase1 is None)
    from tests.deploy.current115_product_test_phase1_handoff import observe_phase1
    with _diagnostic_boundary("started_current",controller.budget):
        _parent_scope(controller,s)
        actual=observe_phase1(s=s,binding=binding,scratch=scratch,runtime=runtime);controller.phase1=actual
        controller.budget=common._clip_started(controller.budget,actual,*common._clock())
    _parent_stage(controller,1)
    with _diagnostic_boundary("started_recheck",controller.budget):
        need(observe_phase1(s=s,binding=binding,scratch=scratch,runtime=runtime)==actual)
        common._same_started(controller.budget,actual,*common._clock())

def advance_preliminary_retired(controller,*,s,binding,scratch,runtime,context):
    gate();need(type(controller) is PreliminaryObserverController and controller.stage==2)
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import verify_retired_identity_only_current
    with _diagnostic_boundary("retired_current",controller.budget):
        _parent_scope(controller,s)
        actual=verify_retired_identity_only_current(s,binding,scratch,runtime,context);need(actual==controller.phase1)
    common._same_started(controller.budget,actual,*common._clock());_parent_stage(controller,2)
    with _diagnostic_boundary("retired_recheck",controller.budget):
        need(verify_retired_identity_only_current(s,binding,scratch,runtime,context)==actual)
        common._same_started(controller.budget,actual,*common._clock())

def _finish(c):
    need(c.stage==len(WHEN));entry=_controller_entry(c);need(entry.state=="RUNNING")
    deadline=common._stage_deadline(c.budget)
    with _diagnostic_boundary("final_release",c.budget):_exchange_frame(c.peer,c.write_fd,FINAL_RELEASE,c.budget,deadline,True)
    with _diagnostic_boundary("final_receipt",c.budget):_exchange_frame(c.peer,c.read_fd,FINAL_RECEIVED,c.budget,deadline,False)
    common._stage_check(c.budget,deadline);entry.state="HOLD";_close_tracked(entry,c.write_fd);c.write_fd=-1
    need(c.process.wait(timeout=min(5,common._remaining(deadline)))==0)
    common._stage_check(c.budget,deadline);_exact_reaped(entry)
    _close_tracked(entry,c.read_fd);c.read_fd=-1
    _finish_registry(entry);c.stage+=1

def verify_preliminary_retired_current(controller,*,s,binding,scratch,runtime,context):
    gate();need(type(controller) is PreliminaryObserverController and controller.stage in (3,4))
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import verify_retired_identity_only_current
    _parent_scope(controller,s)
    actual=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    need(actual==controller.phase1);common._same_started(controller.budget,actual,*common._clock())
    return True

def advance_preliminary_instruction(controller,*,s,binding,scratch,runtime,context,prepared,native,expected):
    gate();need(type(controller) is PreliminaryObserverController and controller.stage==3)
    from tests.deploy.current115_product_test_phase2_dual_topology_observer import DualTopologyObservation,ISSUER_ONLY
    need(type(expected) is DualTopologyObservation and expected.stage==ISSUER_ONLY and expected.execution_authorized is False)
    with _diagnostic_boundary("instruction_current",controller.budget):
        _parent_scope(controller,s)
        intent_fd,pin_fd=controller.peer.fds[:2]
        before=provenance.observe_before_instruction(s=s,binding=binding,scratch=scratch,runtime=runtime,retired=context,native=native,intent_fd=intent_fd,intent_pin_fd=pin_fd)
        need(type(before) is provenance.BeforeInstructionObservation and before.execution_authorized is False and before.phase1==controller.phase1)
        # Comparison only: actual independent parent provenance must match
        # the preceding actual locator observation before child issuance.
        need(before.issuer==expected.native and before.phase1==expected.original)
        _parent_scope(controller,s);common._same_started(controller.budget,before.phase1,*common._clock())
    _parent_stage(controller,3,fresh_until=before.fresh_policy.expires_at)
    with _diagnostic_boundary("instruction_recheck",controller.budget):
        _parent_scope(controller,s)
        after=provenance.observe_before_instruction(s=s,binding=binding,scratch=scratch,runtime=runtime,retired=context,native=native,intent_fd=intent_fd,intent_pin_fd=pin_fd)
        need(type(after) is provenance.BeforeInstructionObservation and after.execution_authorized is False and after==before and after.phase1==controller.phase1)
        _parent_scope(controller,s);common._same_started(controller.budget,after.phase1,*common._clock())
        # Each provenance observation independently reads actual current
        # before and after native issuer observation. No extra identical
        # adjacent parent current read, no ACK-derived hash or authority.
        return after


def advance_preliminary_stopped_scope(controller,*,s,binding,scratch,runtime,context,prepared,native,dir,state):
    gate();need(type(controller) is PreliminaryObserverController and controller.stage==4)
    from tests.deploy.current115_product_test_phase2_strict40_native_observation import observe_stopped_reviewer
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import verify_retired_identity_only_current
    with _diagnostic_boundary("scope_current",controller.budget):
        need(verify_preliminary_retired_current(controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context) is True)
        intent_fd,pin_fd=controller.peer.fds[:2]
        before=provenance.observe_stopped_before_scope(s=s,binding=binding,scratch=scratch,runtime=runtime,retired=context,native=native,dir=dir,state=state,intent_fd=intent_fd,intent_pin_fd=pin_fd)
    _parent_stage(controller,4)
    with _diagnostic_boundary("scope_recheck",controller.budget):
        actual=verify_retired_identity_only_current(s,binding,scratch,runtime,context);need(actual==controller.phase1)
        need(observe_stopped_reviewer(native,dir,state,before.identity_public_sha,before.identity_instruction_sha)==before.stopped)
        common._same_started(controller.budget,actual,*common._clock())
        _finish(controller)
        need(verify_preliminary_signer_absent(controller,s.work) is True)

def _queued_pipe_bytes(fd):
    # Read-only Linux pipe queue observation; no read/write or command data.
    need(type(fd) is int and fd>=3)
    raw=fcntl.ioctl(fd,termios.FIONREAD,struct.pack("i",0))
    need(type(raw) is bytes and len(raw)==struct.calcsize("i"))
    count=struct.unpack("i",raw)[0];need(count>=0)
    return count

def _unsealed_snapshot(controller,entry):
    """Exact same parent/controller after instruction ACK, before scope WHEN.

    This is not proof a child is blocked from an ACK. The fixed process
    graph and independently checked kernel operation lock provide the
    no-competing-mutation property during the public read.
    """
    need(type(controller) is PreliminaryObserverController and type(entry) is _OwnedLaunch)
    common._budget_check(controller.budget,*common._clock())
    need(_controller_entry(controller) is entry and entry.state=="RUNNING" and controller.stage==4 and entry.launched is True and entry.fd_uncertain is False)
    peer=controller.peer
    need(type(peer) is PreliminaryPeer and peer.role=="child" and type(entry.process) is subprocess.Popen and entry.process is controller.process and entry.process.poll() is None)
    need(entry.pid==peer.pid==entry.process.pid and entry.startticks==peer.startticks and entry.peer==peer)
    role,fds,pid,ticks=_self_profile();need(role=="parent" and fds==peer.fds[:2] and (pid,ticks)==(entry.parent_pid,entry.parent_start))
    need(controller.work_fd==entry.work_fd==peer.fds[2] and common._scope_fd(controller.work_fd)==(entry.work,entry.inode))
    owned=(controller.read_fd,controller.write_fd,controller.work_fd)
    need(len(set(owned))==3 and set(entry.owned)==set(owned) and all(type(fd) is int and fd>=3 and entry.owned[fd] is not None for fd in owned))
    identities=tuple(_fd_ident(fd) for fd in owned)
    need(identities==tuple(entry.owned[fd] for fd in owned))
    _current(peer)
    read_pipe=_pipe(peer,controller.read_fd,os.O_RDONLY);write_pipe=_pipe(peer,controller.write_fd,os.O_WRONLY)
    need(read_pipe!=write_pipe and _queued_pipe_bytes(controller.read_fd)==_queued_pipe_bytes(controller.write_fd)==0)
    _current(peer)
    need(_pipe(peer,controller.read_fd,os.O_RDONLY)==read_pipe and _pipe(peer,controller.write_fd,os.O_WRONLY)==write_pipe)
    need(tuple(_fd_ident(fd) for fd in owned)==identities and _controller_entry(controller) is entry and controller.stage==4 and entry.state=="RUNNING")
    common._budget_check(controller.budget,*common._clock())
    return (peer,entry.inode,identities,read_pipe,write_pipe)

def _close_lock_probe(probe,lease):
    # Only the independently open known regular probe inode is closed;
    # never close the held operation lease or an uncertain reused FD.
    need(type(probe) is operation_lock.OperationLock and probe.lock_fd!=lease.lock_fd and probe.lock_fd>=3)
    st=os.fstat(probe.lock_fd)
    need(stat.S_ISREG(st.st_mode) and (st.st_dev,st.st_ino)==(probe.lock_identity.dev,probe.lock_identity.ino))
    os.close(probe.lock_fd)
    try:os.fstat(probe.lock_fd)
    except OSError as exc:need(exc.errno==errno.EBADF)
    else:need(False)

def _verify_kernel_operation_lock(lease):
    """Independent second open-file-description contention check.

    No retry, blocking acquisition, mode relaxation or caller flag. An
    unexpectedly available lock is immediately released and refuses the
    public read, including if a later identity/cleanup check fails.
    """
    operation_lock.assert_current(lease)
    probe=operation_lock._open_bound(lease.work,lease.work_fd)
    try:
        need(type(probe) is operation_lock.OperationLock and probe.lock_fd!=lease.lock_fd)
        need((probe.work,probe.work_fd,probe.lock_identity,probe.pin_identity,probe.lock_sha,probe.pin_sha,probe.pid)==(lease.work,lease.work_fd,lease.lock_identity,lease.pin_identity,lease.lock_sha,lease.pin_sha,lease.pid))
        operation_lock._assert_identity(probe);operation_lock.assert_current(lease)
        try:fcntl.flock(probe.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc:need(exc.errno in (errno.EAGAIN,errno.EWOULDBLOCK))
        else:
            try:fcntl.flock(probe.lock_fd,fcntl.LOCK_UN)
            finally:raise ValueError("preliminary operation lock unexpectedly available HOLD")
        operation_lock._assert_identity(probe);operation_lock.assert_current(lease)
    finally:_close_lock_probe(probe,lease)
    operation_lock.assert_current(lease)

def _verify_lock_scope_lease(controller,entry,lease):
    # Read only the exact protected public binding/scratch from the actual
    # lock work directory FD. The lease marker and caller digest alone are
    # insufficient to establish the same canonical phase1 scope.
    from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
    from tests.deploy.current115_product_test_business_scratch import sha_scratch,SCRATCH_FIELDS
    from tests.deploy.current115_product_test_phase2_child_runtime_locator import _resolve_work,_read_fixed,_canonical_record
    operation_lock.assert_current(lease)
    phase=controller.phase1
    need(type(phase) is PhaseOne and phase.execution_authorized is False)
    work=_resolve_work(lease.work_fd)
    need(work.path==entry.work==lease.work.path and work.inode==entry.inode==(lease.work.dev,lease.work.ino))
    raw=_read_fixed(work,"binding.json");b=_canonical_record(raw)
    scratch=_canonical_record(_read_fixed(work,"scratch.json"))
    need(set(scratch)==SCRATCH_FIELDS and digest(raw)==phase.binding_sha==lease.work.binding_sha and sha_scratch(scratch)==b["scratch_identity_commitment_sha"]==lease.work.scratch_sha)
    need(_resolve_work(lease.work_fd)==work)
    common._same_started(controller.budget,phase,*common._clock())
    operation_lock.assert_current(lease)

def verify_preliminary_public_quiescent(controller,work,*,sealed):
    gate();need(type(sealed) is bool)
    entry=_controller_entry(controller);need(entry.work==work)
    lease=operation_lock._HELD_OPERATION.get()
    need(type(lease) is operation_lock.OperationLock and lease.work.path==work and (lease.work.dev,lease.work.ino)==entry.inode)
    _verify_lock_scope_lease(controller,entry,lease)
    if sealed:
        need(verify_preliminary_signer_absent(controller,work) is True)
        _verify_kernel_operation_lock(lease)
        need(verify_preliminary_signer_absent(controller,work) is True)
    else:
        before=_unsealed_snapshot(controller,entry)
        _verify_kernel_operation_lock(lease)
        need(_unsealed_snapshot(controller,entry)==before)
    _verify_lock_scope_lease(controller,entry,lease)
    return True

def verify_preliminary_signer_absent(controller,work):
    gate();entry=_controller_entry(controller);need(entry.work==work and entry.state=="REAPED" and controller.stage==len(WHEN)+1)
    need(verify_preliminary_child_absent(work) is True and not os.path.lexists(custody.CUSTODY/operations.PRIVATE))
    return True

@contextmanager
def _hold_preliminary_cleanup_lock(s,binding,scratch,runtime,entry):
    # Cleanup-only independent exact reaped path. No generic issue gate,
    # no current expiry/permission renewal and no broad deletion.
    gate();need(entry.state=="REAPED" and verify_preliminary_child_absent(s.work) is True)
    need(operation_lock._HELD_OPERATION.get() is None)
    work=operation_lock._work(s,binding,scratch,runtime)
    need(work.path==entry.work and (work.dev,work.ino)==entry.inode)
    with operation_lock._work_fd(work) as fd:
        lease=operation_lock._open_bound(work,fd);acquired=False;token=None
        try:
            operation_lock._assert_identity(lease)
            try:fcntl.flock(lease.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:raise ValueError("preliminary cleanup lock HOLD") from None
            acquired=True;token=operation_lock._HELD_OPERATION.set(lease)
            operation_lock.assert_current(lease)
            try:yield lease
            finally:operation_lock.assert_current(lease)
        finally:
            try:
                if token is not None:operation_lock._HELD_OPERATION.reset(token)
            finally:
                try:
                    if acquired:fcntl.flock(lease.lock_fd,fcntl.LOCK_UN)
                finally:os.close(lease.lock_fd)

def retire_preliminary_owned_custody(controller,*,s,binding,scratch,runtime):
    gate();entry=_controller_entry(controller)
    need(entry.work==s.work and entry.state=="REAPED" and verify_preliminary_child_absent(s.work) is True)
    if os.path.lexists(custody.CUSTODY):
        with _hold_preliminary_cleanup_lock(s,binding,scratch,runtime,entry) as lease:
            need(_controller_entry(controller) is entry and verify_preliminary_child_absent(s.work) is True)
            need(operations._retire_owned_identity_custody(s=s,binding=binding,scratch=scratch,runtime=runtime,lease=lease) is True)
    need(verify_preliminary_child_absent(s.work) is True and not os.path.lexists(custody.CUSTODY))
    return True


def verify_preliminary_custody_absent(work):
    gate();need(verify_preliminary_child_absent(work) is True and not os.path.lexists(custody.CUSTODY))
    return True

def retire_preliminary_child(controller):
    gate();entry=_controller_entry(controller)
    if entry.state=="REAPED":
        need(verify_preliminary_child_absent(entry.work) is True);return
    _failed_launch(entry)
    need(verify_preliminary_child_absent(entry.work) is True)

def run_preliminary_child(fds):
    global _CHILD_ORIGIN_STATE,_CHILD_ORIGIN
    _mark_child("entry")
    gate();need(type(fds) is tuple and len(fds)==5 and len(set(fds))==5 and _CHILD_ORIGIN_STATE=="UNUSED" and _CHILD_ORIGIN is None)
    role,actual,_,_=_self_profile();need(role=="child" and actual==fds);_CHILD_ORIGIN_STATE="STARTING"
    intent_fd,pin_fd,work_fd,read_fd,write_fd=fds;retired=None;finished=False
    try:
        from tests.deploy.current115_product_test_phase2_public_history import PublicHistory
        from tests.deploy import current115_product_test_phase2_preliminary_child_observers as child_read
        from tests.deploy import current115_product_test_phase2_preliminary_child_custody as child_custody
        parent=_peer(os.getppid(),"parent",fds[:2]);work,inode=_local_child(parent,fds)
        budget=_budget(read_preliminary_intent_fds(intent_fd,pin_fd));deadline=common._stage_deadline(budget)
        _mark_child("boot")
        _child_boot(parent,fds,budget,deadline);_bind_child_origin(parent,fds,work,inode,budget,deadline)
        _mark_child("history")
        history=child_read.observe_preliminary_old_public(work_fd)
        need(type(history) is PublicHistory and history.execution_authorized is False and history.work_inode==inode and history.capture_time<history.original_binding_expiry)
        _bind_historical_wait_cap(history)
        need(_local_child(parent,fds)==(work,inode));common._stage_check(budget,deadline);_exchange_frame(parent,write_fd,ACK[0],budget,deadline,True)
        _mark_child("wait_started")
        deadline=_child_when(1)
        _mark_child("start_read")
        pre=child_read.observe_preliminary_start_current(work_fd,history);need(pre.execution_authorized is False and pre.phase1.binding_sha==history.public.binding_sha)
        _mark_child("start_clip")
        budget=_clip_child_started(pre.phase1)
        _mark_child("old_live")
        old_live=child_read.observe_preliminary_old_native_live(work_fd,history)
        need(old_live.execution_authorized is False and old_live.old_secret_material_equality_proved is False and old_live.work_inode==pre.native_inode and old_live.resources==pre.native_resources)
        _mark_child("old_policy")
        old=child_custody.capture_old_public_policy(work_fd,history,old_live)
        _mark_child("started_ack")
        old_transfer=_old_transfer_budget(_reobserve_child_origin())
        need(_local_child(parent,fds)==(work,inode));common._stage_check(old_transfer,deadline);_exchange_frame(parent,write_fd,ACK[1],old_transfer,min(deadline,common._stage_deadline(old_transfer)),True)
        _mark_child("wait_retired")
        deadline=_child_when(2)
        _mark_child("retired_read")
        retired=child_read.verify_preliminary_child_retired_current(work_fd,pre)
        need(retired.execution_authorized is False and child_read.verify_preliminary_child_current_again(work_fd,retired)==retired)
        _mark_child("retired_ack")
        common._same_started(budget,retired.phase1,*common._clock());need(_local_child(parent,fds)==(work,inode));_exchange_frame(parent,write_fd,ACK[2],budget,deadline,True)
        _mark_child("wait_instruction")
        deadline=_child_when(3)
        _mark_child("instruction")
        publication=child_custody.prepare_and_issue_child_instruction(work_fd,retired,old,intent_fd,pin_fd)
        need(type(publication) is operations.PreliminaryInstructionPublication and publication.execution_authorized is False)
        need(child_read.verify_preliminary_child_current_again(work_fd,retired)==retired)
        common._same_started(budget,retired.phase1,*common._clock());need(_local_child(parent,fds)==(work,inode))
        # Only fixed event; actual public inventory read by parent under lock.
        _mark_child("instruction_ack")
        _exchange_frame(parent,write_fd,ACK[3],budget,deadline,True)
        _mark_child("wait_stopped")
        deadline=_child_when(4)
        _mark_child("stopped_scope")
        scope=child_custody.issue_child_stopped_scope(work_fd,retired,old,intent_fd,pin_fd)
        need(type(scope) is operations.PreliminaryScopePublication and scope.execution_authorized is False and (scope.identity_instruction_sha,scope.identity_public_sha)==(publication.identity_instruction_sha,publication.identity_public_sha))
        need(not os.path.lexists(custody.CUSTODY/operations.PRIVATE) and child_read.verify_preliminary_child_current_again(work_fd,retired)==retired)
        common._same_started(budget,retired.phase1,*common._clock());need(_local_child(parent,fds)==(work,inode))
        _mark_child("scope_ack")
        _exchange_frame(parent,write_fd,ACK[4],budget,deadline,True)
        _mark_child("final_receipt")
        deadline=common._stage_deadline(budget);_exchange_frame(parent,read_fd,FINAL_RELEASE,budget,deadline,False)
        _exchange_frame(parent,write_fd,FINAL_RECEIVED,budget,deadline,True);_final_eof(parent,read_fd,budget,deadline)
        finished=True
    finally:
        try:
            if retired is not None and not finished:
                # Exact expiry-independent child retirement. If it fails,
                # parent still requires reaped child and separate actual
                # custody retirement; process death alone proves nothing.
                try:child_custody.retire_child_owned_custody(work_fd,retired)
                except Exception:_mark_child("failure_cleanup");raise
        finally:
            _CHILD_ORIGIN_STATE="BURNED";_CHILD_ORIGIN=None
            try:common._close_exact(fds)
            except Exception:_mark_child("descriptor_cleanup");raise

def _canonical_child_main():
    try:run_preliminary_child(common.exact_fd_args(sys.argv))
    except Exception as exc:raise SystemExit(_child_exit(_CHILD_STAGE,_category(exc))) from None

if __name__=="__main__":
    # Sibling adapters import canonical module, never a second origin state.
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _canonical_child_main
    _canonical_child_main()
