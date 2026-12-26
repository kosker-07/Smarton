"""Dormant separate fixed source-policy publisher process/custody profile.

Resident history observer is not the signer. This source declares the
separate externally reviewed publisher origin; actual live scope reconstruction,
private one-shot custody and independently approved projection pin acquisition
are not yet installed. No positive entrypoint is enabled.
"""
import os,re,stat,sys,fcntl,select,signal,time
from dataclasses import dataclass
from pathlib import Path
from tests.deploy.current115_product_test_post_start_a01 import need
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy import current115_product_test_post_start_a01_final_source_policy as reader
ROOT=Path(__file__).resolve().parents[2]
ENTRY=ROOT/"tests/deploy/current115_product_test_post_start_a01_source_publisher_process.py"
ROLE_FIELDS=("work","approved","approved_pin","private","intent","intent_pin")
PRIVATE="source-policy-private.key"

def gate():
    # External fixed publisher parent origin + source-policy approval pin,
    # custody identity and reviewed live binding are absent.
    need(False)

def exact_args(raw,role):
    need(role in ("parent","child") and type(raw) is bytes)
    fields=raw.split(b"\0")
    need(fields[-1:]==[b""] and len(fields)==6+len(ROLE_FIELDS)*2)
    need(fields[:5]==[os.fsencode(sys.executable),b"-B",os.fsencode(ENTRY),b"--role",role.encode("ascii")])
    fds=[]
    for i,name in enumerate(ROLE_FIELDS):
        key,value=fields[5+2*i:7+2*i]
        need(key==("--"+name+"-fd").encode("ascii") and re.fullmatch(rb"[1-9][0-9]{0,5}",value) is not None)
        fd=int(value);need(fd>=3);fds.append(fd)
    need(len(set(fds))==len(fds));return tuple(fds)

def _proc(pid,role):
    gate();need(type(pid) is int and pid>1)
    p=Path("/proc")/str(pid)
    first=profile.common._proc_stat((p/"stat").read_bytes(),pid)
    profile.common._root_status((p/"status").read_bytes())
    args=exact_args((p/"cmdline").read_bytes(),role)
    need((p/"exe").resolve()==Path(sys.executable).resolve())
    need(profile.common._proc_stat((p/"stat").read_bytes(),pid)==first)
    return first,args

def observe_child():
    gate()
    need(os.geteuid()==os.getegid()==0)
    pid=os.getpid();(ppid,ticks),fds=_proc(pid,"child")
    need(ppid==os.getppid())
    (_,pticks),parent_fds=_proc(ppid,"parent");need(parent_fds==fds)
    identities=[]
    for name,fd in zip(ROLE_FIELDS,fds):
        a=profile._fd_identity(fd,ppid)
        if name=="work":need(stat.S_ISDIR(a.st_mode) and stat.S_IMODE(a.st_mode)==0o700)
        else:need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and stat.S_IMODE(a.st_mode)==0o400)
        identities.append((a.st_dev,a.st_ino))
    need(len(set(identities))==len(identities))
    need(_proc(pid,"child")==((ppid,ticks),fds) and _proc(ppid,"parent")[0][1]==pticks)
    return pid,ppid,ticks,pticks,fds,tuple(identities)

def _read_named(work_fd,name,limit):
    gate();need(name in reader.NAMES)
    from internal.runtime.current115_metadata_review_scope import _read_fd
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=work_fd)
    try:
        def ident(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        a=ident(os.fstat(fd));need(a==ident(os.stat(name,dir_fd=work_fd,follow_symlinks=False)))
        raw=_read_fd(fd,limit)
        need(a==ident(os.fstat(fd))==ident(os.stat(name,dir_fd=work_fd,follow_symlinks=False)))
        return a,raw
    finally:os.close(fd)

def _exit_ok(waited,expected_pid):
    need(type(waited) is tuple and len(waited)==2 and type(expected_pid) is int and expected_pid>1)
    pid,status=waited
    need(pid==expected_pid and type(status) is int and os.WIFEXITED(status) and os.WEXITSTATUS(status)==0)

@dataclass(frozen=True,slots=True,repr=False)
class _SpawnRegistry:
    parent_pid:int
    child_pid:int
    child_ticks:int
    pidfd:int
    fds:tuple
    private_dir_fd:int
    private_dir_identity:tuple
    private_identity:tuple
    work_identity:tuple

_registry=None

def _identity(s):
    return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def _private_identity(fd,directory_fd):
    a=os.fstat(fd);b=os.stat(PRIVATE,dir_fd=directory_fd,follow_symlinks=False)
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink,a.st_size)==(0,0,0o400,1,32))
    need(_identity(a)==_identity(b) and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    return _identity(a)

def _register_spawn(child_pid,pidfd,private_dir_fd):
    """Parent-only register before child released; no post-exit proc dependency.
    Future reviewed parent must actually own spawn/pidfd and custody path.
    """
    gate()
    global _registry
    need(_registry is None and type(pidfd) is int and pidfd>=3)
    parent_pid=os.getpid();(_,parent_ticks),fds=_proc(parent_pid,"parent")
    (ppid,child_ticks),child_fds=_proc(child_pid,"child")
    need(ppid==parent_pid and child_fds==fds)
    fdinfo=Path("/proc/self/fdinfo")/str(pidfd)
    need([l for l in fdinfo.read_bytes().splitlines() if l.startswith(b"Pid:")]==[b"Pid:\t"+str(child_pid).encode("ascii")])
    d=os.fstat(private_dir_fd)
    need(stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,0,0o700))
    w=os.fstat(fds[0]);need(stat.S_ISDIR(w.st_mode) and (w.st_uid,w.st_gid,stat.S_IMODE(w.st_mode))==(0,0,0o700))
    need((d.st_dev,d.st_ino)!=(w.st_dev,w.st_ino))
    key=_private_identity(fds[3],private_dir_fd)
    need(_identity((Path("/proc")/str(child_pid)/"fd"/str(fds[3])).stat())==key)
    need(_proc(parent_pid,"parent")[0][1]==parent_ticks)
    _registry=_SpawnRegistry(parent_pid,child_pid,child_ticks,pidfd,fds,private_dir_fd,(d.st_dev,d.st_ino),key,(w.st_dev,w.st_ino))

def _bounded_poll(pidfd,seconds):
    need(type(seconds) is int and 1<=seconds<=120)
    deadline=time.monotonic()+seconds
    poll=select.poll();poll.register(pidfd,select.POLLIN)
    while time.monotonic()<deadline:
        events=poll.poll(max(0,int((deadline-time.monotonic())*1000)))
        if events:
            need(events==[(pidfd,select.POLLIN)]);return True
    return False

def _watchdog(reg):
    # pidfd is the captured kernel object, not a reused numeric PID. No
    # proc cmdline read after spawn; exited/zombie child retains wait status.
    finished=_bounded_poll(reg.pidfd,60)
    if not finished:
        signal.pidfd_send_signal(reg.pidfd,signal.SIGKILL)
        need(_bounded_poll(reg.pidfd,5))
    waited=os.waitpid(reg.child_pid,os.WNOHANG)
    need(waited[0]==reg.child_pid)
    return waited,finished

def _destroy_registered_private(reg):
    d=os.fstat(reg.private_dir_fd)
    need((d.st_dev,d.st_ino)==reg.private_dir_identity)
    fd=reg.fds[3]
    need(_private_identity(fd,reg.private_dir_fd)==reg.private_identity)
    os.unlink(PRIVATE,dir_fd=reg.private_dir_fd);os.fsync(reg.private_dir_fd)
    need(PRIVATE not in os.listdir(reg.private_dir_fd) and os.fstat(fd).st_nlink==0)
    os.close(fd)
    # This proves only named inode removal and parent FD closure, NOT that
    # no other key copies exist. Actual host must independently prove that.

def reap_and_reread():
    """Parent-owned registry only; no caller pid, key inode or expected bytes.
    Future independently reviewed parent must obtain actual binding/phase and
    approved origin; this cannot mint authorization. Hard gate remains.
    """
    gate()
    global _registry
    reg=_registry;need(type(reg) is _SpawnRegistry and reg.parent_pid==os.getpid())
    reaped=False
    try:
        waited,finished=_watchdog(reg);reaped=True
        need(finished);_exit_ok(waited,reg.child_pid)
    finally:
        if reaped:
            try:_destroy_registered_private(reg)
            finally:os.close(reg.pidfd)
            _registry=None
        # If watchdog cannot prove reap retain registry/pidfd for emergency
        # host retirement. No normal retry or custody-disappearance claim.
    work_fd,approved_fd,pin_fd,_,intent_fd,intent_pin_fd=reg.fds
    w=os.fstat(work_fd);need((w.st_dev,w.st_ino)==reg.work_identity)
    from internal.runtime.current115_metadata_review_scope import _read_fd
    approved=_read_fd(approved_fd,8192);pin=_read_fd(pin_fd,65)
    need(re.fullmatch(rb"[a-f0-9]{64}\n",pin) is not None and reader.digest(approved)==pin[:-1].decode("ascii"))
    intent_raw=_read_fd(intent_fd,8192);intent_pin=_read_fd(intent_pin_fd,65)
    need(re.fullmatch(rb"[a-f0-9]{64}\n",intent_pin) is not None and reader.digest(intent_raw)==intent_pin[:-1].decode("ascii"))
    import json
    intent_record=json.loads(intent_raw.decode("ascii"),object_pairs_hook=reader._pairs)
    expected_pub=intent_record["fresh_source_policy_public_sha"]
    first=tuple(_read_named(work_fd,n,l) for n,l in zip(reader.NAMES,(8192,64,32)))
    need(len({i[:2] for i,_ in first})==3)
    raw,sig,pub=(v for _,v in first)
    need(raw==approved and reader.digest(pub)==expected_pub and len(sig)==64 and len(pub)==32)
    reader.Ed25519PublicKey.from_public_bytes(pub).verify(sig,reader.DOMAIN+raw)
    second=tuple(_read_named(work_fd,n,l) for n,l in zip(reader.NAMES,(8192,64,32)))
    need(first==second and _read_fd(approved_fd,8192)==approved and _read_fd(pin_fd,65)==pin and _read_fd(intent_fd,8192)==intent_raw and _read_fd(intent_pin_fd,65)==intent_pin)
    # Publication byte equality/signature only, independent live resident
    # source policy reader still verifies complete actual binding and source.
    return tuple(reader.digest(v) for _,v in first)

def main():
    gate()
    # Do not invoke resident publisher.publish: it requires resident
    # require_final_history_origin and caller-shaped metadata. Replace with a
    # separately reviewed kernel-origin function after reconstructing actual
    # binding + PhaseOne from protected live witness, then own signing key FD.
    need(False)

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit(78)
