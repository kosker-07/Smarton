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
ALL_FRAMES=frozenset(WHEN+ACK)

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
    need(stat.S_ISFIFO(s.st_mode) and (flags&os.O_ACCMODE)==direction and flags&os.O_NONBLOCK)
    return s.st_dev,s.st_ino

def _peer_pipe(peer,local_fd,direction):
    _current(peer)
    need(direction in (os.O_RDONLY,os.O_WRONLY))
    ident=_pipe_metadata(local_fd,direction)
    root=Path("/proc")/str(peer.pid)
    entries=tuple((root/"fd").iterdir());need(len(entries)<=1024)
    matched=[]
    for path in entries:
        if not re.fullmatch(r"[0-9]{1,9}",path.name):need(False)
        if os.readlink(path)!="pipe:["+str(ident[1])+"]":continue
        s=path.stat();need(stat.S_ISFIFO(s.st_mode) and (s.st_dev,s.st_ino)==ident)
        info=(root/"fdinfo"/path.name).read_bytes()
        vals=[x.split()[1:] for x in info.splitlines() if x.startswith(b"flags:")]
        need(len(vals)==1 and len(vals[0])==1 and re.fullmatch(rb"[0-7]+",vals[0][0]) is not None)
        flags=int(vals[0][0],8)
        need((flags&os.O_ACCMODE)==(os.O_WRONLY if direction==os.O_RDONLY else os.O_RDONLY) and flags&os.O_NONBLOCK)
        matched.append(int(path.name))
    need(len(matched)==1)
    if peer.role=="child":need(matched[0]==peer.fds[3 if direction==os.O_WRONLY else 4])
    else:need(matched[0] not in peer.fds and matched[0]>=3)
    _current(peer);need(_pipe_metadata(local_fd,direction)==ident)
    return ident

def _validate_child_fds(fds,parent):
    gate()
    # The future parent passes only these five descriptors. pass_fds may
    # clear CLOEXEC across exec; restore it immediately after validation.
    need(type(fds) is tuple and len(fds)==5 and len(set(fds))==5 and os.geteuid()==os.getegid()==0)
    need(parent.role=="parent" and parent.pid==os.getppid())
    for fd in fds[:3]:
        s=os.fstat(fd);need((fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)==os.O_RDONLY and s.st_uid==s.st_gid==0)
        if fd==fds[2]:need(stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode)==0o700)
        else:need(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==0o400 and s.st_nlink==1)
    first=_peer_pipe(parent,fds[3],os.O_RDONLY);second=_peer_pipe(parent,fds[4],os.O_WRONLY)
    need(first!=second)
    for fd in fds:
        fcntl.fcntl(fd,fcntl.F_SETFD,fcntl.fcntl(fd,fcntl.F_GETFD)|fcntl.FD_CLOEXEC)
        need(fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC)
    _current(parent)
    need(_peer_pipe(parent,fds[3],os.O_RDONLY)==first and _peer_pipe(parent,fds[4],os.O_WRONLY)==second)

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

def _ready(fd,event,deadline):
    remaining=_remaining(deadline);need(remaining>0)
    p=select.poll();p.register(fd,event)
    got=p.poll(max(1,int(remaining*1000)))
    need(got==[(fd,event)] and time.monotonic()<deadline)

def _read_frame(fd,expected,deadline):
    need(expected in ALL_FRAMES)
    _ready(fd,select.POLLIN,deadline)
    # One atomic writer, one read. EOF, partial frame, more than one frame,
    # malformed/replayed/out-of-order frame all fail closed, no retry.
    got=os.read(fd,max(map(len,ALL_FRAMES))+1)
    need(got==expected and time.monotonic()<deadline)

def _write_frame(fd,frame,deadline):
    need(frame in ALL_FRAMES)
    _ready(fd,select.POLLOUT,deadline)
    need(os.write(fd,frame)==len(frame) and time.monotonic()<deadline)

def _send(peer,fd,frame,deadline):
    gate();before=_peer_pipe(peer,fd,os.O_WRONLY)
    _write_frame(fd,frame,deadline)
    need(_peer_pipe(peer,fd,os.O_WRONLY)==before)

def _receive(peer,fd,expected,deadline):
    gate();before=_peer_pipe(peer,fd,os.O_RDONLY)
    _read_frame(fd,expected,deadline)
    need(_peer_pipe(peer,fd,os.O_RDONLY)==before)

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

def run_parent_observer(*,intent_fd,intent_pin_fd,work_fd):
    # Exact pipe genesis/remote-end FD provenance, child process spawn,
    # validated locator and observed stages still missing. Never launch.
    gate();need(False)

def run_child_observer(fds):
    # No ACK before independent old/current/retired/native/stopped observation
    # adapters exist. No generic callback or caller-provided facts.
    gate();need(False)

if __name__=="__main__":
    try:gate();run_child_observer(exact_fd_args(sys.argv))
    except Exception:raise SystemExit(78)
