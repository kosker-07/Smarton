"""Review-only local peer metadata transport for GM source/custody.

This is NOT SourceAuthorityGateway or PrivateStoreOwnerGateway; it never
implements raw projection or OwnerLocalPrivateStoreCustody.read_exact.
Provisioner supplies an already-open root-managed binding fd and an accepted
AF_UNIX SOCK_SEQPACKET connection. No pathname, listener, DB role or credential
is supplied by this interface. The separate trusted DB witness context is
mandatory; this proposal does not provision it or assert live DB authority.
"""
from dataclasses import dataclass
import fcntl,json,os,re,socket,stat,struct,time,threading

_HEX=re.compile(r"[a-f0-9]{64}\Z",re.ASCII)
_MAX=2048
_SEEN=set()
_SEEN_LOCK=threading.Lock()

def _start_ticks(pid):
    # Numeric PID only from the pinned root file or kernel SO_PEERCRED.
    # Last ')' terminates comm even if it contains spaces or parentheses.
    with open('/proc/'+str(pid)+'/stat','rb') as f:raw=f.read(4096)
    if len(raw)>=4096 or not raw.startswith(str(pid).encode()+b' ('):raise ValueError('process stat')
    return int(raw[raw.rindex(b')')+2:].split()[19])

def _sha(v):return type(v) is str and _HEX.fullmatch(v) is not None
def _int(v):return type(v) is int and v>0
def _wire(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def _obj(raw):
    def unique(items):
        if len(items)!=len(dict(items)):raise ValueError("duplicate")
        return dict(items)
    if not 0<len(raw)<=_MAX:raise ValueError("bounds")
    value=json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    if type(value) is not dict or _wire(value)!=raw:raise ValueError("noncanonical")
    return value

@dataclass(frozen=True)
class PeerBinding:
    source_uid:int
    source_pid:int
    source_start_ticks:int
    custody_uid:int
    custody_pid:int
    custody_start_ticks:int
    enrollment_sha256:str
    custody_sha256:str
    scope_sha256:str
    witness_sha256:str
    request_sha256:str
    expires_at:int

def _valid(b,now):
    return (type(b) is PeerBinding and type(now) in (int,float)
        and all(_int(x) for x in (b.source_uid,b.source_pid,b.source_start_ticks,b.custody_uid,b.custody_pid,b.custody_start_ticks,b.expires_at))
        and b.source_uid!=b.custody_uid and b.source_pid!=b.custody_pid
        and all(_sha(x) for x in (b.enrollment_sha256,b.custody_sha256,b.scope_sha256,b.witness_sha256,b.request_sha256))
        and now<b.expires_at<=now+120)

def load_binding(fd,clock=time.time):
    """Only an inherited root-owned read-only regular file fd, not a path.
    Root may provision a short-lived one-shot binding, never a caller.
    The descriptor is never read if shape/owner/mode fails.
    """
    try:
        if type(fd) is not int or fd<0 or fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE!=os.O_RDONLY:return None
        a=os.fstat(fd)
        def shape(s):return (stat.S_ISREG(s.st_mode),s.st_uid,stat.S_IMODE(s.st_mode),s.st_nlink,s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if not stat.S_ISREG(a.st_mode) or a.st_uid!=0 or stat.S_IMODE(a.st_mode) not in (0o400,0o440,0o444) or a.st_nlink!=1 or not 0<a.st_size<=_MAX:return None
        raw=os.pread(fd,_MAX+1,0)
        if len(raw)!=a.st_size or shape(os.fstat(fd))!=shape(a):return None
        b=PeerBinding(**_obj(raw))
        return b if _valid(b,clock()) else None
    except (OSError,ValueError,TypeError):return None

@dataclass(frozen=True)
class MetadataWitness:
    enrollment_sha256:str
    custody_sha256:str
    scope_sha256:str
    witness_sha256:str
    expires_at:int
    source_access_authorized:bool=False
    storage_read_authorized:bool=False

def _expected(b):
    return MetadataWitness(b.enrollment_sha256,b.custody_sha256,b.scope_sha256,b.witness_sha256,b.expires_at)

def _proof(w,b):
    # Equality alone would accept int 0 as False. Require exact bool type.
    return (type(w) is MetadataWitness and w.source_access_authorized is False
        and w.storage_read_authorized is False and w==_expected(b))

def _request(b):
    return _wire(dict(kind="gm-metadata-witness-v1",enrollment_sha256=b.enrollment_sha256,
        custody_sha256=b.custody_sha256,scope_sha256=b.scope_sha256,witness_sha256=b.witness_sha256,
        request_sha256=b.request_sha256,expires_at=b.expires_at))

def _response(b):
    return _wire(dict(kind="gm-metadata-witness-v1",enrollment_sha256=b.enrollment_sha256,
        custody_sha256=b.custody_sha256,scope_sha256=b.scope_sha256,witness_sha256=b.witness_sha256,
        request_sha256=b.request_sha256,expires_at=b.expires_at,source_access_authorized=False,
        storage_read_authorized=False))

class MetadataPeer:
    """One attempt only per root binding instance; no retry/endpoint discovery.

    current() supplies a trusted DB witness scoped to this held transaction;
    it must independently validate the canonical witness and both actors,
    including revocation, expiry and transaction liveness, not caller data.
    lock() encloses the transaction; current() is checked before and after
    protocol traffic, with no reply on uncertain source/custody witness.
    No implementation of that DB lock is introduced here.
    """
    def __init__(self,binding_fd,*,side,lock=None,enabled=False,clock=time.time):
        self._binding=load_binding(binding_fd,clock) if enabled is True else None
        self._side=side
        self._lock=lock
        self._clock=clock
        self._mutex=threading.Lock()
        self._used=False
    def _peer(self,conn,b):
        if (type(conn) is not socket.socket or conn.family!=socket.AF_UNIX
            or conn.type!=socket.SOCK_SEQPACKET or self._side not in ("source","custody")):return False
        mine=(b.source_uid,b.source_pid) if self._side=="source" else (b.custody_uid,b.custody_pid)
        other=(b.custody_uid,b.custody_pid) if self._side=="source" else (b.source_uid,b.source_pid)
        pid,uid,_=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
        return ((os.geteuid(),os.getpid())==mine and (uid,pid)==other
            and _start_ticks(b.source_pid)==b.source_start_ticks and _start_ticks(b.custody_pid)==b.custody_start_ticks)
    def exchange(self,conn):
        with self._mutex:
            if self._used:
                if type(conn) is socket.socket:conn.close()
                return None
            self._used=True
        b=self._binding
        try:
            if not _valid(b,self._clock()) or not callable(self._lock) or not self._peer(conn,b):return None
            # Process-lifetime replay fence; root binding includes both process
            # start ticks, so a replacement process cannot reuse it. Bounded and fail closed.
            with _SEEN_LOCK:
                if b.request_sha256 in _SEEN or len(_SEEN)>=1024:return None
                _SEEN.add(b.request_sha256)
            conn.settimeout(min(2.0,b.expires_at-self._clock()))
            with self._lock(b) as current:
                if not callable(current) or not _proof(current(),b):return None
                if self._side=="source":
                    if conn.send(_request(b))!=len(_request(b)):return None
                    expected=_response(b)
                else:expected=_request(b)
                raw,anc,flags,_=conn.recvmsg(_MAX+1,0)
                if anc or flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) or raw!=expected:return None
                if not _valid(b,self._clock()) or not self._peer(conn,b) or not _proof(current(),b):return None
                if self._side=="source":
                    # Source transaction stays held until custody response,
                    # which must follow custody's successful context finish.
                    return _expected(b)
            # Custody only: SQL finish/commit has succeeded while source waits.
            # A context-exit denial cannot emit even a metadata acknowledgement.
            # This reply is fixed metadata, never storage/source authority.
            if not _valid(b,self._clock()) or not self._peer(conn,b):return None
            if conn.send(_response(b))!=len(_response(b)):return None
            return _expected(b)
        except Exception:return None
        finally:
            # On every terminal branch close the one connection (no second RPC).
            if type(conn) is socket.socket:conn.close()
