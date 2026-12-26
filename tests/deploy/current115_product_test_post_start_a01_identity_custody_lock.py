"""Dormant fixed same-scratch preliminary custody operation exclusion.

One immutable root-owned lock inode/pin per fresh exact synthetic scratch.
Nonblocking flock on the same read-only inode, never a bearer token, role,
permit, key or generic lock service. No stale/recreated inode recovery or
retry. All actual entrypoints HOLD pending dedicated issuer process review.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
import fcntl,os,re,stat
from internal.runtime.current115_metadata_review_scope import _read_fd
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_business_scratch import sha_scratch
from tests.deploy.current115_product_test_live_owner_current_continuation import need,canonical,digest,hexn
from tests.deploy.current115_product_test_post_start_a01_identity_custody import _record

LOCK_NAME="phase2-identity-only-custody.lock"
PIN_NAME="phase2-identity-only-custody-lock.pin"
LOCK_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_IDENTITY_ONLY_OPERATION_LOCK_V1"
PIN_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_IDENTITY_ONLY_OPERATION_LOCK_PIN_V1"
PIN_FIELDS=frozenset(("purpose","binding_sha","scratch_sha","work_dev","work_ino","lock_dev","lock_ino","lock_sha"))
NAMES=frozenset((LOCK_NAME,PIN_NAME))
_HELD_OPERATION=ContextVar("identity_only_custody_held_operation",default=None)

@dataclass(frozen=True,slots=True,repr=False)
class LockWork:
    path:Path
    dev:int
    ino:int
    binding_sha:str
    scratch_sha:str

@dataclass(frozen=True,slots=True,repr=False)
class FileIdentity:
    dev:int
    ino:int
    size:int
    mtime_ns:int
    ctime_ns:int

@dataclass(frozen=True,slots=True,repr=False)
class OperationLock:
    work:LockWork
    work_fd:int
    lock_fd:int
    lock_identity:FileIdentity
    pin_identity:FileIdentity
    lock_sha:str
    pin_sha:str
    pid:int

REVIEWED_STRICT40_CUSTODY_LOCK_PINS=(
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
    ("tests/deploy/current115_product_test_live_owner_current_continuation.py","1530b430aebca27ad3f39d77cdedf7eedefd5abf"),
    ("tests/deploy/current115_product_test_phase2_preliminary_parent.py","c4b1acd22a73d16dd44409da1675b7b04f3b25ff"),
)

def _reviewed_leaf_sources():
    from hashlib import sha1
    from pathlib import Path
    import re
    root=Path(__file__).resolve().parents[2]
    pins=REVIEWED_STRICT40_CUSTODY_LOCK_PINS
    required=frozenset(["internal/runtime/current115_metadata_review_scope.py","internal/runtime/current115_product_test_canonical_binding.py","tests/deploy/current115_product_test_business_scratch.py","tests/deploy/current115_product_test_live_owner_current_continuation.py","tests/deploy/current115_product_test_phase2_preliminary_parent.py"])
    need(type(pins) is tuple and len(pins)==len(required) and all(type(x) is tuple and len(x)==2 and type(x[0]) is type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==required and tuple(sorted(pins))==pins)
    for name,want in pins:
        p=root/name;need(p.is_file() and not p.is_symlink() and p.resolve()==p)
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def gate():
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent",))
    _reviewed_leaf_sources()

def _work(s,binding,scratch,runtime):
    need(type(binding) is ProductTestCanonicalBinding and sha_scratch(scratch)==binding.record()["scratch_identity_commitment_sha"])
    p=s.work;need(isinstance(p,Path) and type(s.prefix) is str and type(s.token) is str)
    need(re.fullmatch(r"[a-f0-9]{12}",s.token) is not None and s.prefix=="smarton-product-business-"+s.token
         and p.name==s.prefix and runtime==s.prefix+"-runtime")
    a=p.lstat();need(p.is_absolute() and p.resolve()==p and stat.S_ISDIR(a.st_mode)
         and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    return LockWork(p,a.st_dev,a.st_ino,binding.digest,sha_scratch(scratch))

def _check_work_fd(work,fd):
    need(type(work) is LockWork)
    a=work.path.lstat();b=os.fstat(fd)
    need(work.path.resolve()==work.path and all(stat.S_ISDIR(x.st_mode) and
         (x.st_uid,x.st_gid,stat.S_IMODE(x.st_mode),x.st_dev,x.st_ino)==(0,0,0o700,work.dev,work.ino) for x in (a,b)))
    need(fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC !=0)

@contextmanager
def _work_fd(work):
    fd=os.open(work.path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:_check_work_fd(work,fd);yield fd;_check_work_fd(work,fd)
    finally:os.close(fd)

def _identity(a):
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
    return FileIdentity(a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)

def _path_identity(work,work_fd,name):
    need(name in NAMES);_check_work_fd(work,work_fd)
    return _identity(os.stat(name,dir_fd=work_fd,follow_symlinks=False))

def _fd_identity(fd):
    need(fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC !=0)
    return _identity(os.fstat(fd))

def _write_once_at(work,work_fd,name,raw):
    need(name in NAMES and type(raw) is bytes and 0<len(raw)<=1024);_check_work_fd(work,work_fd)
    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400,dir_fd=work_fd)
    try:
        before=_fd_identity(f);need(os.write(f,raw)==len(raw));os.fsync(f)
        after=_fd_identity(f);need((before.dev,before.ino)==(after.dev,after.ino) and after.size==len(raw))
        need(_path_identity(work,work_fd,name)==after)
    finally:os.close(f)
    os.fsync(work_fd);_check_work_fd(work,work_fd);return after

def _open_read(work,work_fd,name):
    need(name in NAMES);_check_work_fd(work,work_fd)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=work_fd)
    try:
        need(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
        ident=_fd_identity(fd);need(_path_identity(work,work_fd,name)==ident)
        raw=_read_fd(fd,1024);need(_fd_identity(fd)==ident and _path_identity(work,work_fd,name)==ident)
        return fd,ident,raw
    except BaseException:os.close(fd);raise

def _lock_payload(work):
    return canonical(dict(purpose=LOCK_PURPOSE,binding_sha=work.binding_sha,scratch_sha=work.scratch_sha,work_dev=work.dev,work_ino=work.ino))

def _pin_payload(work,lock_identity,raw):
    return canonical(dict(purpose=PIN_PURPOSE,binding_sha=work.binding_sha,scratch_sha=work.scratch_sha,
        work_dev=work.dev,work_ino=work.ino,lock_dev=lock_identity.dev,lock_ino=lock_identity.ino,lock_sha=digest(raw)))

def _check_pair(work,lock_identity,raw,pin):
    # Exact current work identity, canonical payload and immutable pin; no
    # expiry/lease field. A stale old scratch/exact inode mismatch is HOLD.
    need(raw==_lock_payload(work))
    v=_record(pin,digest(pin),PIN_FIELDS)
    need(v["purpose"]==PIN_PURPOSE and all(type(v[k]) is int for k in ("work_dev","work_ino","lock_dev","lock_ino")))
    need((v["binding_sha"],v["scratch_sha"],v["work_dev"],v["work_ino"],v["lock_dev"],v["lock_ino"],v["lock_sha"])==
         (work.binding_sha,work.scratch_sha,work.dev,work.ino,lock_identity.dev,lock_identity.ino,digest(raw)))
    need(pin==_pin_payload(work,lock_identity,raw))

def prepare_identity_custody_lock(*,s,binding,scratch,runtime,retired):
    """Future single exact creation after actual same-live retired read."""
    gate()
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import RetiredIdentityOnlyContext,verify_retired_identity_only_current
    need(type(retired) is RetiredIdentityOnlyContext and retired.execution_authorized is False)
    phase=verify_retired_identity_only_current(s,binding,scratch,runtime,retired)
    need(phase==retired.phase1.phase1 and phase.execution_authorized is False)
    work=_work(s,binding,scratch,runtime)
    with _work_fd(work) as wfd:
        # Both absent exactly once, including no old pre-retirement lock.
        need(not (NAMES|{"phase.lock"})&set(os.listdir(wfd)))
        raw=_lock_payload(work)
        ident=_write_once_at(work,wfd,LOCK_NAME,raw)
        _write_once_at(work,wfd,PIN_NAME,_pin_payload(work,ident,raw))
        # Do not unlink a partially created lock/pin on error. No recreation.
        opened=_open_bound(work,wfd)
        try:_assert_identity(opened)
        finally:os.close(opened.lock_fd)

def _open_bound(work,wfd):
    pin_fd,pin_identity,pin=_open_read(work,wfd,PIN_NAME)
    try:need(_fd_identity(pin_fd)==pin_identity)
    finally:os.close(pin_fd)
    lock_fd,lock_identity,raw=_open_read(work,wfd,LOCK_NAME)
    try:
        _check_pair(work,lock_identity,raw,pin)
        need(_path_identity(work,wfd,PIN_NAME)==pin_identity)
        return OperationLock(work,wfd,lock_fd,lock_identity,pin_identity,digest(raw),digest(pin),os.getpid())
    except BaseException:os.close(lock_fd);raise

def _assert_identity(lease):
    """Exact unchanged inode/path/contents. Never reacquire or renew lock."""
    need(type(lease) is OperationLock and lease.pid==os.getpid())
    work=lease.work;wfd=lease.work_fd;fd=lease.lock_fd
    need(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    need(_fd_identity(fd)==lease.lock_identity and _path_identity(work,wfd,LOCK_NAME)==lease.lock_identity)
    need(digest(_read_fd(fd,1024))==lease.lock_sha and _fd_identity(fd)==lease.lock_identity)
    p,ident,pin=_open_read(work,wfd,PIN_NAME)
    try:need(ident==lease.pin_identity and digest(pin)==lease.pin_sha)
    finally:os.close(p)
    need(_path_identity(work,wfd,LOCK_NAME)==lease.lock_identity and _path_identity(work,wfd,PIN_NAME)==lease.pin_identity)

def assert_current(lease):
    # Internal process-local marker is set only after actual OS acquisition.
    # Not a caller flag, transferable permit, or substitute for the open FD.
    need(type(lease) is OperationLock and _HELD_OPERATION.get() is lease)
    _assert_identity(lease)

@contextmanager
def hold_operation_lock(s,binding,scratch,runtime):
    """Nonblocking exclusive local flock; no write-mode fallback or retry.

    The dedicated independently reviewed issuer/process route must call this
    around every custody operation. No descriptor is passed to any child.
    Holding the FD is not permission to issue anything. Missing, contended
    or unsupported flock is HOLD. Release/close on every failure; no unlink.
    """
    gate();need(_HELD_OPERATION.get() is None)
    work=_work(s,binding,scratch,runtime)
    with _work_fd(work) as wfd:
        lease=_open_bound(work,wfd);acquired=False;token=None
        try:
            _assert_identity(lease)
            try:fcntl.flock(lease.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:raise ValueError("preliminary operation lock HOLD") from None
            acquired=True;token=_HELD_OPERATION.set(lease)
            assert_current(lease)
            try:yield lease
            finally:assert_current(lease)
        finally:
            try:
                if token is not None:_HELD_OPERATION.reset(token)
            finally:
                try:
                    if acquired:fcntl.flock(lease.lock_fd,fcntl.LOCK_UN)
                finally:os.close(lease.lock_fd)
