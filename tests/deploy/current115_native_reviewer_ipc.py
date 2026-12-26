"""Disposable exact phase IPC publication; final path never visible incomplete."""
import ctypes,errno,os,secrets,stat
from pathlib import Path
PHASES=frozenset(("INITIAL_AUTHENTICATED","READY_FOR_NATIVE_CLAIM","FORM_OPENED","ACTION_STORED","REVIEW_CALLBACK","CALLBACK_REPLAY_REFUSED","FORM_REPLAY_REFUSED"))
class Hold(RuntimeError):pass
def need(ok):
    if ok is not True:raise Hold("phase publication HOLD")
def publish_phase(path,raw,*,uid,gid,mode):
    p=Path(path)
    need(p.is_absolute() and p.name in PHASES and type(raw) is bytes and 0<len(raw)<=1024)
    need(type(uid) is int and type(gid) is int and uid==os.geteuid() and mode==(0o440 if uid==0 else 0o400))
    d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    tmp=".phase-stage-"+secrets.token_hex(16);fd=None;created=False
    try:
        s=os.fstat(d)
        need(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(uid,gid,0o750 if uid==0 else 0o700))
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d);created=True
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(fd)
        if uid==0:os.fchown(fd,uid,gid)
        os.fchmod(fd,mode)
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink,a.st_size)==(uid,gid,mode,1,len(raw)))
        # Linux same-directory atomic no-replace, never link or overwrite existing
        # phase target. Both original readers retain their exact inode/size checks.
        libc=ctypes.CDLL(None,use_errno=True)
        rename=libc.renameat2;rename.argtypes=(ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint);rename.restype=ctypes.c_int
        if rename(d,os.fsencode(tmp),d,os.fsencode(p.name),1)!=0:
            raise OSError(ctypes.get_errno(),"phase publication refused")
        created=False
    finally:
        if fd is not None:os.close(fd)
        if created:os.unlink(tmp,dir_fd=d)
        os.close(d)
