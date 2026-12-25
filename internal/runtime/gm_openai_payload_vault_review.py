"""Review-only protected broker payload custody. No transport, worker read, or key.

An offline launcher must bind the broker-owned private directory identity.
The durable DB receipt is separate; a file alone confers no execution.
"""
from hashlib import sha256
import os,re,stat,fcntl
from contextlib import contextmanager

_MAX=1024*1024
_HEX=re.compile(r'^[0-9a-f]{64}$')
class ProtectedPayloadVault:
    def __init__(self, path, device, inode, owner, scope):
        if not (_HEX.fullmatch(scope) and type(device) is int and type(inode) is int and type(owner) is int and owner>0 and owner==os.geteuid()):
            raise ValueError('payload custody binding')
        self.fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        self.name=scope+'.payload';self.owner=owner;self.created=False;self.device=device;self.inode=inode
        s=os.fstat(self.fd)
        if not stat.S_ISDIR(s.st_mode) or (s.st_dev,s.st_ino,s.st_uid,stat.S_IMODE(s.st_mode))!=(device,inode,owner,0o700):
            self.close();raise ValueError('payload custody directory')
    def stage(self,payload,digest):
        if self.created or type(payload) is not bytes or not 0<len(payload)<=_MAX or not _HEX.fullmatch(digest) or sha256(payload).hexdigest()!=digest:
            raise ValueError('payload custody digest')
        fd=os.open(self.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self.fd)
        self.created=True
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(payload);f.flush();os.fchmod(f.fileno(),0o400);os.fsync(f.fileno())
            os.fsync(self.fd)
            return self.verify(digest)
        except Exception:
            self.discard();raise
    def verify(self,digest):
        if not _HEX.fullmatch(digest):raise ValueError('payload custody digest')
        fd=os.open(self.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self.fd)
        try:
            a=os.fstat(fd)
            if not stat.S_ISREG(a.st_mode) or a.st_uid!=self.owner or stat.S_IMODE(a.st_mode)!=0o400 or a.st_nlink!=1 or not 0<a.st_size<=_MAX:raise ValueError('payload custody file')
            with os.fdopen(fd,'rb',closefd=False) as f:actual=f.read(_MAX+1)
            b=os.fstat(fd)
            if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns) or len(actual)!=a.st_size or sha256(actual).hexdigest()!=digest:raise ValueError('payload custody changed')
            return (a.st_dev,a.st_ino,a.st_size,a.st_uid)
        finally:os.close(fd)
    @contextmanager
    def locked_receipt(self,digest):
        # Keep exact descriptor open across SQL claim; no bytes returned.
        with self.locked_payload(digest) as (receipt,_):yield receipt
    @contextmanager
    def locked_payload(self,digest):
        # Protected source UID only. No bytes leave this broker vault except
        # through an independently authorized one-shot protected transport.
        # Revalidate inode/digest/path before transaction success.
        if not _HEX.fullmatch(digest):raise ValueError('payload custody digest')
        fd=os.open(self.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self.fd)
        def measure():
            a=os.fstat(fd)
            if not stat.S_ISREG(a.st_mode) or a.st_uid!=self.owner or stat.S_IMODE(a.st_mode)!=0o400 or a.st_nlink!=1 or not 0<a.st_size<=_MAX:raise ValueError('payload custody file')
            b=os.pread(fd,_MAX+1,0);z=os.fstat(fd);path=os.stat(self.name,dir_fd=self.fd,follow_symlinks=False)
            identity=lambda q:(q.st_dev,q.st_ino,q.st_size,q.st_mtime_ns,q.st_ctime_ns)
            if identity(a)!=identity(z) or identity(a)!=identity(path) or len(b)!=a.st_size or sha256(b).hexdigest()!=digest:raise ValueError('payload custody changed')
            return (a.st_dev,a.st_ino,a.st_size,a.st_uid),identity(a),b
        try:
            fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB);before,identity,body=measure();yield before,body
            if measure()!=(before,identity,body):raise ValueError('payload custody changed during claim')
        finally:os.close(fd)
    def discard(self):
        if self.created:
            os.unlink(self.name,dir_fd=self.fd);os.fsync(self.fd);self.created=False
    def close(self):os.close(self.fd)

