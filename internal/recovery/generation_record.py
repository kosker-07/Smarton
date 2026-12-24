"""The last backup generation that a restore was started from.

Kept by the operator outside both databases and outside every backup. A restore
takes its generation here before it touches anything. A crash after that point
does not give it back: the operator signs the same backup again with a new number.
"""
import fcntl,os,re,stat
_NAME='last-restored-generation'
_LINE=re.compile(rb'(0|[1-9][0-9]{0,17})\n')

class GenerationError(RuntimeError):
    """Fixed codes only."""

class GenerationRecord:
    def __init__(self,directory):
        info=os.lstat(directory)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:raise GenerationError('record directory')
        self._directory=str(directory);self._path=os.path.join(self._directory,_NAME)
    def _locked(self,work):
        # The directory itself is locked, so replacing the file cannot split the lock.
        d=os.open(self._directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            fcntl.flock(d,fcntl.LOCK_EX)
            return work(d)
        finally:os.close(d)
    def _write(self,d,value):
        name=_NAME+'.new'
        try:os.unlink(name,dir_fd=d)
        except FileNotFoundError:pass
        f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=d)
        try:
            os.write(f,b'%d\n'%value);os.fsync(f)
        finally:os.close(f)
        os.replace(name,_NAME,src_dir_fd=d,dst_dir_fd=d);os.fsync(d)
    def _read(self,d):
        # A lost record is never read as "nothing restored yet".
        try:f=os.open(_NAME,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=d)
        except OSError:raise GenerationError('record missing') from None
        try:
            info=os.fstat(f);raw=os.read(f,64)
        finally:os.close(f)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or not _LINE.fullmatch(raw):raise GenerationError('record damaged')
        return int(raw)
    def create(self,value):
        """Once, by the operator, with the number they know from elsewhere."""
        if type(value) is not int or not 0<=value<10**18:raise GenerationError('generation')
        def work(d):
            if os.path.lexists(self._path):raise GenerationError('record exists')
            self._write(d,value)
        self._locked(work)
    def last(self):return self._locked(self._read)
    def take(self,generation):
        """Durable before it returns; exactly one caller wins."""
        if type(generation) is not int or not 0<generation<10**18:raise GenerationError('generation')
        def work(d):
            if generation<=self._read(d):raise GenerationError('generation used')
            self._write(d,generation)
        self._locked(work)
