"""Which backups a restore was ever started from. One small file, append only.

Kept by the operator outside both databases and outside every backup. Two facts
stay with the operator somewhere else and are given on every use: the identity
of the directory (device and inode, printed once by enroll) and the number of
attempts so far. An exchanged directory or an older copy of the file therefore
does not fit, and is refused.

A backup is issued once (generation, archive bytes, time, counters). A restore
attempt is something else and has its own number. Starting an attempt uses the
backup up. After a crash the attempt stays STARTED and nothing may be restored
until the operator says what happened. The same backup may be tried again only
after the operator recorded that the half-restored target was destroyed. Signing
an old backup again with a new number does not make it new: its bytes are known,
and its time and counters may not lie before the last one.
"""
import fcntl,json,os,re,stat
_NAME='restore-attempts';_LIMIT=1<<20
_HEX=re.compile('[a-f0-9]{64}',re.ASCII)
_BACKUP=('generation','archiveSHA256','rolesSHA256','capturedAt','dispatches','lastDispatchMicros')
STARTED,DONE,DESTROYED='STARTED','DONE','TARGET_DESTROYED'
_DIR=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC

class GenerationError(RuntimeError):
    """Fixed codes only."""

def _open_directory(path):
    """Every parent is root's or ours, no link, and nobody else can write in it."""
    if type(path) is not str or not path.startswith('/') or path!=os.path.normpath(path) or path.startswith('//') or path=='/':raise GenerationError('record directory')
    d=os.open('/',_DIR)
    try:
        parts=path[1:].split('/')
        for number,part in enumerate(parts,1):
            try:child=os.open(part,_DIR,dir_fd=d)
            except OSError:raise GenerationError('record directory') from None
            os.close(d);d=child;s=os.fstat(d)
            if number==len(parts):good=s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700
            else:good=s.st_uid in (0,os.getuid()) and not s.st_mode&0o022
            if not good:raise GenerationError('record directory')
        return d
    except BaseException:
        os.close(d);raise

def enroll(path):
    """Once, by the operator: an empty record, and the identity to write down."""
    d=_open_directory(path)
    try:
        fcntl.flock(d,fcntl.LOCK_EX);s=os.fstat(d)
        if os.listdir(d):raise GenerationError('record exists')
        _write(d,[]);return s.st_dev,s.st_ino
    finally:os.close(d)

def _write(d,entries):
    raw=json.dumps(entries,sort_keys=True,separators=(',',':')).encode('ascii')+b'\n'
    if len(raw)>_LIMIT:raise GenerationError('record full')
    name=_NAME+'.new'
    try:os.unlink(name,dir_fd=d)
    except FileNotFoundError:pass
    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=d)
    with os.fdopen(f,'wb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
    os.replace(name,_NAME,src_dir_fd=d,dst_dir_fd=d);os.fsync(d)

def _entry(e,number):
    count=lambda n:type(n) is int and 0<=n<1<<63
    return (type(e) is dict and set(e)=={*_BACKUP,'attempt','state'} and e['attempt']==number and e['state'] in (STARTED,DONE,DESTROYED)
        and all(count(e[k]) for k in ('attempt','generation','capturedAt','dispatches','lastDispatchMicros')) and e['generation']>0
        and all(type(e[k]) is str and _HEX.fullmatch(e[k]) for k in ('archiveSHA256','rolesSHA256')))

def _read(d):
    # A lost record is never read as "nothing restored yet".
    try:f=os.open(_NAME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=d)
    except OSError:raise GenerationError('record missing') from None
    with os.fdopen(f,'rb') as source:
        s=os.fstat(f);raw=source.read(_LIMIT+1) if stat.S_ISREG(s.st_mode) else b''
    if s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:raise GenerationError('record damaged')
    try:entries=json.loads(raw)
    except ValueError:raise GenerationError('record damaged') from None
    if type(entries) is not list or not all(_entry(e,n) for n,e in enumerate(entries,1)) or json.dumps(entries,sort_keys=True,separators=(',',':')).encode('ascii')+b'\n'!=raw:raise GenerationError('record damaged')
    return entries

class GenerationRecord:
    def __init__(self,path,identity,attempts):
        """identity and attempts come from the operator's own note, not from here."""
        if type(identity) is not tuple or len(identity)!=2 or any(type(n) is not int for n in (*identity,attempts)) or attempts<0:raise GenerationError('record note')
        self._path=path;self._identity=identity;self._attempts=attempts
    def _locked(self,work):
        d=_open_directory(self._path)
        try:
            fcntl.flock(d,fcntl.LOCK_EX);s=os.fstat(d)
            if (s.st_dev,s.st_ino)!=self._identity:raise GenerationError('record directory exchanged')
            entries=_read(d)
            if len(entries)!=self._attempts:raise GenerationError('record does not fit the note')
            return work(d,entries)
        finally:os.close(d)
    def floor(self):
        """The generation a manifest must be above. take() decides about a repeat."""
        def work(d,entries):
            if entries and entries[-1]['state']==STARTED:raise GenerationError('restore unresolved')
            used=entries[:-1] if entries and entries[-1]['state']==DESTROYED else entries
            return max((e['generation'] for e in used),default=0)
        return self._locked(work)
    def take(self,said):
        """said is a verified manifest. Durable before it returns; one caller wins."""
        try:
            mark=said['watermark'];new=dict(zip(_BACKUP,(said['generation'],said['parts']['archive']['sha256'],said['parts']['roles']['sha256'],said['capturedAt'],mark['dispatches'],mark['lastDispatchMicros'])))
        except (KeyError,TypeError):raise GenerationError('backup') from None
        def work(d,entries):
            number=len(entries)+1;entry={**new,'attempt':number,'state':STARTED}
            if not _entry(entry,number):raise GenerationError('backup')
            last=entries[-1] if entries else None
            if last and last['state']==STARTED:raise GenerationError('restore unresolved')
            repeat=last and last['state']==DESTROYED and all(last[k]==new[k] for k in _BACKUP)
            if not repeat:
                if any(e['archiveSHA256']==new['archiveSHA256'] or e['generation']>=new['generation'] for e in entries):raise GenerationError('backup used')
                if last and (new['capturedAt']<=last['capturedAt'] or any(new[k]<last[k] for k in ('dispatches','lastDispatchMicros'))):raise GenerationError('backup older')
            _write(d,entries+[entry]);self._attempts=number
            return number
        return self._locked(work)
    def close(self,attempt,state):
        """DONE after a confirmed restore, or the operator's word about the target."""
        if state not in (DONE,DESTROYED):raise GenerationError('state')
        def work(d,entries):
            if not entries or type(attempt) is not int or attempt!=len(entries) or entries[-1]['state']!=STARTED:raise GenerationError('no such attempt')
            _write(d,entries[:-1]+[{**entries[-1],'state':state}])
        self._locked(work)
