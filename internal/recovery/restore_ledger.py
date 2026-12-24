"""Which restores were ever started, and how each one ended. Append only.

Every step is one signed line that contains the digest of the line before it.
The number and digest of the newest line are also held by an anchor on another
server that only moves forward (restore_anchor_v1). A changed, shortened,
exchanged or older ledger therefore never fits, also when it has the same number
of lines. The ledger is written first, then the anchor; the target is touched
only after both. If anything in between is uncertain, everything is refused until
the operator calls settle(), which can only finish the one step already written.

A backup is issued once (generation, bytes, time, counters). An attempt is one
backup into one target. A started attempt that did not finish blocks the rest.
Its backup may be used again only with a receipt that this target is gone, made
by the separate checker (destruction_receipt), never on anybody's word.
"""
import fcntl,hmac,json,os,re,stat
from hashlib import sha256
_NAME='restore-ledger';_LIMIT=1<<20;_ZERO='0'*64
_HEX=re.compile('[a-f0-9]{64}',re.ASCII);_NUM=re.compile('[0-9]{1,20}',re.ASCII)
_BACKUP=('sourceSystem','database','generation','archiveSHA256','rolesSHA256','capturedAt','expiresAt','dispatches','lastDispatchMicros')
STARTED,DONE,DESTROYED='STARTED','DONE','TARGET_DESTROYED'
_DIR=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC

class LedgerError(RuntimeError):
    """Fixed codes only."""

def _key(key):
    if type(key) is not bytes or not 32<=len(key)<=128:raise LedgerError('ledger key')
    return key
def _bytes(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def _mac(purpose,body,key):return hmac.new(_key(key),purpose+b'\n'+body,sha256).hexdigest().encode('ascii')

def _open_directory(path):
    """Every parent is root's or ours, no link, and nobody else can write in it."""
    if type(path) is not str or not path.startswith('/') or path!=os.path.normpath(path) or path.startswith('//') or path=='/':raise LedgerError('record directory')
    d=os.open('/',_DIR)
    try:
        parts=path[1:].split('/')
        for number,part in enumerate(parts,1):
            try:child=os.open(part,_DIR,dir_fd=d)
            except OSError:raise LedgerError('record directory') from None
            os.close(d);d=child;s=os.fstat(d)
            if number==len(parts):good=s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700
            else:good=s.st_uid in (0,os.getuid()) and not s.st_mode&0o022
            if not good:raise LedgerError('record directory')
        return d
    except BaseException:
        os.close(d);raise

def target_identity(system,database):
    """What the operator names beforehand and the live server must confirm."""
    if type(system) is not str or not _NUM.fullmatch(system) or type(database) is not str or not re.fullmatch('[a-z][a-z0-9_]{0,62}',database):raise LedgerError('target')
    return {'system':system,'database':database}

class PgAnchor:
    """The anchor through its two functions; the login role can do nothing else."""
    def __init__(self,connect,expected_database):self._connect=connect;self._database=expected_database
    def _run(self,query,args=()):
        with self._connect() as db:
            if db.execute("SELECT current_database(),session_user,current_setting('synchronous_commit')").fetchone()!=(self._database,'restore_anchor_writer','on'):raise LedgerError('anchor')
            return db.execute(query,args).fetchone()
    def read(self):return self._run('SELECT * FROM restore_anchor_v1.read()')
    def advance(self,seq,digest,new):return self._run('SELECT restore_anchor_v1.advance(%s,%s,%s)',(seq,digest,new))==(True,)

def enroll(path,anchor):
    """Once, by the operator: an empty ledger, and the identity to write down."""
    d=_open_directory(path)
    try:
        fcntl.flock(d,fcntl.LOCK_EX);s=os.fstat(d)
        if os.listdir(d) or tuple(anchor.read())!=(0,_ZERO):raise LedgerError('ledger exists')
        _write(d,b'');return s.st_dev,s.st_ino
    finally:os.close(d)

def _write(d,raw):
    if len(raw)>_LIMIT:raise LedgerError('ledger full')
    name=_NAME+'.new'
    try:os.unlink(name,dir_fd=d)
    except FileNotFoundError:pass
    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=d)
    with os.fdopen(f,'wb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
    os.replace(name,_NAME,src_dir_fd=d,dst_dir_fd=d);os.fsync(d)

def _read(d):
    # A lost ledger is never read as "nothing restored yet".
    try:f=os.open(_NAME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=d)
    except OSError:raise LedgerError('ledger missing') from None
    with os.fdopen(f,'rb') as source:
        s=os.fstat(f);raw=source.read(_LIMIT+1) if stat.S_ISREG(s.st_mode) else None
    if raw is None or len(raw)>_LIMIT or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:raise LedgerError('ledger damaged')
    return raw

def _steps(raw,key):
    """Signature of each line first, then the chain, then the meaning."""
    steps=[];last=_ZERO
    if raw and not raw.endswith(b'\n'):raise LedgerError('ledger damaged')
    for n,line in enumerate(raw.split(b'\n')[:-1],1):
        body,space,seal=line.rpartition(b' ')
        if not space or not hmac.compare_digest(_mac(b'restore-ledger-v1',body,key),seal):raise LedgerError('ledger signature')
        e=json.loads(body)
        if e['seq']!=n or e['prev']!=last:raise LedgerError('ledger chain')
        last=sha256(line).hexdigest();steps.append((e,last))
    return steps

def _backup(said):
    try:
        mark=said['watermark'];b=dict(zip(_BACKUP,(said['sourceSystem'],said['database'],said['generation'],said['parts']['archive']['sha256'],said['parts']['roles']['sha256'],said['capturedAt'],said['expiresAt'],mark['dispatches'],mark['lastDispatchMicros'])))
    except (KeyError,TypeError):raise LedgerError('backup') from None
    if any(type(b[k]) is not int or not 0<=b[k]<1<<63 for k in ('generation','capturedAt','expiresAt','dispatches','lastDispatchMicros')) or b['generation']<1 or any(type(b[k]) is not str or not _HEX.fullmatch(b[k]) for k in ('archiveSHA256','rolesSHA256')) or type(b['sourceSystem']) is not str or type(b['database']) is not str:raise LedgerError('backup')
    return b

def destruction_receipt(admin,step,target,*,now,key):
    """Made by the separate checker with its own key, which the ledger's user does
    not have. admin('postgres') is the server that holds the target."""
    if type(step) is not str or not _HEX.fullmatch(step):raise LedgerError('receipt')
    with admin('postgres') as db:
        if db.execute('SELECT system_identifier::text FROM pg_control_system()').fetchone()!=(target['system'],):raise LedgerError('target server')
        if db.execute('SELECT count(*) FROM pg_database WHERE datname=%s',(target['database'],)).fetchone()!=(0,):raise LedgerError('target not destroyed')
    body=_bytes({'result':'DATABASE_ABSENT','step':step,'target':target,'observedAt':now})
    return body+b' '+_mac(b'target-destroyed-v1',body,key)

class RestoreLedger:
    def __init__(self,path,identity,anchor,key):
        """identity is the operator's note of the directory (device, inode)."""
        if type(identity) is not tuple or len(identity)!=2 or any(type(n) is not int for n in identity):raise LedgerError('ledger note')
        self._path=path;self._identity=identity;self._anchor=anchor;self._key=_key(key)
    def _locked(self,work,settle=False):
        d=_open_directory(self._path)
        try:
            fcntl.flock(d,fcntl.LOCK_EX);s=os.fstat(d)
            if (s.st_dev,s.st_ino)!=self._identity:raise LedgerError('ledger directory exchanged')
            raw=_read(d);steps=_steps(raw,self._key);held=tuple(self._anchor.read())
            ends=[(0,_ZERO)]+[(e['seq'],digest) for e,digest in steps]
            if settle:
                if len(ends)<2 or held!=ends[-2]:raise LedgerError('nothing to settle')
                if self._anchor.advance(*held,ends[-1][1]) is not True:raise LedgerError('anchor')
                return None
            if held!=ends[-1]:raise LedgerError('ledger does not fit the anchor')
            return work(d,raw,steps)
        finally:os.close(d)
    def _append(self,d,raw,steps,event):
        prev=steps[-1][1] if steps else _ZERO
        body=_bytes({**event,'seq':len(steps)+1,'prev':prev});line=body+b' '+_mac(b'restore-ledger-v1',body,self._key);digest=sha256(line).hexdigest()
        _write(d,raw+line+b'\n')
        if self._anchor.advance(len(steps),prev,digest) is not True:raise LedgerError('anchor')
        return digest
    def settle(self):
        """Operator only: the last step was written, the anchor did not confirm it."""
        self._locked(None,settle=True)
    def floor(self):
        """The generation a manifest must be above. start() decides about a repeat."""
        def work(d,raw,steps):
            if steps and steps[-1][0]['kind']==STARTED:raise LedgerError('restore unresolved')
            starts=[e for e,_ in steps if e['kind']==STARTED]
            if steps and steps[-1][0]['kind']==DESTROYED:
                again=starts[-1]['backup'];starts=[e for e in starts if e['backup']!=again]
            return max((e['backup']['generation'] for e in starts),default=0)
        return self._locked(work)
    def start(self,said,target):
        """said is a verified manifest. Returns the digest that names this attempt."""
        new=_backup(said);target=target_identity(target['system'],target['database'])
        if target['system']==new['sourceSystem']:raise LedgerError('target is the source')
        def work(d,raw,steps):
            last=steps[-1][0] if steps else None
            if last and last['kind']==STARTED:raise LedgerError('restore unresolved')
            starts=[e['backup'] for e,_ in steps if e['kind']==STARTED]
            if not (last and last['kind']==DESTROYED and starts[-1]==new):
                if any(b['archiveSHA256']==new['archiveSHA256'] or b['generation']>=new['generation'] for b in starts):raise LedgerError('backup used')
                if starts and (new['capturedAt']<=starts[-1]['capturedAt'] or any(new[k]<starts[-1][k] for k in ('dispatches','lastDispatchMicros'))):raise LedgerError('backup older')
            return self._append(d,raw,steps,{'kind':STARTED,'backup':new,'target':target})
        return self._locked(work)
    def _end(self,step,kind,evidence,check):
        def work(d,raw,steps):
            if not steps or steps[-1][0]['kind']!=STARTED or steps[-1][1]!=step:raise LedgerError('no such attempt')
            check(steps[-1][0])
            return self._append(d,raw,steps,{'kind':kind,'attempt':step,'evidence':evidence})
        return self._locked(work)
    def done(self,step):return self._end(step,DONE,None,lambda e:None)
    def destroyed(self,step,receipt,*,checker_key,now):
        if checker_key==self._key:raise LedgerError('checker key')
        def check(started):
            body,space,seal=receipt.rpartition(b' ') if type(receipt) is bytes else (b'',b'',b'')
            if not space or not hmac.compare_digest(_mac(b'target-destroyed-v1',body,checker_key),seal):raise LedgerError('receipt signature')
            r=json.loads(body)
            if r!={'result':'DATABASE_ABSENT','step':step,'target':started['target'],'observedAt':r.get('observedAt')} or type(r['observedAt']) is not int or not now-600<=r['observedAt']<=now:raise LedgerError('receipt')
        return self._end(step,DESTROYED,sha256(receipt).hexdigest() if type(receipt) is bytes else None,check)
