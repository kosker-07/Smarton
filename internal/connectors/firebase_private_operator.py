"""Private durable Firebase project metadata operator; no customer browser or MFA."""
import hashlib,json,sqlite3,time,os,stat,sys
from . import firebase_project_live as f
SCHEMA="""CREATE TABLE grant_state (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), tenant TEXT NOT NULL, subject TEXT NOT NULL,
 project_id TEXT NOT NULL, project_number TEXT NOT NULL, credential_ref TEXT NOT NULL,
 principal_sha256 TEXT NOT NULL, binding_generation INTEGER NOT NULL, grant_generation INTEGER NOT NULL,
 expires_at INTEGER NOT NULL, active INTEGER NOT NULL CHECK(active IN (0,1)), approval_sha256 TEXT NOT NULL);
CREATE TRIGGER grant_monotonic BEFORE UPDATE ON grant_state
WHEN NEW.grant_generation<OLD.grant_generation OR NEW.binding_generation<OLD.binding_generation
OR ((NEW.tenant,NEW.subject,NEW.project_id,NEW.project_number,NEW.credential_ref,NEW.principal_sha256) IS NOT (OLD.tenant,OLD.subject,OLD.project_id,OLD.project_number,OLD.credential_ref,OLD.principal_sha256) AND NEW.binding_generation<=OLD.binding_generation)
OR ((NEW.expires_at,NEW.approval_sha256) IS NOT (OLD.expires_at,OLD.approval_sha256) AND NEW.grant_generation<=OLD.grant_generation)
OR (OLD.active=0 AND NEW.active=1 AND NEW.grant_generation<=OLD.grant_generation)
BEGIN SELECT RAISE(ABORT,'generation required');END;
CREATE TRIGGER grant_no_delete BEFORE DELETE ON grant_state BEGIN SELECT RAISE(ABORT,'grant deletion denied');END;
CREATE TABLE attempt (binding_sha256 BLOB PRIMARY KEY,binding_generation INTEGER NOT NULL,grant_generation INTEGER NOT NULL,started_at INTEGER NOT NULL,UNIQUE(binding_generation,grant_generation));
CREATE TABLE receipt (binding_sha256 BLOB PRIMARY KEY REFERENCES attempt(binding_sha256),request_sha256 BLOB NOT NULL,response_sha256 BLOB NOT NULL,grant_generation INTEGER NOT NULL,observed_at INTEGER NOT NULL,receipt_sha256 BLOB NOT NULL UNIQUE);
"""
def _hash(x):return hashlib.sha256(x).digest()
def _grant(db,now):
    row=db.execute("SELECT tenant,subject,project_id,project_number,credential_ref,principal_sha256,binding_generation,grant_generation,expires_at,active,approval_sha256 FROM grant_state WHERE singleton=1").fetchone()
    if row is None:return None
    tenant,subject,pid,num,ref,principal,bgen,ggen,expires,active,approval=row
    if not (f._identity(tenant) and f._identity(subject) and f._matches(f._PROJECT,pid) and f._matches(f._NUMBER,num) and int(num)<2**63 and f._matches(f._REF,ref) and f._matches(f._HEX,principal) and f._matches(f._HEX,approval) and f._gen(bgen) and f._gen(ggen) and type(expires) is int and now<expires and active==1):return None
    a=f.ProjectAuthority(tenant,subject,pid,num,ref,principal,bgen,ggen,expires,frozenset({f.SCOPE}),True,True,True)
    return a,approval,_hash(f._json(['firebase-private-service-v1',a.fingerprint.hex(),approval,expires]))
def _valid_token(t,a,now):
    return (type(t) is f.FirebaseToken and t.provenance=='trusted_service_identity' and t.credential_ref==a.credential_ref and t.principal_sha256==a.principal_sha256 and type(t.scopes) is frozenset and t.scopes==frozenset({f.SCOPE}) and type(t.expires_at) is int and now+15<t.expires_at and f._matches(f._TOKEN,t.value))
def _open(dbpath,readonly=False):
    db=sqlite3.connect(dbpath+("?mode=ro" if readonly else "?mode=rw"),isolation_level=None,timeout=0,uri=True)
    db.execute("PRAGMA foreign_keys=ON");db.execute("PRAGMA synchronous=FULL")
    return db
def _observe(dbpath,resolve,*,clock=time.time,wire=None):
    if wire is not None or not callable(resolve):return None
    db=_open(dbpath)
    try:
        db.execute("BEGIN IMMEDIATE")
        g=_grant(db,int(clock()))
        if g is None:return None
        a,approval,binding=g
        db.execute("INSERT INTO attempt VALUES (?,?,?,?)",(binding,a.binding_generation,a.grant_generation,int(clock())))
        db.execute("COMMIT")
        db.execute("BEGIN IMMEDIATE")
        oauth_initial=int(clock())
        if _grant(db,oauth_initial)!=g or oauth_initial+25>=a.expires_at:return None
        def current(checked):
            return db.in_transaction and _grant(db,checked)==g and db.execute("SELECT binding_generation,grant_generation FROM attempt WHERE binding_sha256=?",(binding,)).fetchone()==(a.binding_generation,a.grant_generation)
        oauth_calls=0;oauth_at=None
        def oauth_presend():
            nonlocal oauth_calls,oauth_at
            oauth_calls+=1;checked=int(clock())
            if oauth_calls!=1 or checked<oauth_initial or checked+25>=a.expires_at or not current(checked):raise ValueError('firebase OAuth admission')
            oauth_at=checked
        t=resolve(a.credential_ref,a.principal_sha256,oauth_presend)
        if oauth_calls!=1 or oauth_at is None:return None
        now=int(clock())
        if now<oauth_at or not current(now) or not _valid_token(t,a,now) or now+12>=a.expires_at:return None
        path='/v1beta1/projects/'+a.project_number
        sent_at=None;calls=0
        def presend():
            nonlocal sent_at,calls
            calls+=1;checked=int(clock())
            if calls!=1 or checked<now or not current(checked) or not _valid_token(t,a,checked) or checked+12>=a.expires_at:raise ValueError('firebase admission')
            sent_at=checked
        raw=f._https(path,t.value,presend)
        if calls!=1 or sent_at is None:return None
        f._parse(raw,a);end=int(clock())
        if end<sent_at or end>=t.expires_at or not current(end):return None
        req=_hash(f._json(['GET',f.HOST,path]));res=_hash(raw)
        digest=_hash(f._json(['firebase-service-receipt-v1',binding.hex(),req.hex(),res.hex(),a.grant_generation,end]))
        db.execute("INSERT INTO receipt VALUES (?,?,?,?,?,?)",(binding,req,res,a.grant_generation,end,digest));db.execute("COMMIT")
        return digest.hex()
    except Exception:return None
    finally:
        if db.in_transaction:db.execute("ROLLBACK")
        db.close()
def inspect(dbpath,*,now=None,max_age=900):
    if type(max_age) is not int or not 1<=max_age<=900:return None
    if now is None:now=int(time.time())
    db=_open(dbpath,readonly=True)
    try:
        db.execute("BEGIN");g=_grant(db,now)
        if g is None:return None
        a,approval,binding=g
        r=db.execute("SELECT request_sha256,response_sha256,grant_generation,observed_at,receipt_sha256 FROM receipt WHERE binding_sha256=?",(binding,)).fetchone()
        if r is None:return None
        req,res,gen,observed,digest=r
        if (type(observed) is not int or not 0<=now-observed<=max_age or gen!=a.grant_generation or not all(type(x) is bytes and len(x)==32 for x in (req,res,digest))):return None
        if req!=_hash(f._json(['GET',f.HOST,'/v1beta1/projects/'+a.project_number])):return None
        if digest!=_hash(f._json(['firebase-service-receipt-v1',binding.hex(),req.hex(),res.hex(),gen,observed])):return None
        return {'state':'PROJECT_METADATA_VERIFIED','asOf':observed,'source':'Firebase Management API','receiptSha':digest.hex(),'analyticsVerified':False,'readOnly':True}
    except Exception:return None
    finally:
        if db.in_transaction:db.execute("ROLLBACK")
        db.close()
STATE='/var/lib/smarton-firebase-private/state.sqlite3'
def _protected_path():
    parent=os.lstat(os.path.dirname(STATE));entry=os.lstat(STATE)
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid() or stat.S_IMODE(parent.st_mode)!=0o700 or not stat.S_ISREG(entry.st_mode) or entry.st_uid!=os.geteuid() or entry.st_nlink!=1 or stat.S_IMODE(entry.st_mode)!=0o600:raise ValueError('private state')
    return 'file:'+STATE
def main(argv=None):
    argv=sys.argv[1:] if argv is None else argv
    try:
        if argv not in (['inspect'],['verify']):raise ValueError('operation')
        dbpath=_protected_path()
        if argv==['verify']:
            from .firebase_service_account import resolve
            if os.environ.get('SMARTON_FIREBASE_PRIVATE_VERIFY')!='1' or _observe(dbpath,resolve) is None:raise ValueError('operation')
        result=inspect(dbpath);print(json.dumps(result or {'state':'NOT_VERIFIED'},separators=(',',':')))
        return 0 if result else 2
    except Exception:
        print('{"state":"NOT_VERIFIED"}');return 2
if __name__=='__main__':raise SystemExit(main())
