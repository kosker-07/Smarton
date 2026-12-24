"""Owner-password-only session ledger; never issues a customer/MFA context."""
from contextlib import closing
import hashlib,re,secrets
TOKEN=re.compile(r'[A-Za-z0-9_-]{43}',re.ASCII)
def digest(token):
    return hashlib.sha256(token.encode('ascii')).digest() if type(token) is str and TOKEN.fullmatch(token) else None
def kdf(password,salt):
    p=password.encode('utf-8')
    if not 1<=len(p)<=256 or type(salt) is not bytes or len(salt)!=32: raise ValueError('credential')
    return hashlib.scrypt(p,salt=salt,n=32768,r=8,p=1,maxmem=64*1024*1024,dklen=32)
class OwnerAuthority:
    def __init__(self,connect,database): self.connect=connect;self.database=database
    def _call(self,fn,*args):
        if fn not in ('reserve_attempt','enroll','read_verifier','issue_session','resolve_session','revoke_session'):raise ValueError('operation')
        with closing(self.connect()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError('connection')
            with db.transaction():
                db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                proof=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                 NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                 NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                 FROM pg_roles r WHERE rolname=current_user""").fetchone()
                role='owner_password_runtime'
                if proof!=(self.database,role,role,True,True,True):raise ValueError('authority')
                query='SELECT * FROM owner_password_v1.'+fn+'('+','.join(['%s']*len(args))+')'
                rows=db.execute(query,args).fetchall()
            return rows
    def _bool(self,fn,*args):
        rows=self._call(fn,*args)
        if rows not in ([(True,)],[(False,)]) or type(rows[0][0]) is not bool:raise ValueError('authority result')
        return rows[0][0]
    def credential(self):
        rows=self._call('read_verifier')
        if not rows:return None
        if len(rows)!=1 or len(rows[0])!=2 or not all(type(x) is bytes and len(x)==32 for x in rows[0]):raise ValueError('credential result')
        return rows[0]
    def reserve(self):return self._bool('reserve_attempt')
    def enroll(self,password):
        salt=secrets.token_bytes(32);return self._bool('enroll',salt,kdf(password,salt))
    def issue(self):
        token=secrets.token_urlsafe(32)
        return token if self._bool('issue_session',digest(token)) else None
    def resolve(self,token):
        d=digest(token);return d is not None and self._bool('resolve_session',d)
    def revoke(self,token):
        d=digest(token);return d is not None and self._bool('revoke_session',d)
