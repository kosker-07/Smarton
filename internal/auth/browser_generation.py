"""Server-only, digest-only browser authority. No raw cookie state persisted."""
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
import secrets
from .session import _digest,SessionUnavailable

@dataclass(frozen=True,slots=True,repr=False)
class BrowserPointer:
    generation:int
    session_digest:bytes|None

class BrowserGenerations:
    def __init__(self,connections,*,expected_database,fixture_mode=False):
        if not callable(connections) or not isinstance(expected_database,str) or not expected_database or type(fixture_mode) is not bool:raise ValueError("browser authority")
        self._connect=connections;self._database=expected_database;self._fixture_mode=fixture_mode
    def _call(self,op,binding,expected=None,session=None):
        digest=_digest(binding)
        if digest is None:return None
        if expected is not None and (type(expected) is not int or not 0<=expected<=2**53-1):return None
        if session is not None and (type(session) is not bytes or len(session)!=32):return None
        try:
            with closing(self._connect()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":raise ValueError()
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                      nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.session_digest',true),''),
                      NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                       AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                      NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                      FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if row!=(self._database,"browser_session_runtime","browser_session_runtime",True,None,None,True,True):raise ValueError()
                    if op=="ready":
                        signature="snapshot_v1.browser_session_apply(text,bytea,bigint,bytea)"
                        row=db.execute("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),p.prosecdef,
                           pg_get_userbyid(p.proowner),p.provolatile='v' AND cardinality(p.proconfig)=1
                           AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                           has_schema_privilege(current_user,'snapshot_v1','USAGE') AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE')
                           FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure(%s)""",(signature,)).fetchone()
                        if row!=(True,True,"snapshot_owner",True,True):raise ValueError()
                        if db.execute("""SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                           WHERE n.nspname='snapshot_v1' AND p.oid<>to_regprocedure(%s)::oid AND has_function_privilege(current_user,p.oid,'EXECUTE'))""",(signature,)).fetchone()!=(True,):raise ValueError()
                        if db.execute("""SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                           WHERE n.nspname='snapshot_v1' AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT')
                             OR has_any_column_privilege(current_user,c.oid,'INSERT') OR has_any_column_privilege(current_user,c.oid,'UPDATE')
                             OR has_any_column_privilege(current_user,c.oid,'REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE')
                             OR has_table_privilege(current_user,c.oid,'TRUNCATE') OR has_table_privilege(current_user,c.oid,'TRIGGER')))""").fetchone()!=(True,):raise ValueError()
                    rows=db.execute("SELECT * FROM snapshot_v1.browser_session_apply(%s,%s,%s,%s)",(op,digest,expected,session)).fetchall()
                    if not rows:return None
                    if len(rows)!=1:raise ValueError()
                    g,s=rows[0]
                    if type(g) is not int or not 0<=g<=2**53-1 or (s is not None and (type(s) is not bytes or len(s)!=32)):raise ValueError()
                    return BrowserPointer(g,s)
        except Exception:raise SessionUnavailable("browser authority unavailable") from None
    def ready(self):
        # Random missing lookup exercises fixed restricted routine without
        # inserting rows. Errors are unavailable, never authorization.
        try:
            sample=secrets.token_urlsafe(32)
            row=self._call("ready",sample)
            if self._fixture_mode:return row is None or row==BrowserPointer(0,None)
            return row==BrowserPointer(0,None)
        except Exception:return False
    def bootstrap(self):
        token=secrets.token_urlsafe(32)
        return token if self._call("bootstrap",token)==BrowserPointer(0,None) else None
    def read(self,binding):return self._call("read",binding)
    def begin(self,binding,expected):return self._call("begin",binding,expected)
    def commit(self,binding,expected,session_digest):return self._call("commit",binding,expected,session_digest)
    def clear(self,binding,expected,session_digest):return self._call("clear",binding,expected,session_digest)
