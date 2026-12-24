"""Customer-only Apple receipt reader; no provider or writer modules."""
from contextlib import closing
from datetime import date
from internal.contracts.service import Response
import re
_READER=("snapshot_v1.read_customer_apple(bytea)",)
def _sha(v):return type(v) is bytes and len(v)==32
class _Reader:
    def __init__(self,factory,*,expected_database):
        if not callable(factory) or type(expected_database) is not str or not expected_database:raise ValueError('Apple DB configuration')
        self._factory=factory;self._db=expected_database;self._role="apple_customer_reader";self._sigs=_READER
    def _call(self,digest=None):
        with closing(self._factory()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
            with db.transaction():
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp');db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='8s'")
                ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                     rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                     NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
                     NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY'),
                     NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','public') AND has_schema_privilege(current_user,n.oid,'CREATE'))
                     FROM pg_roles r WHERE rolname=current_user""").fetchone()
                if ident!=(self._db,self._role,self._role,True,True,True,True,True):raise ValueError()
                acl=db.execute("""SELECT (SELECT count(*)=%s FROM pg_proc p WHERE p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x)) AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                     NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND NOT(p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x))) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                     NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(len(self._sigs),list(self._sigs),list(self._sigs))).fetchone()
                if acl!=(True,True,True):raise ValueError()
                if digest is None:return True
                return db.execute("SELECT * FROM snapshot_v1.read_customer_apple(%s)",(digest,)).fetchall()
    def ready(self):
        try:return self._call() is True
        except Exception:return False

class CustomerAppleRepository(_Reader):
    """Session-only fixed read; no account or receipt selector and no provider call."""
    def __init__(self,factory,*,expected_database):super().__init__(factory,expected_database=expected_database)
    def latest(self,digest):
        if not _sha(digest):return Response(401,{})
        try:
            rows=self._call(digest)
            if len(rows)!=1 or len(rows[0])!=2:return Response(503,{})
            status,body=rows[0]
            if type(status) is not int or type(body) is not dict:return Response(503,{})
            if status in (401,404) and not body:return Response(status,{})
            if status!=200 or set(body)!={'source','metric','quality','day','asOf','taps'} or (body['source'],body['metric'],body['quality'])!=('apple_ads','taps','observed_not_final') or type(body['asOf']) is not int or not 0<body['asOf']<=253402300799 or type(body['taps']) is not int or not 0<=body['taps']<=2**53-1 or type(body['day']) is not str or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',body['day']):return Response(503,{})
            date.fromisoformat(body['day'])
            return Response(200,body)
        except Exception:return Response(503,{})

