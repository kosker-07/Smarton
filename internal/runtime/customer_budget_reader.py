"""Default-off proposal reader for one signed-in customer monthly budget."""
from contextlib import closing,contextmanager
from internal.contracts.service import Response
from datetime import date

READER='customer_budget_reader'
_SIGNATURES={READER:('snapshot_v1.read_customer_budget(bytea)',)}
_BODY='98fa7d1c725f9bfc21b18724cdfd33df5a0df40b80f36cf5f02b5b9d74cfa62a'


class ProjectionDenied(RuntimeError):pass
def _need(ok):
    if not ok:raise ProjectionDenied('budget projection unavailable')

@contextmanager
def _transaction(factory,role,database):
    _need(role in _SIGNATURES and callable(factory) and type(database) is str and 1<=len(database)<=63)
    with closing(factory()) as db:
        _need(db.autocommit is False and db.info.transaction_status.name=='IDLE')
        with db.transaction():
            db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
            db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
            db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
            row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
              nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.budget_view_subject',true),''),
              nullif(current_setting('smarton.budget_view_digest',true),''),nullif(current_setting('smarton.budget_subject',true),''),
              rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
              NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
              FROM pg_roles r WHERE rolname=current_user""").fetchone()
            _need(row==(database,role,role,True,None,None,None,None,True,True))
            yield db

def _acl(db,role):
    signatures=_SIGNATURES[role]
    for sig in signatures:
        _need(db.execute("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),p.prosecdef,
          pg_get_userbyid(p.proowner)='snapshot_owner',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s,p.provolatile='v' AND cardinality(p.proconfig)=1
          AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
          NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND
           (a.grantee<>to_regrole('customer_budget_reader')::oid OR a.privilege_type<>'EXECUTE' OR a.is_grantable))
          FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(_BODY,sig)).fetchone()==(True,)*6)
    _need(db.execute("""SELECT has_schema_privilege(current_user,'snapshot_v1','USAGE'),NOT has_schema_privilege(current_user,'snapshot_v1','CREATE'),
        NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
        AND NOT(p.oid=ANY(SELECT to_regprocedure(s)::oid FROM unnest(%s::text[]) AS u(s))) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
        NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
        AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT') OR has_any_column_privilege(current_user,c.oid,'INSERT')
        OR has_any_column_privilege(current_user,c.oid,'UPDATE') OR has_any_column_privilege(current_user,c.oid,'REFERENCES')
        OR has_table_privilege(current_user,c.oid,'DELETE') OR has_table_privilege(current_user,c.oid,'TRUNCATE') OR has_table_privilege(current_user,c.oid,'TRIGGER')))""",(list(signatures),)).fetchone()==(True,)*4)


_AMOUNTS=('capMinor','heldMinor','settledMinor','unknownHeldMinor','unknownHoldCount','availableMinor')
def project_customer_budget(body):
    if type(body) is not dict or set(body)!={'schemaVersion','unit','kind','periodStart','currency',*_AMOUNTS}:return None
    if type(body['schemaVersion']) is not int or body['schemaVersion']!=1 or body['unit']!='minor_currency_unit' or body['kind']!='operating' or body['currency']!='USD':return None
    period=body['periodStart']
    if type(period) is not str:return None
    try:
        parsed=date.fromisoformat(period)
        if parsed.day!=1 or parsed.isoformat()!=period:return None
    except ValueError:return None
    if any(type(body[k]) is not int or not 0<=body[k]<=9007199254740991 for k in _AMOUNTS):return None
    cap,held,settled,unknown,count,available=(body[k] for k in _AMOUNTS)
    if cap!=held+settled+available or unknown>held or count>unknown or (unknown==0)!=(count==0):return None
    return dict(body)

class CustomerBudgetReader:
    """Not composed by the public program; caller supplies only session digest."""
    def __init__(self,connections,*,expected_database,enabled=False):
        if type(enabled) is not bool:raise ValueError('budget reader gate')
        self._connections=connections;self._db=expected_database;self._enabled=enabled
    def ready(self):
        if not self._enabled:return False
        try:
            with _transaction(self._connections,READER,self._db) as db:
                _acl(db,READER);return True
        except Exception:return False
    def latest(self,digest):
        if not self._enabled:return Response(503)
        if type(digest) is not bytes or len(digest)!=32:return Response(401)
        try:
            with _transaction(self._connections,READER,self._db) as db:
                _acl(db,READER)
                rows=db.execute('SELECT * FROM snapshot_v1.read_customer_budget(%s)',(digest,)).fetchall()
                _need(len(rows)==1)
                status,body=rows[0]
                if status==200:
                    projected=project_customer_budget(body);_need(projected is not None)
                    return Response(200,projected)
                _need(type(status) is int and status in (401,404) and body=={})
                return Response(status,{})
        except Exception:return Response(503)
