"""Restricted 021 customer read only; no worker parser, private file or provider imports."""
from contextlib import closing,contextmanager
from internal.contracts.service import Response
import math

READER='a13_customer_reader'
_SIGNATURES={READER:('snapshot_v1.read_customer_a13_projection(bytea)',)}
ACTIONS=frozenset(('draft_attribution_evidence','read_authorized_aggregate'))

class ProjectionDenied(RuntimeError):pass
def _need(ok):
    if not ok:raise ProjectionDenied('analysis projection unavailable')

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
              nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.draft_subject',true),''),
              nullif(current_setting('smarton.draft_digest',true),''),nullif(current_setting('smarton.draft_worker',true),''),
              rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
              NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
              FROM pg_roles r WHERE rolname=current_user""").fetchone()
            _need(row==(database,role,role,True,None,None,None,None,True,True))
            yield db

def _acl(db,role):
    signatures=_SIGNATURES[role]
    for sig in signatures:
        _need(db.execute("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),p.prosecdef,
          pg_get_userbyid(p.proowner)='snapshot_owner',p.provolatile='v' AND cardinality(p.proconfig)=1
          AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
          FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()==(True,)*4)
    _need(db.execute("""SELECT has_schema_privilege(current_user,'snapshot_v1','USAGE'),NOT has_schema_privilege(current_user,'snapshot_v1','CREATE'),
        NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
        AND NOT(p.oid=ANY(SELECT to_regprocedure(s)::oid FROM unnest(%s::text[]) AS u(s))) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
        NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
        AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT') OR has_any_column_privilege(current_user,c.oid,'INSERT')
        OR has_any_column_privilege(current_user,c.oid,'UPDATE') OR has_any_column_privilege(current_user,c.oid,'REFERENCES')
        OR has_table_privilege(current_user,c.oid,'DELETE') OR has_table_privilege(current_user,c.oid,'TRUNCATE') OR has_table_privilege(current_user,c.oid,'TRIGGER')))""",(list(signatures),)).fetchone()==(True,)*4)

def project_customer_a13(body):
    if type(body) is not dict or set(body)!={'kind','source','actionCodes','modelConfidence','evidenceCount','reviewState','finalStrategy'}:return None
    if body['kind']!='A13_ANALYSIS_DRAFT' or body['source']!='OPENAI_GPT' or body['finalStrategy'] is not False:return None
    if type(body['reviewState']) is not str or body['reviewState'] not in ('REVIEW_PENDING','ACCEPTED'):return None
    codes=body['actionCodes']
    if type(codes) is not list or len(codes)>2 or any(type(c) is not str or c not in ACTIONS for c in codes) or len(set(codes))!=len(codes):return None
    conf=body['modelConfidence']
    if type(conf) not in (int,float) or not math.isfinite(conf) or not 0<=conf<=1:return None
    if type(body['evidenceCount']) is not int or body['evidenceCount']!=3:return None
    return {**body,'actionCodes':list(codes)}

class CustomerA13ProjectionReader:
    """Fixed digest-only read. No raw draft store path or provider client."""
    def __init__(self,connections,*,expected_database):
        self._connections=connections;self._db=expected_database
    def ready(self):
        try:
            with _transaction(self._connections,READER,self._db) as db:
                _acl(db,READER);return True
        except Exception:return False
    def latest(self,digest):
        if type(digest) is not bytes or len(digest)!=32:return Response(401)
        try:
            with _transaction(self._connections,READER,self._db) as db:
                _acl(db,READER)
                rows=db.execute('SELECT * FROM snapshot_v1.read_customer_a13_projection(%s)',(digest,)).fetchall()
                _need(len(rows)==1)
                status,body=rows[0]
                if status==200:
                    projected=project_customer_a13(body);_need(projected is not None);return Response(200,projected)
                _need(type(status) is int and status in (401,404) and body=={})
                return Response(status,{})
        except Exception:return Response(503)
