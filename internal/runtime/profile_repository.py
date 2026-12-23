"""Actual profile_v1 PostgreSQL service adapter. No memory fallback."""
from contextlib import contextmanager, closing
import json
import re
from internal.contracts.service import Response

_KINDS=frozenset(('product','brand','market','price','goal'))
_SOURCE=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
_MAX=9007199254740991
_ROUTES={'profile_reader':('profile_v1.read_profile(bytea,text,bigint)','profile_v1.read_latest_profile(bytea,text)'),
 'profile_writer':('profile_v1.import_profile(bytea,bytea,text,text,jsonb,bigint)','profile_v1.revoke_profile(bytea,bytea,text,bigint)'),
 'profile_approver':('profile_v1.approve_import(bytea,bytea,text,text,jsonb,bigint,integer)','profile_v1.approve_revoke(bytea,bytea,text,bigint,integer)')}

def _digest(x):return type(x) is bytes and len(x)==32

def _version(v):return type(v) is int and 1<=v<=_MAX

def _json(payload):
    if type(payload) is not dict:return None
    try:
        raw=json.dumps(payload,ensure_ascii=False,allow_nan=False,separators=(',',':'))
        return raw if len(raw.encode('utf-8'))<=4096 else None
    except (TypeError,ValueError,RecursionError,UnicodeError):return None

class ProfileRepository:
    def __init__(self,reader,*,expected_database,writer=None,approver=None):
        self._factories={'profile_reader':reader,'profile_writer':writer,'profile_approver':approver}
        if not callable(reader) or any(v is not None and not callable(v) for v in (writer,approver)) or type(expected_database) is not str or not 1<=len(expected_database)<=63:
            raise ValueError('profile configuration')
        self._database=expected_database

    @contextmanager
    def _transaction(self,role):
        f=self._factories[role]
        if not callable(f):raise ValueError('profile unavailable')
        with closing(f()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError('profile connection')
            with db.transaction():
                db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                db.execute("SET LOCAL lock_timeout='3s'")
                db.execute("SET LOCAL statement_timeout='5s'")
                r=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                  nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.profile_tenant',true),''),
                  nullif(current_setting('smarton.profile_session_digest',true),''),nullif(current_setting('smarton.session_digest',true),''),
                  r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication),
                  NOT EXISTS(SELECT 1 FROM pg_roles p JOIN pg_auth_members m ON p.oid=m.roleid WHERE m.member=r.oid)
                  FROM pg_roles r WHERE r.rolname=current_user""").fetchone()
                if r!=(self._database,role,role,True,None,None,None,None,True,True):raise ValueError('profile connection')
                yield db

    def ready(self):
        try:
            with self._transaction('profile_reader') as db:
                checks=db.execute("""SELECT has_schema_privilege(current_user,'profile_v1','USAGE'),
                    NOT has_schema_privilege(current_user,'profile_v1','CREATE'),
                    NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                       WHERE n.nspname IN ('profile_v1','snapshot_v1') AND c.relkind IN ('r','p','v','m','f')
                       AND (has_any_column_privilege(current_user,c.oid,'SELECT') OR has_any_column_privilege(current_user,c.oid,'INSERT')
                         OR has_any_column_privilege(current_user,c.oid,'UPDATE') OR has_any_column_privilege(current_user,c.oid,'REFERENCES')
                         OR has_table_privilege(current_user,c.oid,'DELETE') OR has_table_privilege(current_user,c.oid,'TRUNCATE') OR has_table_privilege(current_user,c.oid,'TRIGGER'))),
                    NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                       WHERE n.nspname IN ('profile_v1','snapshot_v1') AND p.oid NOT IN (to_regprocedure(%s)::oid,to_regprocedure(%s)::oid)
                       AND has_function_privilege(current_user,p.oid,'EXECUTE'))""",_ROUTES['profile_reader']).fetchone()
                ops=[]
                for signature in _ROUTES['profile_reader']:
                    op=db.execute("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),p.prosecdef,
                  NOT r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication),
                  r.rolname='profile_owner',cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                  FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure(%s)""",(signature,)).fetchone()
                    ops.append(op)
                return checks==(True,)*4 and ops==[(True,)*5]*2
        except Exception:return False

    def _response(self,role,sql,args):
        try:
            with self._transaction(role) as db:
                rows=db.execute(sql,args).fetchall()
                if len(rows)!=1:raise ValueError('profile response')
                status,body=rows[0]
                if type(status) is not int or status not in (200,400,401,403,404,409) or type(body) is not dict:
                    raise ValueError('profile response')
                if status!=200 and body not in ({},{'status':'UNKNOWN'}):raise ValueError('profile response')
                return Response(status,body)
        except Exception:return Response(503)

    def read(self,digest,kind,version):
        if not _digest(digest):return Response(401)
        if type(kind) is not str or kind not in _KINDS:return Response(404)
        if not _version(version):return Response(400)
        return self._response('profile_reader','SELECT * FROM profile_v1.read_profile(%s,%s,%s)',(digest,kind,version))

    def latest(self,digest,kind):
        if not _digest(digest):return Response(401)
        if type(kind) is not str or kind not in _KINDS:return Response(404)
        return self._response('profile_reader','SELECT * FROM profile_v1.read_latest_profile(%s,%s)',(digest,kind))

    def import_profile(self,digest,approval,kind,source,payload,valid_until):
        if not _digest(digest):return Response(401)
        raw=_json(payload)
        if not _digest(approval) or type(kind) is not str or kind not in _KINDS or type(source) is not str or not _SOURCE.fullmatch(source) or raw is None or not _version(valid_until):return Response(400)
        return self._response('profile_writer','SELECT * FROM profile_v1.import_profile(%s,%s,%s,%s,%s::jsonb,%s)',(digest,approval,kind,source,raw,valid_until))

    def revoke_profile(self,digest,approval,kind,version):
        if not _digest(digest):return Response(401)
        if not _digest(approval) or type(kind) is not str or kind not in _KINDS or not _version(version):return Response(400)
        return self._response('profile_writer','SELECT * FROM profile_v1.revoke_profile(%s,%s,%s,%s)',(digest,approval,kind,version))

    def _approve(self,sql,args):
        try:
            with self._transaction('profile_approver') as db:
                row=db.execute(sql,args).fetchone()
                return row==(True,)
        except Exception:return False

    def approve_import(self,digest,approval,kind,source,payload,valid_until,ttl):
        raw=_json(payload)
        if not _digest(digest) or not _digest(approval) or type(kind) is not str or kind not in _KINDS or type(source) is not str or not _SOURCE.fullmatch(source) or raw is None or not _version(valid_until) or type(ttl) is not int or not 1<=ttl<=600:return False
        return self._approve('SELECT profile_v1.approve_import(%s,%s,%s,%s,%s::jsonb,%s,%s)',(digest,approval,kind,source,raw,valid_until,ttl))

    def approve_revoke(self,digest,approval,kind,version,ttl):
        if not _digest(digest) or not _digest(approval) or type(kind) is not str or kind not in _KINDS or not _version(version) or type(ttl) is not int or not 1<=ttl<=600:return False
        return self._approve('SELECT profile_v1.approve_revoke(%s,%s,%s,%s,%s)',(digest,approval,kind,version,ttl))
