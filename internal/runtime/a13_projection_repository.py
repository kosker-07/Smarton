"""Review-only candidate 021 adapters, intentionally not wired to runtime/HTTP."""
from contextlib import closing,contextmanager
from pathlib import Path
import os,stat
from internal.contracts.service import Response
from internal.skills.role_execution import _key_ok
from internal.skills.model_output import Usage
from .a13_draft_projection import PrivateProjectionBinding,read_exact_private_draft,ACTIONS
import math

WRITER='a13_projection_writer'
READER='a13_customer_reader'
_SIGNATURES={
 WRITER:('snapshot_v1.a13_projection_binding(text,text,text,text,bigint)','snapshot_v1.publish_a13_projection(text,text,text,text,bigint,bytea)'),
 READER:('snapshot_v1.read_customer_a13_projection(bytea)',)}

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

class PrivateA13ProjectionCollector:
    """Dedicated worker-side process only; never mounted into customer runtime."""
    def __init__(self,connections,*,expected_database,private_directory,require_source_lineage=False):
        self._connections=connections;self._db=expected_database;self._directory=Path(private_directory)
        _need(type(require_source_lineage) is bool);self._require_source_lineage=require_source_lineage
    def _source_guard(self,db):
        if not self._require_source_lineage:return
        # 021 public binding delegates to private a13_projection_lineage.
        # 024 replaces that intermediate and the publisher, and introduces
        # owner-only source_lineage_current. Pin all four exact SQL bodies;
        # do not incorrectly require the unchanged 021 wrapper to directly
        # call the 024 helper. The canonical owner verifier separately pins
        # the full schema catalog and ledger before Compose startup.
        signatures=(
            ('snapshot_v1.a13_projection_binding(text,text,text,text,bigint)','24336a252aea90f14ac4a567f7c8670bf0809890826ab22daaee09c4b99c884d',True),
            ('snapshot_v1.a13_projection_lineage(text,text,text,text,bigint)','bcca68cb62b6dfde7d06531f4a3abf4242cc4ab5bb1e83f3c30f311b643341a9',False),
            ('snapshot_v1.publish_a13_projection(text,text,text,text,bigint,bytea)','238421c11066a0d959673ca5bdf416bea8f98f697866a99021dc21c2b2973ef7',True),
            ('snapshot_v1.a13_source_lineage_current(text,text,text,text,bigint,text)','8a6e57c0f75d3b0b56769271ba8e330dae8344ea7490ca22efe5e1663bb91531',False),
        )
        row=db.execute("""SELECT
          EXISTS(SELECT 1 FROM pg_class c WHERE c.oid=to_regclass('snapshot_v1.a13_ga4_lineage')
            AND pg_get_userbyid(c.relowner)='snapshot_owner' AND c.relrowsecurity AND c.relforcerowsecurity
            AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) x WHERE x.grantee<>c.relowner)),
          (SELECT count(*)=4 FROM unnest(%s::text[],%s::text[],%s::boolean[]) u(sig,body_sha,entrypoint)
            JOIN pg_proc p ON p.oid=to_regprocedure(u.sig)
            WHERE pg_get_userbyid(p.proowner)='snapshot_owner' AND p.prosecdef=u.entrypoint
              AND p.prokind='f' AND p.provolatile='v'
              AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
              AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=u.body_sha
              AND has_function_privilege(current_user,p.oid,'EXECUTE')=u.entrypoint
              AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x
                WHERE x.grantee<>p.proowner AND
                  (NOT u.entrypoint OR pg_get_userbyid(x.grantee)<>current_user OR x.is_grantable)))""",
            tuple(list(items) for items in zip(*signatures))).fetchone()
        _need(row==(True,True))
    def _logging_guard(self,db):
        _need(db.execute("""SELECT current_setting('log_parameter_max_length',true),
            current_setting('log_parameter_max_length_on_error',true)""").fetchone()==('0','0'))
    def ready(self):
        try:
            with _transaction(self._connections,WRITER,self._db) as db:
                _acl(db,WRITER);self._source_guard(db);self._logging_guard(db)
            fd=os.open(self._directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                st=os.fstat(fd)
                return st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700
            finally:os.close(fd)
        except Exception:return False
    def collect(self,key):
        try:
            _need(_key_ok(key))
            with _transaction(self._connections,WRITER,self._db) as db:
                _acl(db,WRITER);self._source_guard(db)
                # Fail closed before reading bytes; no raw parameter logging.
                # Operator must prove these settings independently, not relax
                # logging in the collector or interpolate bytes into SQL.
                self._logging_guard(db)
                args=(key.tenant,key.subject,key.job_id,key.worker_actor,key.lease_generation)
                rows=db.execute('SELECT * FROM snapshot_v1.a13_projection_binding(%s,%s,%s,%s,%s)',args).fetchall()
                _need(len(rows)==1 and len(rows[0])==4)
                digest,i,o,c=rows[0]
                binding=PrivateProjectionBinding(key,digest,Usage(i,o,c))
                raw=read_exact_private_draft(self._directory,binding)
                # PostgreSQL rechecks exact committed lineage and raw digest
                # at insertion. No projected Python fields are supplied.
                return db.execute('SELECT snapshot_v1.publish_a13_projection(%s,%s,%s,%s,%s,%s)',(*args,raw)).fetchone()==(True,)
        except Exception:return False

from .a13_customer_repository import project_customer_a13, CustomerA13ProjectionReader
