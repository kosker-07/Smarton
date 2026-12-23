"""Review-only proposed 022 promotion adapter; no model or raw bytes in DB."""
from contextlib import contextmanager, closing
import re
from internal.skills.role_execution import ExecutionKey

_ROLE="a13_promotion_writer"
_SIGNATURE="snapshot_v1.promote_a13_draft(text,text,text,text,bigint,text)"
_SHA=re.compile(r"[a-f0-9]{64}",re.ASCII)

class A13Promotion:
    def __init__(self,connect,*,expected_database,private_store,authority_current):
        if not callable(connect) or not callable(getattr(private_store,"contains",None)) or not callable(authority_current):
            raise ValueError("promotion configuration")
        self._connect=connect; self._database=expected_database
        self._store=private_store; self._current=authority_current

    @contextmanager
    def _transaction(self):
        with closing(self._connect()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!="IDLE":
                raise ValueError("promotion connection")
            with db.transaction():
                db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                db.execute("SET LOCAL lock_timeout='3s'")
                db.execute("SET LOCAL statement_timeout='5s'")
                identity=db.execute("""SELECT current_database(),current_user,session_user,
                   current_setting('transaction_isolation'),current_setting('transaction_read_only'),pg_my_temp_schema()=0,
                   nullif(current_setting('smarton.tenant',true),''),
                   nullif(current_setting('smarton.attempt_worker',true),''),
                   nullif(current_setting('smarton.promotion_subject',true),''),
                   NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                    AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                   NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                   FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                if identity!=(self._database,_ROLE,_ROLE,"read committed","off",True,None,None,None,True,True):
                    raise ValueError("promotion identity")
                # Never attempt provider execution unless the approved function is available.
                check=db.execute("""SELECT coalesce(has_function_privilege(current_user,to_regprocedure(%s),'EXECUTE'),false),
                   NOT has_table_privilege(current_user,'snapshot_v1.queue_job','INSERT,UPDATE,DELETE,SELECT'),
                   NOT has_table_privilege(current_user,'snapshot_v1.artifact_receipt','INSERT,UPDATE,DELETE,SELECT'),
                   NOT has_any_column_privilege(current_user,'snapshot_v1.queue_job','INSERT,UPDATE,SELECT,REFERENCES'),
                   NOT has_any_column_privilege(current_user,'snapshot_v1.artifact_receipt','INSERT,UPDATE,SELECT,REFERENCES'),
                   NOT has_schema_privilege(current_user,'snapshot_v1','CREATE')""",(_SIGNATURE,)).fetchone()
                if check!=(True,True,True,True,True,True):raise ValueError("promotion authority unavailable")
                yield db

    def ready(self):
        try:
            with self._transaction():return True
        except Exception:return False

    def promote(self,key,digest):
        if type(key) is not ExecutionKey or type(digest) is not str or not _SHA.fullmatch(digest):return False
        try:
            if self._store.contains(key,digest) is not True or self._current(key) is not True:return False
            with self._transaction() as db:
                db.execute("SELECT set_config('smarton.tenant',%s,true)",(key.tenant,))
                db.execute("SELECT set_config('smarton.attempt_worker',%s,true)",(key.worker_actor,))
                result=db.execute("SELECT "+_SIGNATURE.split("(")[0]+"(%s,%s,%s,%s,%s,%s)",
                    (key.tenant,key.subject,key.job_id,key.worker_actor,key.lease_generation,digest)).fetchone()
                if result!=(True,):return False
            return True  # transaction committed; ambiguous commit never retries
        except Exception:return False
