"""Internal-only projection from hash-exact private draft. Never imported by customer runtime."""
from contextlib import closing
from hashlib import sha256
import re,time
from internal.skills.role_execution import ExecutionKey,_key_ok
_ROLE='gm_customer_draft_writer'
_SIG='snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,text,bigint,bytea)'
class GMApprovedDraftProjector:
    def __init__(self,factory,*,expected_database,private_resolver):
        if not callable(factory) or not callable(private_resolver):raise ValueError('projection configuration')
        self._factory=factory;self._db=expected_database;self._resolve=private_resolver
    def project(self,key,digest,reviewer,*,ticket_expires=None):
        if not _key_ok(key) or key.lease_generation not in (1,2) or key.worker_actor==key.subject or type(ticket_expires) is not int or not time.time()<ticket_expires<=time.time()+300 or type(digest) is not str or not re.fullmatch('[a-f0-9]{64}',digest) or type(reviewer) is not str or not re.fullmatch("[A-Za-z0-9][A-Za-z0-9_-]{0,95}",reviewer) or reviewer in (key.worker_actor,key.subject):return False
        try:
            raw=self._resolve(key,digest)
            if type(raw) is not bytes or not 0<len(raw)<=65536 or sha256(raw).hexdigest()!=digest:return False
            with closing(self._factory()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':return False
                with db.transaction():
                    db.execute('SET LOCAL search_path=pg_catalog,pg_temp');db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='8s'")
                    ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                      rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
                      NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY'),
                      current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')
                      FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if ident!=(self._db,_ROLE,_ROLE,True,True,True,True,'0','0'):return False
                    acl=db.execute("""SELECT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure(%s) AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND p.oid<>to_regprocedure(%s) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(_SIG,_SIG)).fetchone()
                    if acl!=(True,True,True):return False
                    if not time.time()<ticket_expires<=time.time()+300:return False
                    return db.execute("SELECT snapshot_v1.project_gm_customer_draft(%s,%s,%s,%s,%s,%s,%s,%s,%s)",(key.tenant,key.subject,key.job_id,key.lease_generation,digest,key.worker_actor,reviewer,ticket_expires,raw)).fetchone()==(True,)
        except Exception:return False
