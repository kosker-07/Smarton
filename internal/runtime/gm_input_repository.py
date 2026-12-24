"""Dedicated GM input role; DB returns all six exact records or an empty result."""
from contextlib import closing
from internal.skills.role_execution import ExecutionKey
from .gm_input_bundle import GMInputSource
from .gm_preclaim import GMScopedProof
_ROLE="gm_input_reader"
_SIG="snapshot_v1.resolve_gm_inputs(text,text,text,text,text,bigint)"
_PROOF="snapshot_v1.gm_scoped_input_proof(text,text,text,text,text,bigint,text)"
class GMInputRepository:
    def __init__(self,connections,*,expected_database):self._factory=connections;self._db=expected_database
    def resolve(self,key,scope_grant_id):
        return self._read(key,scope_grant_id,None)
    def proof(self,key,scope_grant_id,phase):
        if phase not in ("PLANNED","RUNNING"):return None
        result=self._read(key,scope_grant_id,phase)
        return result if type(result) is GMScopedProof else None
    def _read(self,key,scope_grant_id,phase):
        if type(key) is not ExecutionKey or type(key.lease_generation) is not int or key.lease_generation not in (1,2):return ()
        try:
            with closing(self._factory()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":return ()
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp");db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                    ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                     nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.gm_subject',true),''),
                     nullif(current_setting('smarton.gm_worker',true),''),
                     rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                     NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                     FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if ident!=(self._db,_ROLE,_ROLE,True,None,None,None,True,True):return ()
                    acl=db.execute("""SELECT has_schema_privilege(current_user,'snapshot_v1','USAGE'),NOT has_schema_privilege(current_user,'snapshot_v1','CREATE'),
                      NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND p.oid NOT IN (to_regprocedure(%s)::oid,to_regprocedure(%s)::oid) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                      NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND
                      (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(_SIG,_PROOF)).fetchone()
                    if acl!=(True,)*4:return ()
                    proc=db.execute("""SELECT p.prosecdef,pg_get_userbyid(p.proowner)='snapshot_owner',
                      cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                      has_function_privilege(current_user,p.oid,'EXECUTE')
                      FROM pg_proc p WHERE p.oid IN (to_regprocedure(%s),to_regprocedure(%s))""",(_SIG,_PROOF)).fetchall()
                    if proc!=[(True,)*4]*2:return ()
                    for name,value in (("smarton.tenant",key.tenant),("smarton.gm_worker",key.worker_actor)):
                        if db.execute("SELECT set_config(%s,%s,true)",(name,value)).fetchone()!=(value,):return ()
                    if phase is not None:
                        rows=db.execute("SELECT * FROM snapshot_v1.gm_scoped_input_proof(%s,%s,%s,%s,%s,%s,%s)",
                            (key.tenant,key.subject,key.job_id,key.worker_actor,scope_grant_id,key.lease_generation,phase)).fetchall()
                        if len(rows)!=1 or len(rows[0])!=3:return ()
                        return GMScopedProof(key,scope_grant_id,phase,*rows[0])
                    rows=db.execute("SELECT * FROM snapshot_v1.resolve_gm_inputs(%s,%s,%s,%s,%s,%s)",
                        (key.tenant,key.subject,key.job_id,key.worker_actor,scope_grant_id,key.lease_generation)).fetchall()
                    if len(rows)!=6 or any(len(r)!=8 for r in rows):return ()
                    return tuple(GMInputSource(key.tenant,key.subject,key.job_id,key.worker_actor,scope_grant_id,*r,True) for r in rows)
        except Exception:return ()
