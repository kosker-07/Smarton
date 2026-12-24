"""Read-only GM evidence readiness. No provider, budget mutation, or raw data."""
from contextlib import closing,contextmanager
from internal.contracts.service import Response
_SIG="snapshot_v1.read_gm_final_customer_status(bytea)"
_ROLE="gm_final_status_reader"
_STATES=frozenset(("NOT_AVAILABLE","REQUEST_PENDING","REVIEW_REQUIRED","ACCEPTED_CURRENT","ACCEPTED_STALE"))
def project_gm_final_status(value):
    if type(value) is not dict or set(value)!={"kind","state","generationAuthorized","executionAuthorized"} or value["kind"]!="GM_FINAL_STATUS":return None
    if type(value["state"]) is not str or value["state"] not in _STATES or value["generationAuthorized"] is not False or value["executionAuthorized"] is not False:return None
    return dict(value)

def with_display(result,drafts,digest):
    """The run time of the finished work is over, or a newer request exists, while the accepted draft still has its own display
    approval: say what the customer really sees. Asked from the one reader that shows it; it authorizes nothing new."""
    if result.status!=200 or result.body.get("state") not in ("ACCEPTED_STALE","NOT_AVAILABLE") or drafts is None or drafts.accepted_display is not True:return result
    return Response(200,{**result.body,"state":"ACCEPTED_SHOWN"}) if drafts.latest(digest).status==200 else result

class GMFinalStatusRepository:
    def __init__(self,connections,*,expected_database):self._connections=connections;self._db=expected_database
    @contextmanager
    def _checked(self):
        with closing(self._connections()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!="IDLE":raise ValueError("connection")
            with db.transaction():
                db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                 nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.gm_status_digest',true),''),
                 nullif(current_setting('smarton.gm_subject',true),''),
                 rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                 NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                 FROM pg_roles r WHERE rolname=current_user""").fetchone()
                if ident!=(self._db,_ROLE,_ROLE,True,None,None,None,True,True):raise ValueError("identity")
                acl=db.execute("""SELECT has_schema_privilege(current_user,'snapshot_v1','USAGE'),
                  NOT has_schema_privilege(current_user,'snapshot_v1','CREATE'),
                  NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
                    AND p.oid<>to_regprocedure(%s)::oid AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                  NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f')
                    AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(_SIG,)).fetchone()
                if acl!=(True,)*4:raise ValueError("ACL drift")
                routine=db.execute("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),p.prosecdef,
                  pg_get_userbyid(p.proowner)='snapshot_owner',p.prokind='f' AND p.provolatile='v',
                  cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                  NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x
                    WHERE x.grantee=0 AND x.privilege_type='EXECUTE')
                  FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(_SIG,)).fetchone()
                if routine!=(True,)*6:raise ValueError("routine")
                yield db
    def ready(self):
        try:
            with self._checked():return True
        except Exception:return False
    def latest(self,digest):
        if type(digest) is not bytes or len(digest)!=32:return Response(401,{})
        try:
            with self._checked() as db:
                rows=db.execute("SELECT * FROM snapshot_v1.read_gm_final_customer_status(%s)",(digest,)).fetchall()
                if len(rows)!=1:raise ValueError("response")
                row=rows[0]
                if row[0]==200:
                    body=project_gm_final_status(row[1])
                    if body is not None:return Response(200,body)
                if row[0] in (401,403) and row[1]=={}:return Response(row[0],{})
                raise ValueError("response")
        except Exception:return Response(503,{})
