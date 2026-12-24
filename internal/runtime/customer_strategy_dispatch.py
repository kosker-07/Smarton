"""One round for one customer's queued strategy request. It closes what has run out and names what is ready.

The login may execute one database function. Nothing here claims work, starts a worker,
calls a provider or tries again; after an unclear end the next round looks afresh.
"""
from contextlib import closing
import re
_SIG="snapshot_v1.step_customer_strategy(text,text)"
_ROLE="customer_strategy_dispatcher"
# The reviewed text of that function; another body, or a right for anybody else, closes this door.
_BODY="95386cfdb95c9fe710612fd399cd34170d30f0a6cc3f2b54e32f44a36558bb0c"
_KEY=re.compile(r"[a-f0-9]{48}")
_NAMED={"NONE":False,"CLOSED":False,"EXPIRED":True,"RIGHT_ENDED":True,"WAITING":True,"READY":True,"WORKING":True,"UNKNOWN":True}
class CustomerStrategyDispatch:
    def __init__(self,factory,*,expected_database,tenant,subject):
        if any(type(x) is not str or not 1<=len(x.encode())<=256 for x in (tenant,subject)):raise ValueError("one customer and one person")
        self._factory=factory;self._db=expected_database;self._who=(tenant,subject)
    def _call(self,tenant=None,subject=None):
        with closing(self._factory()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
            with db.transaction():
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp');db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='8s'")
                ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                    rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                    NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
                    NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY')
                    FROM pg_roles r WHERE rolname=current_user""").fetchone()
                if ident!=(self._db,_ROLE,_ROLE,True,True,True,True):raise ValueError()
                acl=db.execute("""SELECT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure(%s) AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s
                      AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN (p.proowner,(SELECT oid FROM pg_roles WHERE rolname=current_user)))),
                    NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND p.oid<>to_regprocedure(%s) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(_SIG,_BODY,_SIG)).fetchone()
                if acl!=(True,True,True):raise ValueError()
                if tenant is None:return True
                return db.execute("SELECT * FROM snapshot_v1.step_customer_strategy(%s,%s)",(tenant,subject)).fetchall()
    def ready(self):
        try:return self._call() is True
        except Exception:return False
    def round(self):
        """(result, request key or None). READY only names the work; the existing GM worker has its own gates."""
        try:rows=self._call(*self._who)
        except Exception:return ("UNCLEAR",None)
        if len(rows)!=1 or len(rows[0])!=2 or rows[0][0] not in _NAMED:return ("UNCLEAR",None)
        result,key=rows[0]
        good=type(key) is str and bool(_KEY.fullmatch(key)) if _NAMED[result] else key is None
        return (result,key) if good else ("UNCLEAR",None)
