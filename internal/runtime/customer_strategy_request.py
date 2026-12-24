"""One customer click asks for one new strategy draft, and one read says what became of it.

The login may execute two database functions and nothing else; tenant, subject and
limits come from the session row there. No provider, budget, claim or publishing.
"""
from contextlib import closing
from internal.contracts.service import Response
import re
PATH="/v1/customer/strategy/request"
_ROLE="customer_strategy_requester"
# The reviewed text of both functions; another body, or a right for anybody else, closes this door.
_BODIES={"snapshot_v1.request_customer_strategy(bytea,text)":"5d43286004e576454005cac0a21b410b4b704bf8fa136ca21451a485843c59e6",
    "snapshot_v1.read_customer_strategy_request(bytea)":"b54fc05b2721b432bc4a100ad16f84e3b826293a4c8a8f8c3fcca9e08f7db46b"}
_STATES=frozenset(("NONE","QUEUED","WORKING","REVIEW","READY","EXPIRED","RIGHT_ENDED","FAILED","UNKNOWN"))
_KEY=re.compile(r"[a-f0-9]{48}")
class CustomerStrategyRequest:
    def __init__(self,factory,*,expected_database):self._factory=factory;self._db=expected_database
    def _call(self,digest=None,key=None):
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
                acl=db.execute("""SELECT (SELECT count(*) FROM pg_proc p JOIN unnest(%s::text[],%s::text[]) want(sig,body) ON p.oid=to_regprocedure(want.sig) WHERE p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=want.body
                      AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN (p.proowner,(SELECT oid FROM pg_roles WHERE rolname=current_user))))=2,
                    NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND p.oid<>ALL(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) x) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(list(_BODIES),list(_BODIES.values()),list(_BODIES))).fetchone()
                if acl!=(True,True,True):raise ValueError()
                if digest is None:return True
                if key is None:return db.execute("SELECT * FROM snapshot_v1.read_customer_strategy_request(%s)",(digest,)).fetchall()
                return db.execute("SELECT snapshot_v1.request_customer_strategy(%s,%s)",(digest,key)).fetchone()
    def ready(self):
        try:return self._call() is True
        except Exception:return False
    def ask(self,digest,key):
        """202 only after the commit; an unclear end is 503 and is never sent again from here."""
        if type(digest) is not bytes or len(digest)!=32:return Response(401,{})
        if type(key) is not str or not _KEY.fullmatch(key):return Response(400,{})
        try:row=self._call(digest,key)
        except Exception:return Response(503,{})
        if row==(202,):return Response(202,{"status":"QUEUED"})
        return Response(row[0],{}) if row in ((401,),(403,),(409,),(429,)) else Response(503,{})
    def status(self,digest):
        """What became of the latest own request; anything unclear is 503, never a made-up state."""
        if type(digest) is not bytes or len(digest)!=32:return Response(401,{})
        try:rows=self._call(digest)
        except Exception:return Response(503,{})
        if rows==[(401,None)]:return Response(401,{})
        if len(rows)==1 and rows[0][0]==200 and rows[0][1] in _STATES:return Response(200,{"state":rows[0][1]})
        return Response(503,{})
