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
_BODIES={"snapshot_v1.request_customer_strategy(bytea,text)":"298ec92730d19926679740bbbabac50bd67b15dbf08003e142ba77351650d789",
    "snapshot_v1.read_customer_strategy_request(bytea)":"fb61e517686240653bd773be57bc73c16038a57af9dbb4e8130e645fffc4c76b"}
# Optional independently reviewed broker-status schema. The legacy/dispatch-only
# pin sets remain valid; a partially installed or drifted new profile fails closed.
_BROKER_READ="7155e46ecea6b0ab995de6160115b11f03c8d75b6e83182dacd8793d2047088c"
_BROKER_UNRESOLVED="742f5f824a0e51acb2d415e91bf797aaeee017f5346340591b1f9d3f99d4432a"
_BROKER_PRIVATE={
    "snapshot_v1.customer_broker_scope(text)":("72a3c01920f2a4517451d4841ab8029d526b901d6162437fda44c2fff2eb4ea4","s"),
    "snapshot_v1.customer_broker_outcome(text,text,text)":("8dff5b391576c77927d9b5d94a91c16007a79b87d2b03b5c29b1c522a6c47b2f","v"),
    "snapshot_v1.customer_strategy_queue_unresolved(text,text,text)":("f40c49cc72a92bc53bb7510a7b39f7320964cb213b6e234ff1c4468e1813a631","v"),
}
_BROKER_TABLES=("manifest_broker_request","manifest_broker_consumed","manifest_broker_unknown","role_attempt","production_dispatch")
def broker_status_profile(db):
    present=db.execute("SELECT count(*) FROM pg_proc WHERE oid=ANY(ARRAY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) x))",(list(_BROKER_PRIVATE),)).fetchone()
    if present==(0,):return False
    if present!=(3,):raise ValueError("partial broker status")
    for sig,(digest,volatility) in _BROKER_PRIVATE.items():
        valid=db.execute("""SELECT NOT p.prosecdef AND p.provolatile::text=%s AND pg_get_userbyid(p.proowner)='snapshot_owner'
             AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
             AND NOT has_function_privilege(current_user,p.oid,'EXECUTE')
             AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
             AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(volatility,digest,sig)).fetchone()
        if valid!=(True,):raise ValueError("broker status helper")
    policies=db.execute("""SELECT c.relname::text, p.polcmd::text, p.polpermissive,
        p.polroles=ARRAY[to_regrole('snapshot_owner')::oid],p.polwithcheck IS NULL,
        c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner',
        regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[() ]','','g')
        FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='snapshot_v1' AND c.relname::text=ANY(%s) AND p.polname='customer_broker_status_read'
        ORDER BY c.relname::text""",(list(_BROKER_TABLES),)).fetchall()
    if policies!=[(name,"r",True,True,True,True,"snapshot_v1.customer_broker_scopetenant_id::text") for name in sorted(_BROKER_TABLES)]:
        raise ValueError("broker status policy")
    return True

_STATES=frozenset(("NONE","QUEUED","WORKING","REVIEW","READY","EXPIRED","RIGHT_ENDED","FAILED","UNKNOWN","CHECK_REQUIRED"))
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
                broker=broker_status_profile(db)
                bodies=dict(_BODIES)
                if broker:bodies["snapshot_v1.read_customer_strategy_request(bytea)"]=_BROKER_READ
                acl=db.execute("""SELECT (SELECT count(*) FROM pg_proc p JOIN unnest(%s::text[],%s::text[]) want(sig,body) ON p.oid=to_regprocedure(want.sig) WHERE p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=want.body
                      AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN (p.proowner,(SELECT oid FROM pg_roles WHERE rolname=current_user))))=2,
                    NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND p.oid<>ALL(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) x) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(list(bodies),list(bodies.values()),list(bodies))).fetchone()
                if acl!=(True,True,True):raise ValueError()
                unresolved=db.execute("""SELECT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.customer_strategy_unresolved(text,text,text)')
                    AND NOT p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v'
                    AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                    AND NOT has_function_privilege(current_user,p.oid,'EXECUTE')
                    AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
                    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=CASE WHEN %s THEN %s WHEN to_regclass('snapshot_v1.customer_strategy_run_job') IS NULL THEN %s ELSE %s END)""",
                    (broker,_BROKER_UNRESOLVED,"e9a8fa0b5ada4f5f01f7c53ed2cce9933f2157f5f3e5193c2d1094f1b0e96b16","f40c49cc72a92bc53bb7510a7b39f7320964cb213b6e234ff1c4468e1813a631")).fetchone()
                if unresolved!=(True,):raise ValueError()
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
