"""Actual archived current115 root read-only catalogue witness, not session authorization.

The fixed role-specific checks reproduce catalogue predicates of the unchanged
PostgresAuthorizationChallenges.ready and CustomerStrategyRequest._call gates.
Root peer cannot establish authenticated-role session identity; no role login,
SET ROLE, grant, challenge, request, or mutation is performed by this probe.
"""
import json,re,subprocess
from internal.runtime.customer_strategy_request import _BODIES,_BROKER_READ,_BROKER_PRIVATE,_BROKER_UNRESOLVED,_BROKER_TABLES
CHALLENGE="oidc_challenge_runtime"
REQUEST="customer_strategy_requester"
CHALLENGE_SIGS=("snapshot_v1.issue_oidc_challenge(bytea,bytea,bytea,bytea,bytea,integer)","snapshot_v1.claim_oidc_challenge(bytea,bytea,bytea,bytea,bytea,bytea)","snapshot_v1.redeem_oidc_nonce(bytea,bytea,bytea,bytea,bytea)")
def literal(v):
    # Only fixed reviewed constants; no inputs from any caller or database.
    assert type(v) is str and "'" not in v
    return "'"+v+"'"
def array(vals):return "ARRAY["+",".join(map(literal,vals))+"]::text[]"
def request_profile(q):
    sigs=array(_BROKER_PRIVATE)
    n=q("SELECT count(*) FROM pg_proc WHERE oid=ANY(ARRAY(SELECT to_regprocedure(x)::oid FROM unnest("+sigs+") x))")
    if n=="0":return False
    if n=="3":return True
    return None
def checks(q):
    """Bounded booleans/None only. Query errors are unavailable, not true."""
    values={}
    def eval(name,sql):
        try:
            v=q(sql);values[name]=True if v=="true" else False if v=="false" else None
        except Exception:values[name]=None
    def role(name,scope,extra):
        rr=literal(name)
        eval(scope+"_role","SELECT (rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid"+(" OR m.roleid=r.oid" if extra else "")+"))::text FROM pg_roles r WHERE rolname="+rr)
    role(CHALLENGE,"challenge",False);role(REQUEST,"request",True)
    ch=literal(CHALLENGE);rq=literal(REQUEST);cs=array(CHALLENGE_SIGS)
    eval("challenge_schema","SELECT (has_schema_privilege("+ch+",'snapshot_v1','USAGE') AND NOT has_schema_privilege("+ch+",'snapshot_v1','CREATE'))::text")
    eval("request_database","SELECT (NOT has_database_privilege("+rq+",current_database(),'CREATE,TEMPORARY'))::text")
    header="p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'"
    eval("challenge_functions","SELECT (count(*)=3 AND coalesce(bool_and("+header+" AND has_function_privilege("+ch+",p.oid,'EXECUTE')),false))::text FROM pg_proc p WHERE p.oid=ANY(ARRAY(SELECT to_regprocedure(x)::oid FROM unnest("+cs+") x))")
    def extra_priv(role,scope,sigs,schemas):
        rr=literal(role);ns=array(schemas)
        eval(scope+"_no_other_exec","SELECT (NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=ANY("+ns+") AND p.oid NOT IN (SELECT to_regprocedure(x)::oid FROM unnest("+sigs+") x) AND has_function_privilege("+rr+",p.oid,'EXECUTE')))::text")
        eval(scope+"_no_table_priv","SELECT (NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY("+ns+") AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege("+rr+",c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege("+rr+",c.oid,'DELETE,TRUNCATE,TRIGGER'))))::text")
    extra_priv(CHALLENGE,"challenge",cs,("snapshot_v1",))
    try:broker=request_profile(q)
    except Exception:broker=None
    values["broker_profile_known"]=broker is not None
    bodies=dict(_BODIES)
    if broker is True:bodies["snapshot_v1.read_customer_strategy_request(bytea)"]=_BROKER_READ
    wanted=",".join("("+literal(k)+","+literal(v)+")" for k,v in bodies.items())
    eval("request_exact_bodies_acl","SELECT (count(*)=2 AND coalesce(bool_and("+header+" AND has_function_privilege("+rq+",p.oid,'EXECUTE') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=want.body AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN (p.proowner,(SELECT oid FROM pg_roles WHERE rolname="+rq+")))),false))::text FROM pg_proc p JOIN (VALUES "+wanted+") want(sig,body) ON p.oid=to_regprocedure(want.sig)")
    extra_priv(REQUEST,"request",array(bodies),("snapshot_v1","profile_v1"))
    h="NOT p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT has_function_privilege("+rq+",p.oid,'EXECUTE') AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)"
    if broker is True:
        wanted=",".join("("+literal(k)+","+literal(v)+","+literal(vol)+")" for k,(v,vol) in _BROKER_PRIVATE.items())
        eval("broker_private_exact","SELECT (count(*)=3 AND coalesce(bool_and("+h+" AND p.provolatile::text=want.vol AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=want.body),false))::text FROM pg_proc p JOIN (VALUES "+wanted+") want(sig,body,vol) ON p.oid=to_regprocedure(want.sig)")
        eval("broker_policy_exact","SELECT (count(*)=5 AND count(DISTINCT c.relname)=5 AND coalesce(bool_and(p.polcmd='r' AND p.polpermissive AND p.polroles=ARRAY[to_regrole('snapshot_owner')::oid] AND p.polwithcheck IS NULL AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[() ]','','g')='snapshot_v1.customer_broker_scopetenant_id::text'),false))::text FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname::text=ANY("+array(_BROKER_TABLES)+") AND p.polname='customer_broker_status_read'")
    elif broker is False:
        values["broker_private_exact"]=True;values["broker_policy_exact"]=True # exact absence branch
    else:values["broker_private_exact"]=None;values["broker_policy_exact"]=None
    expected=literal(_BROKER_UNRESOLVED) if broker is True else "CASE WHEN to_regclass('snapshot_v1.customer_strategy_run_job') IS NULL THEN 'e9a8fa0b5ada4f5f01f7c53ed2cce9933f2157f5f3e5193c2d1094f1b0e96b16' ELSE 'f40c49cc72a92bc53bb7510a7b39f7320964cb213b6e234ff1c4468e1813a631' END"
    eval("request_unresolved_exact","SELECT (EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.customer_strategy_unresolved(text,text,text)') AND "+h+" AND p.provolatile='v' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')="+expected+"))::text")
    return values
def actual_dormant(root,project,db,sql,dc,creds,profile,check):
    # The installer's callback sql() is intentionally not quiet and emits
    # BEGIN/SET/ROLLBACK tags. Use the same approved local root peer and
    # quiet psql transport so each fixed scalar is measured exactly.
    assert re.fullmatch(r"[a-f0-9]{64}",db) and profile.core.ADMIN=="smarton_admin"
    def q(query):
        result=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtqw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U","smarton_admin","-c","BEGIN READ ONLY; SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL statement_timeout='5s'; "+query+"; ROLLBACK"],capture_output=True,timeout=10)
        if result.returncode!=0 or len(result.stdout)>256:raise ValueError("catalogue scalar unavailable")
        return result.stdout.decode("ascii").strip()
    before=q("SELECT (SELECT count(*) FROM snapshot_v1.oidc_challenge)::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_session)::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_request)::text||'|'||(SELECT count(*) FROM snapshot_v1.role_attempt)::text||'|'||(SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL)::text")
    v=checks(q)
    print(json.dumps({"product_test_readiness_dormant_catalog":v,"identity_session_proof":False,"no_role_activation":True},sort_keys=True),flush=True)
    after=q("SELECT (SELECT count(*) FROM snapshot_v1.oidc_challenge)::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_session)::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_request)::text||'|'||(SELECT count(*) FROM snapshot_v1.role_attempt)::text||'|'||(SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL)::text")
    check("actual_readiness_catalog_zero_authority_unchanged",before==after=="0|0|0|0|19")
    check("actual_readiness_catalog_all_expected",all(x is True for x in v.values()))
if __name__=="__main__":
    from customer_prospective115_host_compose_ci import main
    main(runtime_test=actual_dormant)
