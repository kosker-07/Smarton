#!/usr/bin/env python3
"""Fresh-only 108-phase V8 composed dormant current metadata review."""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_openai_current_dormant_install_review.py"
PRIOR_BLOB="8d6da4fec831228bef835b213c0815c866a95618"
if sha1(b"blob "+str(len(BASE.read_bytes())).encode()+b"\0"+BASE.read_bytes()).hexdigest()!=PRIOR_BLOB:
    raise RuntimeError("exact 107-phase profile required")
spec=importlib.util.spec_from_file_location("_smarton_v8_composed_prior",BASE)
prior=importlib.util.module_from_spec(spec);sys.modules[spec.name]=prior;spec.loader.exec_module(prior)
core=prior.core;V4=prior.V4
EXTRA_ROLES=prior.EXTRA_ROLES;NEW_ROLES=prior.NEW_ROLES;ADDED=prior.ADDED
core.SCOPE="SMARTON_FRESH_OPENAI_V8_COMPOSED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_v8_composed_dormant_prospective_boundary"
core.PINS=dict(core.PINS,**{"deploy/smarton/customer_strategy_openai_current_dormant_install_review.py":PRIOR_BLOB,"internal/runtime/managed_openai_four_late_v8_composed_dormant_worker_rpc.py":"f0671f1a9f453ba8a1a850df1638cc80cbfbc2e5"})
p=list(core.PROPOSALS)
i=next(i for i,x in enumerate(p) if x[0]=="customer_strategy_manifest_openai_a13_response_dormant.proposal.sql")+1
p.insert(i,("managed_openai_four_late_v8_a02_a13_route_current_repin.proposal.sql","50ae890dfc3d2dae6144ef6b68e6ca560f7fae5140c3e9b97d8f783d0f86392d",core.ADMIN))
core.PROPOSALS=tuple(p);core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],"initial":sorted(core.INITIAL),
 "final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),"pins":core.PINS,
 "v8ComposedInstallerSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_v8_composed_dormant_install_review.py")).hexdigest()})
HELPER_V8="3427c0a0df889ecd907dadccddfddf3b2812f3303d595ccecf72c1a021676fc3";HELPER_V6=prior.HELPER_V6;helper=prior.helper
if sum(sig==helper and digest==HELPER_V6 for sig,digest,_,_,_ in V4.EXACT_PINS)!=1:raise RuntimeError("exact V6 helper required")
V4.EXACT_PINS=tuple((sig,HELPER_V8 if sig==helper else h,d,v,r) for sig,h,d,v,r in V4.EXACT_PINS)
GUARDS=prior.GUARDS;EXACT_PINS=prior.EXACT_PINS
A02_V4=prior.A02_V4;OLD_A02=prior.OLD_A02;A13_V6_PINS=prior.A13_V6_PINS;A13_V8_PINS=prior.A13_V8_PINS;ROUTED_RUNTIME_PINS=prior.ROUTED_RUNTIME_PINS
WIRE_TABLES=prior.WIRE_TABLES;WIRE_PRIVATE=prior.WIRE_PRIVATE;GM_TABLES=prior.GM_TABLES;GM_SCHEMAS=prior.GM_SCHEMAS
BROKER_TABLES=prior.BROKER_TABLES;BROKER_RPCS=prior.BROKER_RPCS;CONSUME=prior.CONSUME;GM_RECORD=prior.GM_RECORD
from internal.runtime import managed_openai_four_late_v8_composed_dormant_worker_rpc as worker
_old_source_check=core.source_check
def source_check():
    _old_source_check()
    old=core.read_regular(ROOT,"internal/runtime/managed_openai_four_late_v8_a02_a13_route_worker_rpc.py").decode("utf-8")
    for a,z in {"ac447c00e2ee0a8f8af8b46464d230b4350c97546c89cd272073cc12f520b8ec":"3427c0a0df889ecd907dadccddfddf3b2812f3303d595ccecf72c1a021676fc3","managed-openai-attempt-worker-rpc-v8-four-a02-a13-route":"managed-openai-attempt-worker-rpc-v8-four-a02-a13-route-composed-dormant","disposable_managed_openai_four_late_v8_a02_a13_route_metadata":"disposable_managed_openai_four_late_v8_composed_dormant_metadata"}.items():
        core.need(old.count(a)==1,"exact dormant worker variant");old=old.replace(a,z)
    core.need(old.encode()==core.read_regular(ROOT,"internal/runtime/managed_openai_four_late_v8_composed_dormant_worker_rpc.py"),"exact composed worker source transform")
    old=core.read_regular(ROOT,"internal/db/managed_openai_four_late_v6_a02_route_current_repin.proposal.sql").decode("utf-8")
    new=core.read_regular(ROOT,"internal/db/managed_openai_four_late_v8_a02_a13_route_current_repin.proposal.sql").decode("utf-8")
    pattern=r"CREATE OR REPLACE FUNCTION snapshot_v1.managed_rpc_stage_current.*?AS \$f\$(.*?)\$f\$;"
    a=re.search(pattern,old,re.S);z=re.search(pattern,new,re.S)
    core.need(a is not None and z is not None and a.group(1).count(A13_V6_PINS)==1 and a.group(1).replace(A13_V6_PINS,A13_V8_PINS)==z.group(1),"exact one-literal V8 helper body")
core.source_check=source_check
def terminal(db,pw):
    # Exact inherited metadata terminal, then the full A02 terminal invariants
    # with the separately verified V6 helper and exact A13 route pins.
    prior.prior.prior._original_terminal(db,pw)
    for g in GUARDS:core.need(db.execute("SELECT "+g).fetchone()==(True,),"A13 dormant guard "+g)
    for pin in EXACT_PINS:core.need(V4.exact_pin(db,pin),"exact composed route guard "+pin[0])
    for sig in WIRE_PRIVATE:
        core.need(db.execute("""SELECT NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
          FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()==(True,),"wire or worker callback stays private")
    for rel in WIRE_TABLES+GM_TABLES:
        core.need(db.execute("SELECT count(*) FROM "+rel).fetchone()==(0,),"empty composed authority")
        core.need(db.execute("""SELECT c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
          FROM pg_class c WHERE c.oid=to_regclass(%s)""",(rel,)).fetchone()==(True,),"private composed table ACL")
    core.need(db.execute("""SELECT strpos(p.prosrc,%s)>0 AND strpos(p.prosrc,%s)=0 AND strpos(p.prosrc,%s)>0
        FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(A13_V8_PINS,A13_V6_PINS,ROUTED_RUNTIME_PINS,helper)).fetchone()==(True,),"A13 V8 exact worker helper current pin only")
    core.need(db.execute("""SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL
        AND NOT has_database_privilege(oid,'smarton','CONNECT')""",(sorted(ADDED),)).fetchone()==(len(ADDED),),"A13 principals dormant")
    for schema in GM_SCHEMAS:
        core.need(db.execute("""SELECT NOT EXISTS(SELECT FROM aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a WHERE a.grantee<>n.nspowner)
             AND NOT EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace=n.oid AND a.grantee<>p.proowner)
             FROM pg_namespace n WHERE n.nspname=%s AND pg_get_userbyid(n.nspowner)='snapshot_owner' """,(schema,)).fetchone()==(True,),"all new GM schema and RPC ACL owner-only")
    core.need(db.execute("""SELECT count(*)=3 FROM pg_trigger WHERE tgname IN ('zz_gm_openai_grant_stopped','zz_gm_openai_dispatch_stopped','zz_gm_openai_deepseek_stopped')
         AND tgfoid=to_regprocedure('snapshot_v1.gm_managed_openai_attempt_stopped()') AND tgenabled='O' AND NOT tgisinternal""").fetchone()==(True,),"GM execution hard stops")
    core.need(db.execute("SELECT NOT has_table_privilege('gm_hold_writer','snapshot_v1.queue_job','UPDATE') AND NOT has_table_privilege('gm_hold_writer','snapshot_v1.queue_event','INSERT')").fetchone()==(True,),"GM broker no direct queue write")

    # Exact worker startup catalog shape; no DB session or credentials for runtime.
    for stage in ("A01","A02","A13","A14"):
        for sig,fixed,definer,vol,granted in worker.pin_specs(stage):
            row=db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.prosecdef,p.provolatile::text,
               pg_get_userbyid(p.proowner),p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
               has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE'),
               NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(%s AND a.grantee=to_regrole('role_attempt_runtime')::oid AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
               FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(granted,sig)).fetchone()
            core.need(row is not None and (fixed is None or fixed==row[0]) and tuple(row[1:])==(definer,vol,"snapshot_owner",True,granted,True),"exact worker startup catalog "+stage)
    core.need(db.execute("SELECT rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT') FROM pg_authid WHERE rolname='role_attempt_runtime'").fetchone()==(True,),"worker runtime login remains dormant")
core.terminal=terminal
if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_V8_COMPOSED_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":
        print("OpenAI V8 composed dormant prospective approval required",file=sys.stderr);raise SystemExit(1)
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI V8 composed dormant schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
