"""Read-only specialist prerequisite diagnostic on exact disposable 115 phase catalog."""
import json,os
CANDIDATES=("attempt_current_row","consume_production_dispatch","reverify_production_dispatch","resolve_customer_key_cipher")
def inspect(sql,admin,check):
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("SMARTON_SPECIALIST_115_FINGERPRINT_ONLY")=="yes"
    check("specialist_115_baseline_dormant",sql(admin,"SELECT snapshot_v1.manifest_transport_catalog() AND snapshot_v1.manifest_launch_prerequisites() AND snapshot_v1.broker_metadata_prerequisites() AND snapshot_v1.managed_a14_response_prereqs()")=="t")
    check("specialist_115_new_objects_absent",sql(admin,"SELECT to_regclass('snapshot_v1.specialist_source_binding') IS NULL AND to_regclass('snapshot_v1.customer_strategy_specialist_job') IS NULL")=="t")
    where="n.nspname='snapshot_v1' AND p.proname IN ("+",".join("'"+x+"'" for x in CANDIDATES)+")"
    q="""SELECT json_build_object('signature',p.oid::regprocedure::text,'sha',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),'owner',pg_get_userbyid(p.proowner),'security_definer',p.prosecdef,'volatility',p.provolatile,'config',p.proconfig,'acl',p.proacl,'source',p.prosrc)::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE """+where+" ORDER BY p.proname"
    rows=[json.loads(line) for line in sql(admin,q).splitlines()]
    check("specialist_four_exact_predecessors_observed",len(rows)==4 and all(row["owner"]=="snapshot_owner" for row in rows))
    for row in rows: print("SPECIALIST_115_PREDECESSOR "+json.dumps(row,sort_keys=True),flush=True)
    pred=" OR ".join("position('"+x+"' in p.prosrc)>0" for x in CANDIDATES)
    q="""SELECT json_build_object('signature',p.oid::regprocedure::text,'sha',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),'owner',pg_get_userbyid(p.proowner),'security_definer',p.prosecdef,'volatility',p.provolatile,'config',p.proconfig,'acl',p.proacl)::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND ("""+pred+") ORDER BY p.oid::regprocedure::text"
    dependencies=[json.loads(line) for line in sql(admin,q).splitlines()]
    check("specialist_predecessor_consumers_observed",bool(dependencies))
    for row in dependencies: print("SPECIALIST_115_CONSUMER "+json.dumps(row,sort_keys=True),flush=True)
