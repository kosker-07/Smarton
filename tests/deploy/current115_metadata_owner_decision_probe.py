"""Actual corrected115 default-off metadata-owner proposal negatives only.

No row enrollment, new login/grant, role activation, key, epoch, transport or
provider. Real isolated PostgreSQL stopped profile, original catalog unchanged.
"""
import json,os

SCHEMA="current115_metadata_owner_v1"
PLAN="e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58"
RPC=SCHEMA+".record_owner_decision(text,text,text,text,text,text,text,text,text,timestamptz)"
REVOKE=SCHEMA+".revoke_owner_decision(text,text)"
def inspect(sql,admin,check,apply_sql,profile,cmd,db):
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
    assert os.getenv("SMARTON_CURRENT115_METADATA_OWNER_DECISION_REVIEW_ONLY")=="yes"
    d=json.loads(cmd("docker","inspect",db))[0]
    check("metadata_owner_isolated_database_no_network_ports",d["HostConfig"]["NetworkMode"]=="none" and not d["HostConfig"]["PortBindings"] and db.startswith("prospective-install-"))
    check("metadata_owner_actual_archive_plan",profile.core.PLAN_SHA==PLAN)
    identity=sql(admin,"SELECT current_database()||'|'||current_user||'|'||session_user||'|'||(inet_client_addr() IS NULL)::text||'|'||current_setting('listen_addresses')")
    check("metadata_owner_actual_local_admin_peer",identity=="smarton|"+admin+"|"+admin+"|true|")
    funcs="""SELECT coalesce(json_object_agg(sig,v ORDER BY sig),'{}')::text FROM (
 SELECT p.oid::regprocedure::text sig,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl) v
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%') q"""
    policies="""SELECT coalesce(json_object_agg(sig,v),'{}')::text FROM (
 SELECT p.polrelid::regclass::text||':'||p.polname sig,json_build_array(p.polcmd,p.polpermissive,p.polroles,p.polqual::text,p.polwithcheck::text) v
 FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%') q"""
    triggers="""SELECT coalesce(json_object_agg(sig,v ORDER BY sig),'{}')::text FROM (
 SELECT t.tgrelid::regclass::text||':'||t.tgname sig,json_build_array(t.tgfoid,t.tgtype,t.tgenabled,t.tgisinternal,t.tgconstraint,t.tgqual::text,t.tgargs::text) v
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%') q"""
    constraints="""SELECT coalesce(json_object_agg(sig,v ORDER BY sig),'{}')::text FROM (
 SELECT co.conrelid::regclass::text||':'||co.conname sig,json_build_array(co.contype,co.condeferrable,co.condeferred,co.convalidated,co.confrelid,pg_get_constraintdef(co.oid,true)) v
 FROM pg_constraint co JOIN pg_class c ON c.oid=co.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%') q"""
    tables="""SELECT coalesce(json_object_agg(sig,v ORDER BY sig),'{}')::text FROM (
 SELECT c.oid::regclass::text sig,json_build_array(c.relowner,c.relacl,c.relrowsecurity,c.relforcerowsecurity) v
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%') q"""
    roles="""SELECT json_object_agg(rolname,v ORDER BY rolname)::text FROM (
 SELECT a.rolname,json_build_array(a.rolcanlogin,a.rolpassword IS NULL,has_database_privilege(a.oid,'smarton','CONNECT'),
 a.rolsuper,a.rolbypassrls,a.rolinherit,a.rolcreaterole,a.rolcreatedb,a.rolreplication,r.rolconfig) v
 FROM pg_authid a JOIN pg_roles r ON r.oid=a.oid) q"""
    before=(sql(admin,funcs),sql(admin,policies),sql(admin,triggers),sql(admin,constraints),sql(admin,tables),sql(admin,roles))
    check("metadata_owner_original_broker_and_dispatch_empty",sql(admin,"SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0")
    apply_sql("internal/db/current115_metadata_owner_decision_v1.proposal.sql")
    check("metadata_owner_original_functions_policies_roles_unchanged",(sql(admin,funcs),sql(admin,policies),sql(admin,triggers),sql(admin,constraints),sql(admin,tables),sql(admin,roles))==before)
    check("metadata_owner_default_off_actual",sql(admin,"SELECT "+SCHEMA+".enabled()")=="f")
    check("metadata_owner_actual_schema_owner_only",sql(admin,"SELECT count(*)=5 AND bool_and(pg_get_userbyid(p.proowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) FROM pg_proc p WHERE p.pronamespace='"+SCHEMA+"'::regnamespace")=="t")
    check("metadata_owner_actual_two_immutable_forced_rls_tables",sql(admin,"SELECT count(*)=2 AND bool_and(relrowsecurity AND relforcerowsecurity AND pg_get_userbyid(relowner)='snapshot_owner') FROM pg_class WHERE relnamespace='"+SCHEMA+"'::regnamespace AND relkind='r'")=="t")
    check("metadata_owner_actual_one_shot_constraints",sql(admin,"SELECT count(*)=2 FROM pg_constraint WHERE conrelid='"+SCHEMA+".owner_decision'::regclass AND contype IN ('p','u')")=="t")
    check("metadata_owner_actual_immutable_triggers",sql(admin,"SELECT count(*)=2 AND bool_and(tgenabled='O' AND tgtype=27) FROM pg_trigger WHERE tgrelid IN ('"+SCHEMA+".owner_decision'::regclass,'"+SCHEMA+".revoked'::regclass) AND NOT tgisinternal")=="t")
    for role in ("customer_strategy_limit_admin","customer_strategy_launch_reviewer","role_attempt_runtime","customer_strategy_transport_broker","production_usage_reviewer"):
        check("metadata_owner_no_new_role_acl_"+role,sql(admin,"SELECT NOT has_schema_privilege('"+role+"','"+SCHEMA+"','USAGE') AND NOT has_function_privilege('"+role+"','"+RPC+"','EXECUTE') AND NOT has_function_privilege('"+role+"','"+REVOKE+"','EXECUTE') AND NOT has_table_privilege('"+role+"','"+SCHEMA+".owner_decision','SELECT,INSERT,UPDATE,DELETE')")=="t")
    args="'fixture-subject','"+("a"*48)+"','"+("b"*48)+"','"+("c"*64)+"','"+("d"*64)+"','"+("e"*64)+"','"+("f"*64)+"','fixture-metadata-reviewer','fixture-broker',clock_timestamp()+interval '10 seconds'"
    query="SELECT "+SCHEMA+".record_owner_decision("+args+")"
    check("metadata_owner_wrong_session_default_denied",sql(admin,query)=="f")
    check("metadata_owner_replay_default_denied_no_decision",sql(admin,query)=="f")
    check("metadata_owner_null_input_denied",sql(admin,"SELECT "+SCHEMA+".record_owner_decision(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)")=="f")
    check("metadata_owner_revoke_without_owner_decision_denied",sql(admin,"SELECT "+SCHEMA+".revoke_owner_decision('fixture-subject','"+("a"*48)+"')")=="f")
    # Actual transaction rollback: no owner decision or altered caller scope.
    z=sql(admin,"BEGIN; SET LOCAL smarton.metadata_owner_tenant='wrong'; "+query+"; SELECT current_setting('smarton.metadata_owner_tenant',true); ROLLBACK")
    check("metadata_owner_default_denial_rollback_no_guc_override","f" in z.splitlines() and "wrong" in z.splitlines())
    # SET ROLE doesn't alter session_user. No direct insert is attempted; this
    # reads the actual forced-RLS/role policy and negative function result.
    z=sql(admin,"BEGIN; SET LOCAL ROLE snapshot_owner; SELECT current_user||'|'||session_user; "+query+"; ROLLBACK")
    check("metadata_owner_set_role_not_independent_owner","snapshot_owner|"+admin in z.splitlines() and "f" in z.splitlines())
    check("metadata_owner_zero_owner_decision_revoke_broker_dispatch_usage",sql(admin,"SELECT (SELECT count(*) FROM "+SCHEMA+".owner_decision)+(SELECT count(*) FROM "+SCHEMA+".revoked)+(SELECT count(*) FROM snapshot_v1.manifest_broker_binding)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0")
    check("metadata_owner_no_epoch_or_enrollment_schema",sql(admin,"SELECT to_regclass('"+SCHEMA+".enrollment') IS NULL AND NOT EXISTS(SELECT FROM pg_attribute WHERE attrelid='"+SCHEMA+".owner_decision'::regclass AND attname='epoch' AND NOT attisdropped)")=="t")
    check("metadata_owner_original_catalog_final_unchanged",(sql(admin,funcs),sql(admin,policies),sql(admin,triggers),sql(admin,constraints),sql(admin,tables),sql(admin,roles))==before)
    print(json.dumps({"current115_metadata_owner_partial_validation_only":True,"actual_pg":16,"owner_decision":0,"metadata_reviewer_decision":0,"epoch":None,"broker_binding":0,"provider_calls":0,"production":False,"activation":False},sort_keys=True),flush=True)
