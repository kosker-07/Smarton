"""Fresh corrected115 A01 owner-only compatibility wrapper negative probe."""
import os,json,re,hashlib
from pathlib import Path
def inspect(sql,admin,check,apply_sql,profile):
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_CURRENT115_A01_WRAPPER_DORMANT_ONLY")=="yes"
    query="""SELECT coalesce(json_object_agg(sig,v),'{}')::text FROM
     (SELECT p.oid::regprocedure::text sig,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl) v
      FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1') x"""
    before=json.loads(sql(admin,query))
    check("a01_wrapper_exact_stopped_profile",sql(admin,"SELECT current_database()='smarton' AND current_setting('listen_addresses')='' AND snapshot_v1.manifest_launch_prerequisites() AND snapshot_v1.broker_metadata_prerequisites() AND snapshot_v1.broker_wire_prereqs() AND snapshot_v1.managed_a01_response_prereqs()")=="t")
    proposal=(Path(__file__).resolve().parents[2]/"internal/db/current115_a01_review_wrapper_v1.proposal.sql").read_text()
    pairs=re.findall(r"\('(snapshot_v1\.[^']+)'\s*,\s*'([a-f0-9]{64})'(?:,('[sv]'))?\)",proposal.split("SET LOCAL ROLE snapshot_owner",1)[0])
    exact_body=proposal.split("$expected$",2)[1]
    specs={s:(d,v.strip("'") if v else "v",not bool(v)) for s,d,v in pairs}
    specs["snapshot_v1.manifest_launch_plan(text,text,text,text)"]=(hashlib.sha256(exact_body.encode()).hexdigest(),"v",False)
    assert len(specs)==15
    measured={}
    for sig,(digest,vol,sec) in specs.items():
        row=json.loads(sql(admin,"SELECT json_build_array(encode(sha256(convert_to(prosrc,'UTF8')),'hex'),prosecdef,provolatile::text,pg_get_userbyid(proowner),proconfig,has_function_privilege(proowner,oid,'EXECUTE'),has_function_privilege('role_attempt_runtime',oid,'EXECUTE'),has_function_privilege('production_usage_reviewer',oid,'EXECUTE'),NOT EXISTS(SELECT FROM aclexplode(coalesce(proacl,acldefault('f',proowner))) a WHERE a.grantee<>proowner)) FROM pg_proc WHERE oid=to_regprocedure('"+sig+"')"))
        measured[sig]=dict(expected=[digest,sec,vol],actual=row)
    print("A01_WRAPPER_EXACT_PUBLIC_METADATA "+json.dumps(measured,separators=(",",":")),flush=True)
    apply_sql("internal/db/current115_a01_review_wrapper_v1.proposal.sql")
    installed=json.loads(sql(admin,"""SELECT json_object_agg(p.oid::regprocedure::text,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.prosecdef,p.provolatile::text,pg_get_userbyid(p.proowner),p.proconfig,NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)))::text
     FROM pg_proc p WHERE p.pronamespace='current115_a01_review_v1'::regnamespace"""))
    # Compare installed body hashes with exact checked-out source, never infer
    # a trusted runtime pin from arbitrary database content.
    source_bodies={}
    for name,body in re.findall(r"CREATE FUNCTION current115_a01_review_v1\.([a-z_]+)\([^\n]*\).*?AS \$f\$(.*?)\$f\$;",proposal,re.S):
        source_bodies[name]=hashlib.sha256(body.encode()).hexdigest()
    check("a01_wrapper_nine_exact_installed_source_bodies",len(installed)==len(source_bodies)==9 and all(d[0]==source_bodies[s.split("(",1)[0].split(".")[-1]] and d[3]=="snapshot_owner" and d[4]==["search_path=pg_catalog, pg_temp"] and d[5] for s,d in installed.items()))
    print("CURRENT115_A01_WRAPPER_VERIFIED_SOURCE_PINS "+json.dumps(installed,separators=(",",":")),flush=True)
    check("a01_wrapper_no_historical_function_or_acl_change",json.loads(sql(admin,query))==before)
    check("a01_wrapper_original_guards_unchanged",sql(admin,"SELECT snapshot_v1.manifest_launch_prerequisites() AND snapshot_v1.broker_metadata_prerequisites() AND snapshot_v1.broker_wire_prereqs() AND snapshot_v1.managed_a01_response_prereqs()")=="t")
    check("a01_wrapper_no_new_role_or_credential_activation",sql(admin,"SELECT (SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL)=19 AND NOT has_database_privilege('role_attempt_runtime','smarton','CONNECT') AND NOT has_database_privilege('production_usage_reviewer','smarton','CONNECT')")=="t")
    check("a01_wrapper_all_new_functions_owner_only",sql(admin,"SELECT count(*)=9 AND bool_and(pg_get_userbyid(p.proowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) FROM pg_proc p WHERE p.pronamespace='current115_a01_review_v1'::regnamespace")=="t")
    check("a01_wrapper_worker_reviewer_no_schema_or_function_access",sql(admin,"SELECT NOT has_schema_privilege('role_attempt_runtime','current115_a01_review_v1','USAGE') AND NOT has_schema_privilege('production_usage_reviewer','current115_a01_review_v1','USAGE') AND NOT EXISTS(SELECT FROM pg_proc p WHERE p.pronamespace='current115_a01_review_v1'::regnamespace AND (has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE') OR has_function_privilege('production_usage_reviewer',p.oid,'EXECUTE')))")=="t")
    check("a01_wrapper_no_raw_table_acl",sql(admin,"SELECT count(*)=2 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)) FROM pg_class c WHERE c.relnamespace='current115_a01_review_v1'::regnamespace AND c.relkind='r'")=="t")
    check("a01_wrapper_GM_hard_stops_retained",sql(admin,"SELECT count(*)=3 FROM pg_trigger WHERE tgname IN ('zz_gm_openai_grant_stopped','zz_gm_openai_dispatch_stopped','zz_gm_openai_deepseek_stopped') AND tgenabled='O' AND NOT tgisinternal")=="t")
    dummy="'fixture-tenant','fixture-subject','"+"a"*48+"','fixture-worker',1,1,decode('"+("cd"*32)+"','hex'),'"+("b"*64)+"','"+("c"*64)+"','gpt-approved-test'"
    for op in ("consume","consumed_current","arm","admit","current","unknown","other"):
        check("a01_wrapper_wrong_login_or_operation_denied_"+op,sql(admin,"SELECT current115_a01_review_v1.wire_step('"+op+"',"+dummy+")")=="f")
    extra=",'"+("d"*64)+"','"+("e"*64)+"','"+("f"*64)+"','"+("a"*64)+"',10,5,15"
    check("a01_wrapper_wrong_login_observe_denied",sql(admin,"SELECT current115_a01_review_v1.observe("+dummy+extra+")")=="f")
    confirm="'fixture-tenant','fixture-subject','"+"a"*48+"','"+("b"*64)+"','"+("c"*64)+"','"+("d"*64)+"','"+("e"*64)+"','"+("f"*64)+"','"+("a"*64)+"','"+("b"*64)+"',10,5,15"
    check("a01_wrapper_wrong_login_confirm_denied",sql(admin,"SELECT current115_a01_review_v1.confirm("+confirm+")")=="f")
    check("a01_wrapper_exact_independent_installer_plan",sql(admin,"SELECT count(*)=1 FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker WHERE plan_sha256='"+profile.core.PLAN_SHA+"' AND scope='SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1'")=="t")
    # Do not print scratch cluster identifier, actual journal or approval digest.
    print("CURRENT115_INDEPENDENT_ARCHIVE_PLAN_SHA "+profile.core.PLAN_SHA,flush=True)
    check("a01_wrapper_no_wrapper_scope_leak",sql(admin,"SELECT current115_a01_review_v1.scope_clean()")=="t")
    stage="current115_a01_review_v1.profile_current(jsonb_populate_record(NULL::current115_a01_review_v1.binding,jsonb_build_object('profile_scope',m.scope,'cluster_identifier',m.system_identifier,'profile_plan_sha',m.plan_sha256,'journal_sha',j.digest)))"
    source=" FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker m CROSS JOIN (SELECT encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex') digest FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal) j"
    check("a01_wrapper_actual_archive_profile_metadata_admin",sql(admin,"SELECT "+stage+source)=="t")
    wrong=stage.replace("m.system_identifier","'0000000000000000000'")
    check("a01_wrapper_wrong_cluster_denied",sql(admin,"SELECT "+wrong+source)=="f")
    wrong=stage.replace("j.digest","repeat('0',64)")
    check("a01_wrapper_wrong_journal_denied",sql(admin,"SELECT "+wrong+source)=="f")
    # Postgres may deny this function to owner; never add a privilege to make it pass.
    print("CURRENT115_A01_PROFILE_OWNER_CONTROL_READ "+sql(admin,"SELECT has_function_privilege('snapshot_owner','pg_control_system()','EXECUTE')"),flush=True)
    check("a01_wrapper_zero_scope_attempt_dispatch_and_usage",sql(admin,"SELECT (SELECT count(*) FROM current115_a01_review_v1.binding)+(SELECT count(*) FROM current115_a01_review_v1.revoked)+(SELECT count(*) FROM snapshot_v1.role_attempt)+(SELECT count(*) FROM snapshot_v1.manifest_broker_consumed)+(SELECT count(*) FROM snapshot_v1.manifest_broker_wire_admission)+(SELECT count(*) FROM snapshot_v1.manifest_broker_response_observed)+(SELECT count(*) FROM snapshot_v1.manifest_broker_response_reviewed)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0")
    print("CURRENT115_A01_WRAPPER_DORMANT_RESULT owner_only=true prior_unchanged=true no_grants=true actual_binding=false actual_parent=false provider_calls=0 production=false",flush=True)
