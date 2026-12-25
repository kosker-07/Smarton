"""Fresh corrected 115 additive specialist proposals only, never legacy bridge."""
import json,os
ROLES=("customer_strategy_specialist_owner","customer_strategy_specialist_planner","specialist_response_reviewer","specialist_draft_promoter","customer_strategy_specialist_broker")
PROPOSALS=("customer_strategy_specialist_dag_v1.proposal.sql","openai_specialist_115_canonical_current_v1.proposal.sql","openai_specialist_115_current_rpc_v1.proposal.sql","openai_specialist_output_promotion_v1.proposal.sql","openai_specialist_115_canonical_broker_v1.proposal.sql","specialist_copy_child_guard_v1.proposal.sql","specialist_copy_a03_lineage_v1.proposal.sql")
GUARDS=("manifest_transport_catalog","manifest_launch_prerequisites","broker_metadata_prerequisites","managed_a14_response_prereqs","broker_wire_prereqs")
def inspect(sql,admin,check,apply_sql):
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("SMARTON_SPECIALIST_115_ADDITIVE_ONLY")=="yes"
    query="""SELECT coalesce(json_object_agg(sig,v),'{}')::text FROM (SELECT p.oid::regprocedure::text sig,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl) v FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1') x"""
    before=json.loads(sql(admin,query));guards="SELECT json_build_array("+",".join("snapshot_v1."+name+"()" for name in GUARDS)+")"
    prior=sql(admin,guards)
    check("specialist_additive_original_catalog",len(before)>100 and json.loads(prior)[:4]==[True]*4)
    for role in ROLES:
        sql(admin,"CREATE ROLE "+role+" LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL; REVOKE CONNECT ON DATABASE smarton FROM "+role)
    for path in PROPOSALS:
        apply_sql("internal/db/"+path)
        after=json.loads(sql(admin,query))
        check("specialist_additive_preserves_prior_"+path,all(after.get(k)==v for k,v in before.items()))
        check("specialist_additive_prior_guards_"+path,sql(admin,guards)==prior)
    role_list=",".join("'"+r+"'" for r in ROLES)
    check("specialist_five_new_roles_no_connect",sql(admin,"SELECT count(*) FROM pg_authid WHERE rolname IN ("+role_list+") AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')")==str(len(ROLES)))
    check("specialist_reader_passwords_still_19",sql(admin,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
    check("specialist_old_worker_still_no_connect",sql(admin,"SELECT rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT') FROM pg_authid WHERE rolname='role_attempt_runtime'")=="t")
    check("specialist_empty_all_new_tables",sql(admin,"SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_specialist_job)+(SELECT count(*) FROM snapshot_v1.specialist_source_binding)+(SELECT count(*) FROM snapshot_v1.specialist_transport_binding)+(SELECT count(*) FROM snapshot_v1.specialist_reviewed_output)")=="0")
    check("specialist_zero_grant_approval_attempt_dispatch_usage",sql(admin,"SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant)+(SELECT count(*) FROM snapshot_v1.production_provider_approval)+(SELECT count(*) FROM snapshot_v1.role_attempt)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0")
    check("specialist_broker_dormant_legacy_bridge_absent",sql(admin,"SELECT to_regclass('snapshot_v1.specialist_broker_binding') IS NOT NULL AND (SELECT count(*) FROM snapshot_v1.specialist_broker_binding)=0 AND encode(sha256(convert_to(prosrc,'UTF8')),'hex')='d3540784d99654df06997a7025dfb7045973b217f2a93c9622bc1b549ff6a0ff' FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.attempt_current_row(text,text,text,text,bigint)')")=="t")
    print("SPECIALIST_115_ADDITIVE_RESULT prior_body_acl_unchanged=true roles_dormant=5 bridge=false broker=true external=0 production=false",flush=True)
