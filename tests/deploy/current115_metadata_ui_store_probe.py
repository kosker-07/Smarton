"""Actual PG16 dormant durable UI/context proposal; no fabricated approvals."""
import json
from tests.deploy.current115_metadata_admission_probe import snapshot
U="current115_metadata_ui_v1";M="current115_metadata_admission_v1"
def inspect(sql,admin,check,apply_sql):
    before=snapshot(sql,admin)
    apply_sql("internal/db/current115_metadata_ui_v1.proposal.sql")
    check("metadata_ui_all_legacy_catalog_equal",snapshot(sql,admin)==before)
    check("metadata_ui_service_absent_default_off",sql(admin,"SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL AND NOT "+M+".enabled()")=="t")
    check("metadata_ui_actual_two_forced_rls_tables",sql(admin,"SELECT count(*)=2 AND bool_and(relrowsecurity AND relforcerowsecurity AND pg_get_userbyid(relowner)='snapshot_owner') FROM pg_class WHERE relnamespace='"+U+"'::regnamespace AND relkind='r'")=="t")
    check("metadata_ui_actual_immutable_triggers",sql(admin,"SELECT count(*)=2 AND bool_and(tgenabled='O' AND tgtype=27) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='"+U+"'::regnamespace AND NOT t.tgisinternal")=="t")
    check("metadata_ui_actual_one_shot_nonce_constraints",sql(admin,"SELECT count(*)=3 FROM pg_constraint WHERE conrelid IN ('"+U+".pending_state'::regclass,'"+U+".action_receipt'::regclass) AND contype='u'")=="t")
    check("metadata_ui_no_new_nonowner_function_acl",sql(admin,"SELECT NOT EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='"+U+"'::regnamespace AND a.grantee<>p.proowner)")=="t")
    n="a"*64;i="b"*64;st="c"*64;csrf="d"*64;action="e"*64
    opened="SELECT "+U+".open_state('"+n+"','"+i+"','fixture-reviewer','"+st+"','"+csrf+"',floor(extract(epoch FROM clock_timestamp()))::bigint+10)"
    lookup="SELECT "+U+".lookup_state('"+st+"') IS NULL"
    consumed="SELECT "+U+".consume_action('"+st+"','"+csrf+"','fixture-reviewer','APPROVE_METADATA_ONLY','"+action+"',floor(extract(epoch FROM clock_timestamp()))::bigint+10)"
    denied="SELECT "+U+".consume_action('"+st+"','"+csrf+"','fixture-reviewer','DENY_METADATA_ONLY',NULL,floor(extract(epoch FROM clock_timestamp()))::bigint+10)"
    load="SELECT "+U+".load_action('"+n+"','"+i+"','fixture-reviewer') IS NULL"
    check("metadata_ui_open_default_denied",sql(admin,opened)=="f")
    check("metadata_ui_lookup_default_denied",sql(admin,lookup)=="t")
    check("metadata_ui_action_default_denied",sql(admin,consumed)=="f")
    check("metadata_ui_denial_without_state_denied",sql(admin,denied)=="f")
    check("metadata_ui_load_without_receipt_denied",sql(admin,load)=="t")
    check("metadata_ui_no_action_digest_only_approval",sql(admin,"SELECT "+U+".action_current('fixture-tenant','fixture-subject','"+("a"*48)+"','"+n+"','"+i+"','fixture-reviewer','"+("f"*64)+"','"+action+"',floor(extract(epoch FROM clock_timestamp()))::bigint+10)")=="f")
    z=sql(admin,"BEGIN; SET LOCAL smarton.metadata_ui_state='wrong'; "+opened+"; "+consumed+"; SELECT current_setting('smarton.metadata_ui_state',true); ROLLBACK")
    check("metadata_ui_denied_rollback_scope_preserved",z.splitlines().count("f")==2 and "wrong" in z.splitlines())
    check("metadata_ui_replay_default_no_action",sql(admin,consumed)=="f")
    ctx="SELECT "+M+".collect_current_context('fixture-tenant','fixture-subject','"+("a"*48)+"','"+("b"*48)+"','fixture-worker',1,'"+("f"*64)+"') IS NULL"
    check("metadata_context_default_wrong_runtime_no_context",sql(admin,ctx)=="t")
    check("metadata_ui_zero_state_receipt_review_epoch_old_provider",sql(admin,"SELECT (SELECT count(*) FROM "+U+".pending_state)+(SELECT count(*) FROM "+U+".action_receipt)+(SELECT count(*) FROM "+M+".review_decision)+(SELECT count(*) FROM "+M+".enrollment)+(SELECT count(*) FROM snapshot_v1.manifest_broker_binding)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0")
    check("metadata_ui_final_legacy_catalog_equal",snapshot(sql,admin)==before)
    print(json.dumps({"current115_durable_ui_store_review_only":True,"actual_pg":16,"pending_state":0,"action_receipt":0,"reviewer_decision":0,"epoch":None,"actual_context":False,"identity_service_activated":False,"provider_calls":0,"production":False},sort_keys=True),flush=True)
