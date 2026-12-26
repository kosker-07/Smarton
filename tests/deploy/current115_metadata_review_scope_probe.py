"""Actual PG16 empty reviewer-only scope overlay negatives.

No approved root scope, new role or grant, no actual reviewer/epoch/transport.
No fabricated canonical context. Actual positive registration remains HOLD.
"""
import json
from tests.deploy.current115_metadata_admission_probe import snapshot
S="current115_metadata_review_scope_v1";M="current115_metadata_admission_v1";U="current115_metadata_ui_v1"
def inspect(sql,admin,check,apply_sql):
    before=snapshot(sql,admin)
    apply_sql("internal/db/current115_metadata_review_scope_sandbox_v1.proposal.sql")
    check("metadata_scope_legacy_catalog_equal",snapshot(sql,admin)==before)
    check("metadata_scope_empty_actual_gate_off",sql(admin,"SELECT NOT "+S+".session_enabled() AND NOT "+M+".enabled() AND NOT current115_metadata_owner_v1.enabled()")=="t")
    check("metadata_scope_no_owner_or_service_grants",sql(admin,"SELECT NOT EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='"+S+"'::regnamespace AND a.grantee<>p.proowner)")=="t")
    check("metadata_scope_two_forced_rls_tables",sql(admin,"SELECT count(*)=2 AND bool_and(relrowsecurity AND relforcerowsecurity AND pg_get_userbyid(relowner)='snapshot_owner') FROM pg_class WHERE relnamespace='"+S+"'::regnamespace AND relkind='r'")=="t")
    check("metadata_scope_actual_restrictive_policies",sql(admin,"SELECT count(*)=8 AND bool_and(NOT polpermissive) FROM pg_policy WHERE polname LIKE 'sandbox_%' AND polrelid IN ('current115_metadata_owner_v1.owner_decision'::regclass,'current115_metadata_owner_v1.revoked'::regclass,'"+M+".review_challenge'::regclass,'"+M+".review_decision'::regclass,'"+M+".revoked'::regclass,'"+M+".enrollment'::regclass,'"+U+".pending_state'::regclass,'"+U+".action_receipt'::regclass)")=="t")
    check("metadata_scope_wrong_root_session_denied",sql(admin,"SELECT "+S+".register_approved_scope('{}','"+("a"*64)+"')")=="f")
    z=sql(admin,"BEGIN; SET LOCAL ROLE snapshot_owner; SELECT session_user||'|'||current_user; SELECT "+S+".register_approved_scope('{}','"+("a"*64)+"'); ROLLBACK")
    check("metadata_scope_set_role_not_root_operator",admin+"|snapshot_owner" in z.splitlines() and "f" in z.splitlines())
    check("metadata_scope_revoke_absent_denied",sql(admin,"SELECT "+S+".revoke_approved_scope('"+("a"*64)+"')")=="f")
    check("metadata_scope_hard_disabled_allocation",sql(admin,"SELECT "+M+".enroll(NULL,NULL,NULL,NULL,NULL,NULL,NULL) IS NULL")=="t")
    seq=sql(admin,"SELECT pg_get_serial_sequence('"+M+".enrollment','epoch')")
    check("metadata_scope_epoch_sequence_untouched",sql(admin,"SELECT last_value||'|'||is_called FROM "+seq)=="1|false")
    check("metadata_scope_no_actual_current_context",sql(admin,"SELECT "+M+".collect_current_context(NULL,NULL,NULL,NULL,NULL,NULL,NULL) IS NULL")=="t")
    check("metadata_scope_no_reviewer_role_activation",sql(admin,"SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL")=="t")
    check("metadata_scope_no_actual_scope_or_review_rows",sql(admin,"SELECT (SELECT count(*) FROM "+S+".approved_scope)+(SELECT count(*) FROM "+S+".revoked)+(SELECT count(*) FROM "+M+".review_decision)+(SELECT count(*) FROM "+M+".enrollment)+(SELECT count(*) FROM "+U+".pending_state)+(SELECT count(*) FROM "+U+".action_receipt)+(SELECT count(*) FROM snapshot_v1.manifest_broker_binding)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0")
    check("metadata_scope_final_legacy_catalog_equal",snapshot(sql,admin)==before)
    print(json.dumps({"current115_metadata_reviewer_only_overlay_empty":True,"actual_pg":16,"root_scope_registered":False,"reviewer_service_activated":False,"actual_reviewer_decision":False,"metadata_epoch":None,"enrollment":0,"legacy_binding":0,"provider_calls":0,"production":False},sort_keys=True),flush=True)
