"""Proposed actual PG16 empty visibility install/retire test, not run here.

Requires separate explicit source review of this temporary test policy source
before execution. Never opens role, registers scope, authorizes actual
identity, reads data or activates proof. Positive/lock/revoke test with
genuine fresh product-test scope is a separate independently approved task.
"""
import json,os
from pathlib import Path
from tests.deploy.current115_metadata_admission_probe import snapshot
from tests.deploy.current115_product_test_profile_compiler import compile_product_test_sources,TEST_SCOPE_SCHEMA
from tests.deploy.current115_product_test_current_proof_compiler import compile_current_proof
from tests.deploy.current115_product_test_current_policy_map import POLICY_MAP
from tests.deploy.current115_product_test_visibility_overlay import visibility_install_proposal,visibility_retirement_proposal
from customer_prospective115_host_compose_ci import main,cmd

S=TEST_SCOPE_SCHEMA
def old_without_test_policies(sql,admin):
    """Exact existing snapshot with only the two named transient policy rows excluded."""
    marker="FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%'"
    replacement="FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE (n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%') AND p.polname NOT IN ('product_test_current_read','product_test_current_lock_only')"
    def scoped(a,q):
        if q.count(marker)!=1:raise AssertionError("exact historical snapshot policy source unavailable")
        return sql(a,q.replace(marker,replacement))
    return snapshot(scoped,admin)

def examine(root,project,db,sql,dc,creds,profile,check):
    assert os.geteuid()==0 and os.getenv("SMARTON_PRODUCT_TEST_VISIBILITY_DORMANT_ONLY")=="yes"
    admin="smarton_admin";archive=Path(os.environ["SMARTON_PROSPECTIVE_INSTALLER_SOURCE"])
    info=json.loads(cmd("docker","inspect",db))[0]
    check("product_visibility_actual_isolated_pg16",info["HostConfig"]["NetworkMode"]=="none" and not info["HostConfig"]["PortBindings"] and sql(admin,"SELECT current_setting('server_version_num')::int/10000")=="16")
    before=snapshot(sql,admin)
    for source in compile_product_test_sources().values():sql(admin,source)
    sql(admin,compile_current_proof(archive))
    check("product_visibility_helpers_old_catalog_unchanged",snapshot(sql,admin)==before)
    check("product_visibility_original_snapshot_filter_equal",old_without_test_policies(sql,admin)==before)
    # Independently approved dormant policy installation only; no scope
    # registration or temporary reviewer role, all proof authority false.
    sql(admin,visibility_install_proposal())
    want=len(POLICY_MAP)+sum(p.row_lock for p in POLICY_MAP.values())
    check("product_visibility_actual_only_mapped_policies",sql(admin,"SELECT count(*)="+str(want)+" FROM pg_policy WHERE polname IN ('product_test_current_read','product_test_current_lock_only')")=="t")
    check("product_visibility_old_catalog_except_exact_map_equal",old_without_test_policies(sql,admin)==before)
    for table,p in POLICY_MAP.items():
        rel="snapshot_v1."+table
        expected=2 if p.row_lock else 1
        check("product_visibility_actual_policy_catalog_"+table,sql(admin,"""SELECT count(*)="""+str(expected)+""" AND bool_and(polroles=ARRAY[(SELECT oid FROM pg_roles WHERE rolname='snapshot_owner')] AND polpermissive) AND bool_and(CASE WHEN polname='product_test_current_read' THEN polcmd='r' AND polwithcheck IS NULL ELSE polcmd='w' AND pg_get_expr(polwithcheck,polrelid)='false' END) FROM pg_policy WHERE polrelid='"""+rel+"""'::regclass AND polname IN ('product_test_current_read','product_test_current_lock_only')""")=="t")
    check("product_visibility_actual_empty_gate_wrong_session",sql(admin,"SELECT NOT "+S+".proof_enabled() AND "+S+".proof_scope() IS NULL AND NOT "+S+".observe_current() AND NOT "+S+".register_visibility_approval('{}',repeat('a',64)) AND NOT "+S+".revoke_visibility_approval(repeat('a',64))")=="t")
    check("product_visibility_actual_set_role_not_service","f" in sql(admin,"BEGIN; SET LOCAL ROLE snapshot_owner; SELECT "+S+".observe_current(); ROLLBACK").splitlines())
    check("product_visibility_no_scope_service_receipt_epoch",sql(admin,"""SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL
       AND (SELECT count(*) FROM current115_product_test_scope_v1.approved_scope)+(SELECT count(*) FROM current115_product_test_scope_v1.visibility_approval)+(SELECT count(*) FROM current115_metadata_admission_v1.review_decision)+(SELECT count(*) FROM current115_product_stepup_v1.state)+(SELECT count(*) FROM current115_product_stepup_v1.claimed)+(SELECT count(*) FROM current115_product_stepup_v1.consumed)+(SELECT count(*) FROM current115_metadata_admission_v1.enrollment)+(SELECT count(*) FROM snapshot_v1.manifest_broker_binding)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)=0
       AND (SELECT last_value=1 AND NOT is_called FROM current115_metadata_admission_v1.enrollment_epoch_seq)""")=="t")
    # No active role/scope or activation row to revoke. Exact reviewed
    # policy inventory verified immediately above; drop only names on map.
    sql(admin,visibility_retirement_proposal())
    check("product_visibility_actual_retire_exact_historical_catalog",snapshot(sql,admin)==before)
    check("product_visibility_actual_retire_false_gate",sql(admin,"SELECT trim(prosrc)='SELECT false' AND provolatile='i' FROM pg_proc WHERE oid='"+S+".proof_enabled()'::regprocedure")=="t")
    check("product_visibility_actual_retire_no_map",sql(admin,"SELECT NOT EXISTS(SELECT FROM pg_policy WHERE polname IN ('product_test_current_read','product_test_current_lock_only'))")=="t")
    print("ACTUAL_ARCHIVED_PG16_PRODUCT_TEST_VISIBILITY_DORMANT_INSTALL_RETIRE_NO_AUTHORITY",flush=True)
if __name__=="__main__":main(examine)
