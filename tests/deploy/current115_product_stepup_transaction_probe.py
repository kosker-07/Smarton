"""Actual dormant schema/default-denial probe, no positive activation.

Install only independently reviewed dormant source on the archived isolated
catalog. All writes are absent; no authority, identity, or provider activity.
"""
from hashlib import sha1
from pathlib import Path
from tests.deploy.current115_metadata_admission_probe import snapshot
from tests.deploy.current115_product_metadata_callback_receipt_probe import EXACT_DORMANT,exact
ROOT=Path(__file__).resolve().parents[2]
PATH="internal/db/current115_product_stepup_transaction_v1.proposal.sql"
S="current115_product_stepup_v1"
def inspect(sql,admin,check):
    before=snapshot(sql,admin)
    for path,digest in EXACT_DORMANT.items():sql(admin,exact(path,digest))
    sql(admin,(ROOT/PATH).read_text())
    check("product_stepup_old_catalog_unchanged",snapshot(sql,admin)==before)
    check("product_stepup_both_fixed_gates_false",sql(admin,"SELECT NOT "+S+".enabled() AND NOT "+S+".product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL)")=="t")
    check("product_stepup_three_forced_rls_tables",sql(admin,"SELECT count(*)=3 AND bool_and(relrowsecurity AND relforcerowsecurity) FROM pg_class WHERE relnamespace='"+S+"'::regnamespace AND relkind='r'")=="t")
    check("product_stepup_no_new_acl_or_review_service",sql(admin,"SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL AND NOT EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='"+S+"'::regnamespace AND a.grantee<>p.proowner)")=="t")
    for fn,n in (("open_stepup",13),("claim_stepup",11),("finish_stepup",11)):
        q="SELECT "+S+"."+fn+"("+",".join(["NULL"]*n)+")"
        check("product_stepup_wrong_session_"+fn,sql(admin,q)=="f")
    check("product_stepup_set_role_not_service", "f" in sql(admin,"BEGIN; SET LOCAL ROLE snapshot_owner; SELECT "+S+".finish_stepup(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL); ROLLBACK").splitlines())
    check("product_stepup_zero_state_receipt_and_epoch",sql(admin,"SELECT (SELECT count(*) FROM "+S+".state)+(SELECT count(*) FROM "+S+".claimed)+(SELECT count(*) FROM "+S+".consumed)+(SELECT count(*) FROM current115_metadata_admission_v1.review_decision)+(SELECT count(*) FROM current115_metadata_admission_v1.enrollment)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0")
    check("product_stepup_original_catalog_final_unchanged",snapshot(sql,admin)==before)
