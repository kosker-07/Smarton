"""Archived PG16 receipt statement catalog/default-denial, no actual receipt.

Apply only existing dormant owner/admission/UI schema proposals. The new
statement is session-local PREPARE, hard false, absent parameters, rollback.
No runtime/login/grant changes and no actual product or fixture history.
"""
from hashlib import sha1
import json,os
from pathlib import Path
from tests.deploy.current115_metadata_admission_probe import snapshot
ROOT=Path(__file__).resolve().parents[2]
PATH="internal/db/current115_product_metadata_callback_receipt_v1.proposal.sql"
STMT="smarton_product_callback_receipt_dormant_v1"
EXACT_DORMANT={
 "internal/db/current115_metadata_owner_decision_v1.proposal.sql":"262c8f288acafeae591587c42e28ee3762d96450",
 "internal/db/current115_metadata_admission_v1.proposal.sql":"d0b0e8e9673226f2c59251506a682e5152c60b75",
 "internal/db/current115_metadata_ui_v1.proposal.sql":"f53a76bee52efc23fe97ccec24215def25520b2c",
}
def exact(path,digest):
    raw=(ROOT/path).read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==digest
    return raw.decode()
def examine(root,project,db,sql,dc,creds,profile,check):
    from customer_prospective115_host_compose_ci import cmd
    admin="smarton_admin"
    assert os.geteuid()==0 and os.getenv("SMARTON_PRODUCT_CALLBACK_RECEIPT_DORMANT_ONLY")=="yes"
    info=json.loads(cmd("docker","inspect",db))[0]
    check("product_receipt_isolated_actual_pg16",info["HostConfig"]["NetworkMode"]=="none" and not info["HostConfig"]["PortBindings"] and sql(admin,"SELECT current_setting('server_version_num')::int/10000")=="16")
    before=snapshot(sql,admin)
    for path,digest in EXACT_DORMANT.items():sql(admin,exact(path,digest))
    check("product_receipt_existing_dormant_history_unchanged",snapshot(sql,admin)==before)
    zero="SELECT (SELECT count(*) FROM current115_metadata_ui_v1.pending_state)+(SELECT count(*) FROM current115_metadata_ui_v1.action_receipt)+(SELECT count(*) FROM current115_metadata_admission_v1.review_challenge)+(SELECT count(*) FROM current115_metadata_admission_v1.review_decision)+(SELECT count(*) FROM current115_metadata_admission_v1.enrollment)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)"
    check("product_receipt_actual_initial_zero",sql(admin,zero)=="0")
    check("product_receipt_existing_dormant_gate_and_role_absent",sql(admin,"SELECT NOT current115_metadata_owner_v1.enabled() AND NOT current115_metadata_admission_v1.enabled() AND to_regrole('customer_strategy_metadata_review_service') IS NULL")=="t")
    check("product_receipt_actual_unique_nonce_action_identity",sql(admin,"""SELECT count(*)=3 FROM pg_constraint WHERE conrelid='current115_metadata_admission_v1.review_decision'::regclass AND contype='u' AND pg_get_constraintdef(oid) IN ('UNIQUE (nonce_sha)','UNIQUE (action_sha)','UNIQUE (identity_sha)')""")=="t")
    check("product_receipt_existing_customer_oidc_redeem_present_not_called",sql(admin,"SELECT to_regprocedure('snapshot_v1.redeem_oidc_nonce(bytea,bytea,bytea,bytea,bytea)') IS NOT NULL")=="t")
    source=(ROOT/PATH).read_text()
    check("product_receipt_source_hard_closed",source.count("FALSE AS ")==4 and all("missing."+name+" IS TRUE" in source for name in ("product_identity_verified","product_stepup_state_and_nonce_current","product_owner_decision_current","original_runtime_guard_current")) and source.count("INSERT INTO current115_metadata_admission_v1.review_decision")==1)
    # READ WRITE transaction required to parse/execute a modifying CTE.
    # Hard false denies all results, no row is inserted; always rollback.
    q="BEGIN; SET LOCAL statement_timeout='3000ms'; "+source+"""
      SELECT 'TYPED|'||(parameter_types=ARRAY['text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'bigint'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'bigint'::regtype])::text FROM pg_prepared_statements WHERE name='"""+STMT+"""';
      SELECT 'BEFORE_NULL';
      EXECUTE """+STMT+"""(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL);
      SELECT 'AFTER_NULL';
      SELECT 'BEFORE_ABSENT';
      EXECUTE """+STMT+"""('absent-tenant','absent-subject',repeat('a',48),repeat('b',48),'absent-worker',1,repeat('c',64),repeat('d',64),repeat('e',64),'absent-reviewer',repeat('f',64),repeat('0',64),1);
      SELECT 'AFTER_ABSENT';
      """+zero+""";
      DEALLOCATE """+STMT+""";
      ROLLBACK;"""
    rows=sql(admin,q).splitlines()
    check("product_receipt_actual_typed_prepare","TYPED|true" in rows)
    check("product_receipt_actual_two_default_denials",all(rows[rows.index("BEFORE_"+x)+1:rows.index("AFTER_"+x)] in ([],["INSERT 0 0"]) for x in ("NULL","ABSENT")) and "REVIEW_COMMITTED" not in rows and "0" in rows)
    check("product_receipt_actual_rollback_no_activity",sql(admin,zero)=="0")
    check("product_receipt_no_epoch_or_binding",sql(admin,"SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding)=0 AND (SELECT last_value=1 AND NOT is_called FROM current115_metadata_admission_v1.enrollment_epoch_seq)")=="t")
    check("product_receipt_no_rpc_or_historical_catalog_change",sql(admin,"SELECT NOT EXISTS(SELECT FROM pg_proc WHERE proname='smarton_product_callback_receipt_dormant_v1')")=="t" and snapshot(sql,admin)==before)
    print("ACTUAL_ARCHIVED_PG16_PRODUCT_RECEIPT_DORMANT_ZERO_NO_AUTHORITY",flush=True)
if __name__=="__main__":
    from customer_prospective115_host_compose_ci import main
    main(examine)
