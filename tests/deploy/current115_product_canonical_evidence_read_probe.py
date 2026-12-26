"""Actual archived PG16 read-only PREPARE/empty fail-closed validation.

No product fixture, scope, approval, service role, grant, RPC or execution.
The owner/admin peer is used solely to test schema shape, never impersonation.
"""
import json,os
from pathlib import Path
from tests.deploy.current115_metadata_admission_probe import snapshot
ROOT=Path(__file__).resolve().parents[2]
PATH="internal/db/current115_product_canonical_evidence_read_v1.proposal.sql"
STMT="smarton_product_canonical_evidence_dormant_v1"
def examine(root,project,db,sql,dc,creds,profile,check):
    from customer_prospective115_host_compose_ci import cmd
    admin="smarton_admin"
    assert os.geteuid()==0 and os.getenv("SMARTON_PRODUCT_CANONICAL_QUERY_DORMANT_ONLY")=="yes"
    info=json.loads(cmd("docker","inspect",db))[0]
    check("product_query_isolated_actual_pg16",info["HostConfig"]["NetworkMode"]=="none" and not info["HostConfig"]["PortBindings"] and sql(admin,"SELECT current_setting('server_version_num')::int/10000")=="16")
    before=snapshot(sql,admin)
    source=(ROOT/PATH).read_text()
    check("product_query_source_hard_closed",source.count("FALSE AS ")==3 and all(name+" IS TRUE" in source for name in ("missing.product_identity_verified","missing.actual_owner_reviewer_receipt_verified","missing.current_runtime_guard_verified")) and source.count("PREPARE "+STMT)==1)
    check("product_query_actual_manifest_policy_columns",sql(admin,"SELECT count(*)=2 AND bool_and(atttypid='integer'::regtype AND attnotnull) FROM pg_attribute WHERE attrelid='snapshot_v1.customer_strategy_manifest'::regclass AND attname IN ('run_policy_version','limit_version') AND NOT attisdropped")=="t")
    # Actual read-only PG parser resolves every joined catalog relation and
    # field. Hard-false conditions eliminate rows, not a positive authority.
    q="BEGIN READ ONLY; SET LOCAL statement_timeout='3000ms'; "+source+"""
    SELECT 'READ_ONLY|'||current_setting('transaction_read_only');
    SELECT 'TYPED|'||(parameter_types=ARRAY['text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'bigint'::regtype,'text'::regtype])::text FROM pg_prepared_statements WHERE name='"""+STMT+"""';
    SELECT 'BEFORE_NULL';
    EXECUTE """+STMT+"""(NULL,NULL,NULL,NULL,NULL,NULL,NULL);
    SELECT 'AFTER_NULL';
    SELECT 'BEFORE_ABSENT';
    EXECUTE """+STMT+"""('absent-tenant','absent-subject',repeat('a',48),repeat('b',48),'absent-worker',1,repeat('c',64));
    SELECT 'AFTER_ABSENT';
    DEALLOCATE """+STMT+""";
    SELECT 'DEALLOCATED|'||(NOT EXISTS(SELECT FROM pg_prepared_statements WHERE name='"""+STMT+"""'))::text;
    ROLLBACK;"""
    rows=sql(admin,q).splitlines()
    check("product_query_actual_readonly_typed_prepare","READ_ONLY|on" in rows and "TYPED|true" in rows)
    check("product_query_actual_null_denied",rows.index("AFTER_NULL")==rows.index("BEFORE_NULL")+1)
    check("product_query_actual_absent_denied",rows.index("AFTER_ABSENT")==rows.index("BEFORE_ABSENT")+1)
    check("product_query_session_statement_deallocated","DEALLOCATED|true" in rows)
    check("product_query_no_actual_rows_or_provider",sql(admin,"SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_request)+(SELECT count(*) FROM snapshot_v1.role_attempt)+(SELECT count(*) FROM snapshot_v1.manifest_broker_binding)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0")
    check("product_query_no_rpc_or_historical_catalog_change",sql(admin,"SELECT NOT EXISTS(SELECT FROM pg_proc WHERE proname='smarton_product_canonical_evidence_dormant_v1')")=="t" and snapshot(sql,admin)==before)
    print("ACTUAL_ARCHIVED_PG16_PRODUCT_QUERY_DORMANT_READONLY_NO_AUTHORITY",flush=True)
if __name__=="__main__":
    from customer_prospective115_host_compose_ci import main
    main(examine)
