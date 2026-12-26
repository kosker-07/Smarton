"""CI-only exact dormant archived PG16 install, no runtime activation."""
import os,json
from pathlib import Path
from hashlib import sha1
from tests.deploy.current115_product_stepup_transaction_probe import inspect
from tests.deploy.current115_metadata_admission_probe import snapshot
from customer_prospective115_host_compose_ci import main,cmd
ROOT=Path(__file__).resolve().parents[2]
S="current115_product_stepup_v1"
def run(root,project,db,sql,dc,creds,profile,check):
    admin="smarton_admin"
    assert os.geteuid()==0 and os.getenv("SMARTON_PRODUCT_STEPUP_DORMANT_ONLY")=="yes"
    info=json.loads(cmd("docker","inspect",db))[0]
    check("product_stepup_actual_pg16_isolated",info["HostConfig"]["NetworkMode"]=="none" and not info["HostConfig"]["PortBindings"] and sql(admin,"SELECT current_setting('server_version_num')::int/10000")=="16")
    raw=(ROOT/"internal/db/current115_product_stepup_transaction_v1.proposal.sql").read_bytes()
    check("product_stepup_exact_reviewed_sql",sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="c783d1a214a38f12d31f29d3da1c5134c1293a2b")
    inspect(sql,admin,check)
    check("product_stepup_actual_composite_fks",sql(admin,"""SELECT count(*)=3 AND bool_and(convalidated AND cardinality(conkey) IN (4,5) AND cardinality(conkey)=cardinality(confkey)) FROM pg_constraint WHERE contype='f' AND conrelid IN (SELECT oid FROM pg_class WHERE relnamespace='current115_product_stepup_v1'::regnamespace AND relkind='r')""")=="t")
    check("product_stepup_actual_append_only_triggers",sql(admin,"""SELECT count(*)=3 AND bool_and(tgenabled='O' AND (tgtype::integer&27)=27 AND (tgtype::integer&4)=0) FROM pg_trigger WHERE NOT tgisinternal AND tgfoid='current115_product_stepup_v1.immutable()'::regprocedure""")=="t")
    check("product_stepup_actual_exact_hard_false_catalog",sql(admin,"""SELECT count(*)=2 AND bool_and(trim(prosrc)='SELECT false' AND NOT prosecdef AND pg_get_userbyid(proowner)='snapshot_owner') FROM pg_proc WHERE oid IN ('current115_product_stepup_v1.enabled()'::regprocedure,'current115_product_stepup_v1.product_scope_current(text,text,text,text,text,text)'::regprocedure)""")=="t")
    check("product_stepup_actual_rls_policies_no_table_acl",sql(admin,"""SELECT (SELECT count(*)=6 AND bool_and(polroles=ARRAY[(SELECT oid FROM pg_roles WHERE rolname='snapshot_owner')]) FROM pg_policy WHERE polrelid IN (SELECT oid FROM pg_class WHERE relnamespace='current115_product_stepup_v1'::regnamespace AND relkind='r')) AND NOT EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE c.relnamespace='current115_product_stepup_v1'::regnamespace AND c.relkind='r' AND a.grantee<>c.relowner)""")=="t")
    before=snapshot(sql,admin)
    z=sql(admin,"BEGIN; SET LOCAL smarton.metadata_admit_tenant='wrong'; SELECT "+S+".finish_stepup(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL); SELECT current_setting('smarton.metadata_admit_tenant',true); ROLLBACK").splitlines()
    check("product_stepup_actual_rollback_no_scope_override","f" in z and "wrong" in z)
    check("product_stepup_actual_final_zero_and_epoch_untouched",sql(admin,"""SELECT (SELECT count(*) FROM current115_product_stepup_v1.state)+(SELECT count(*) FROM current115_product_stepup_v1.claimed)+(SELECT count(*) FROM current115_product_stepup_v1.consumed)+(SELECT count(*) FROM current115_metadata_admission_v1.review_decision)+(SELECT count(*) FROM current115_metadata_admission_v1.enrollment)+(SELECT count(*) FROM snapshot_v1.manifest_broker_binding)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)=0 AND (SELECT last_value=1 AND NOT is_called FROM current115_metadata_admission_v1.enrollment_epoch_seq)""")=="t")
    check("product_stepup_actual_final_legacy_catalog_equal",snapshot(sql,admin)==before)
    print("ACTUAL_ARCHIVED_PG16_PRODUCT_STEPUP_DORMANT_ZERO_NO_AUTHORITY",flush=True)
if __name__=="__main__":main(run)
