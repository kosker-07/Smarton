"""Actual archived PG16 generated product-test helper syntax and dormant checks.

No protected scope registered, no login/grant or proposed policy installed,
no synthetic history, no receipt/current success/epoch/provider. The proposed
policy predicates are PREPARE/EXECUTE empty SELECT only under the local admin
peer to resolve actual catalog columns, not reviewer authority.
"""
import json,os,re
from hashlib import sha256
from pathlib import Path
from tests.deploy.current115_metadata_admission_probe import snapshot
from tests.deploy.current115_product_test_profile_compiler import (
 compile_product_test_sources,ADMISSION,STEPUP,SCOPE,TEST_SCOPE_SCHEMA,
)
from tests.deploy.current115_product_test_current_proof_compiler import (
 compile_current_proof,ARCHIVE_FILES,exact,extract,
)
from tests.deploy.current115_product_test_current_policy_map import POLICY_MAP,review_policy_text
from tests.deploy.current115_product_test_intent import prepare_product_test_intent
from tests.unit.test_current115_product_test_intent import sample,kwargs
from tests.unit.test_current115_a01_metadata_review_intent import fixture,NOW
from internal.runtime.current115_a01_metadata_review_intent import prepare_review_intent
from customer_prospective115_host_compose_ci import main,cmd

def function_body(source,name):
    pat=r"^CREATE (?:OR REPLACE )?FUNCTION "+re.escape(name)+r"\(.*?\)\s+RETURNS .*?\bAS (\$[A-Za-z_0-9]*\$)(.*?)\1;"
    matches=re.findall(pat,source,re.M|re.S)
    if len(matches)!=1:raise AssertionError("exact function source body unavailable")
    return matches[0][1]

def actual_body_sha(sql,admin,schema,name):
    return sql(admin,"SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='"+schema+"' AND p.proname='"+name+"'")
def expected_body_sha(source,name):
    return sha256(function_body(source,name).encode("utf-8")).hexdigest()
def literal(v):return "'"+v.replace("'","''")+"'"

def examine(root,project,db,sql,dc,creds,profile,check):
    assert os.geteuid()==0 and os.getenv("SMARTON_PRODUCT_TEST_DORMANT_COMPATIBILITY_ONLY")=="yes"
    admin="smarton_admin";archive=Path(os.environ["SMARTON_PROSPECTIVE_INSTALLER_SOURCE"])
    info=json.loads(cmd("docker","inspect",db))[0]
    check("product_test_compat_isolated_pg16",info["HostConfig"]["NetworkMode"]=="none" and not info["HostConfig"]["PortBindings"] and sql(admin,"SELECT current_setting('server_version_num')::int/10000")=="16")
    before=snapshot(sql,admin)
    keys=list(ARCHIVE_FILES)
    originals=((keys[0],"manifest_a01_runtime_current","$f$"),(keys[1],"manifest_a01_openai_config","$f$"),(keys[2],"a01_sources_current","$fn$"))
    for path,name,tag in originals:
        source=extract(exact(archive,path,ARCHIVE_FILES[path]),name,tag)
        actual_digest=actual_body_sha(sql,admin,"snapshot_v1",name)
        expected_digest=expected_body_sha(source,"snapshot_v1."+name)
        print(json.dumps({"canonical_helper":name,"actual_body_sha256":actual_digest,"archived_expected_body_sha256":expected_digest},sort_keys=True),flush=True)
        if name=="a01_sources_current":
            check("product_test_compat_terminal_source_existing_runtime_pin",expected_digest=="62c2d3931f2a971bc0c9d0e932a78d0a6035dc70c990cba817172dc2a56169ee")
        check("product_test_compat_archived_original_"+name,actual_digest==expected_digest)
    check("product_test_compat_dynamic_provider_existing_runtime_pin",actual_body_sha(sql,admin,"snapshot_v1","role_job_provider")=="90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b" and sql(admin,"SELECT snapshot_v1.manifest_a01_runtime_pins()") == "t")
    variants=compile_product_test_sources()
    for source in variants.values():sql(admin,source)
    proof=compile_current_proof(archive)
    sql(admin,proof)
    check("product_test_compat_original_catalog_unchanged",snapshot(sql,admin)==before)
    for name in ("proof_enabled","proof_scope","proof_scope_current","proof_sources_current","proof_openai_config","proof_runtime_current","current_proof"):
        check("product_test_compat_exact_installed_"+name,actual_body_sha(sql,admin,TEST_SCOPE_SCHEMA,name)==expected_body_sha(proof,TEST_SCOPE_SCHEMA+"."+name))
    for key,schema,name in ((ADMISSION,"current115_metadata_admission_v1","parse_intent"),(ADMISSION,"current115_metadata_admission_v1","approve_verified_review"),(ADMISSION,"current115_metadata_admission_v1","reviewer_service"),(ADMISSION,"current115_metadata_admission_v1","actual_runtime_context"),(STEPUP,"current115_product_stepup_v1","action_current"),(SCOPE,TEST_SCOPE_SCHEMA,"register_approved_scope")):
        check("product_test_compat_exact_variant_"+name,actual_body_sha(sql,admin,schema,name)==expected_body_sha(variants[key],schema+"."+name))
    check("product_test_compat_no_scope_or_identity_role",sql(admin,"SELECT to_regnamespace('current115_metadata_review_scope_v1') IS NULL AND to_regrole('customer_strategy_metadata_review_service') IS NULL AND (SELECT count(*) FROM "+TEST_SCOPE_SCHEMA+".approved_scope)=0")=="t")
    check("product_test_compat_all_gates_false",sql(admin,"SELECT NOT current115_metadata_owner_v1.enabled() AND NOT current115_metadata_admission_v1.enabled() AND NOT current115_product_stepup_v1.enabled() AND NOT current115_product_stepup_v1.product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL) AND NOT "+TEST_SCOPE_SCHEMA+".proof_enabled() AND "+TEST_SCOPE_SCHEMA+".proof_scope() IS NULL AND NOT "+TEST_SCOPE_SCHEMA+".current_proof(NULL,NULL,NULL,NULL,NULL,NULL,NULL)")=="t")
    check("product_test_compat_old_receipt_denied_and_epoch_off",sql(admin,"SELECT current115_metadata_admission_v1.approve_verified_review(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL) IS FALSE AND current115_metadata_admission_v1.enroll(NULL,NULL,NULL,NULL,NULL,NULL,NULL) IS NULL")=="t")
    # Shape only: no scope, canonical history, owner action or receipt written.
    v=sample();intent=prepare_product_test_intent(v,**kwargs(v));old=prepare_review_intent(fixture(),now=NOW)
    def parse(raw,digest):return "current115_metadata_admission_v1.parse_intent("+literal(raw.decode("ascii"))+","+literal(digest)+")"
    check("product_test_compat_actual_distinct_parser_shape",sql(admin,"SELECT "+parse(intent.canonical_record,intent.commitment_sha256)+" IS NOT NULL AND "+parse(old.canonical_record,old.commitment_sha256)+" IS NULL")=="t")
    check("product_test_compat_no_reviewer_rpc_or_table_grant",sql(admin,"""SELECT NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE n.nspname IN ('current115_metadata_owner_v1','current115_metadata_admission_v1','current115_metadata_ui_v1','current115_product_stepup_v1','current115_product_test_scope_v1') AND a.grantee<>p.proowner) AND NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE n.nspname IN ('current115_metadata_owner_v1','current115_metadata_admission_v1','current115_metadata_ui_v1','current115_product_stepup_v1','current115_product_test_scope_v1') AND c.relkind='r' AND a.grantee<>c.relowner)""")=="t")
    # Policy compatibility only: no CREATE POLICY statement is executed.
    text=review_policy_text()
    check("product_test_compat_policy_proposal_no_direct_grants","GRANT " not in text and text.count("WITH CHECK(false)")==sum(p.row_lock for p in POLICY_MAP.values()))
    for table,p in POLICY_MAP.items():
        stmt="BEGIN; SET LOCAL statement_timeout='2000ms'; PREPARE scope_probe AS SELECT 1 FROM snapshot_v1."+table+" WHERE "+p.predicate+(" FOR SHARE NOWAIT" if p.row_lock else "")+"; SELECT 'BEFORE'; EXECUTE scope_probe; SELECT 'AFTER'; DEALLOCATE scope_probe; ROLLBACK;"
        rows=sql(admin,stmt).splitlines()
        check("product_test_compat_policy_predicate_empty_"+table,rows.index("AFTER")==rows.index("BEFORE")+1)
    check("product_test_compat_policy_not_installed",sql(admin,"SELECT NOT EXISTS(SELECT FROM pg_policy WHERE polname IN ('product_test_current_read','product_test_current_lock_only'))")=="t")
    check("product_test_compat_zero_history_receipt_epoch",sql(admin,"""SELECT
      (SELECT count(*) FROM current115_product_test_scope_v1.approved_scope)+(SELECT count(*) FROM current115_metadata_owner_v1.owner_decision)+(SELECT count(*) FROM current115_metadata_admission_v1.review_challenge)+(SELECT count(*) FROM current115_metadata_ui_v1.action_receipt)+(SELECT count(*) FROM current115_product_stepup_v1.state)+(SELECT count(*) FROM current115_product_stepup_v1.claimed)+(SELECT count(*) FROM current115_product_stepup_v1.consumed)+(SELECT count(*) FROM current115_metadata_admission_v1.review_decision)+(SELECT count(*) FROM current115_metadata_admission_v1.enrollment)+(SELECT count(*) FROM snapshot_v1.role_attempt)+(SELECT count(*) FROM snapshot_v1.manifest_broker_binding)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)=0 AND (SELECT last_value=1 AND NOT is_called FROM current115_metadata_admission_v1.enrollment_epoch_seq)""")=="t")
    check("product_test_compat_final_historical_catalog_equal",snapshot(sql,admin)==before)
    print("ACTUAL_ARCHIVED_PG16_PRODUCT_TEST_DORMANT_HELPERS_AND_POLICY_PREDICATES_ONLY",flush=True)
if __name__=="__main__":main(examine)
