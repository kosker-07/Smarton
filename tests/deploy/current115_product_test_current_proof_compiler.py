"""Review-only exact canonical current-proof clone for disposable product test.

Not an installer; no role, grant, policy activation or SQL execution.
Three independently role-bound historical helpers are copied from exact
archived source, scope guard changed to a PRIVATE closed product-test
scope, all remaining canonical predicates and row locks preserved.
No SET SESSION AUTHORIZATION or runtime impersonation. Original helper
bodies, grants, RLS, triggers and product/fixture paths remain unchanged.
The generated verifier is unusable until separate policy mapping, active
protected test scope and independent review. The gate is hard FALSE.
"""
from hashlib import sha1
from pathlib import Path
import ast
from tests.deploy.current115_product_test_profile_compiler import TEST_SCOPE_SCHEMA,TEST_PROFILE,replace
ROOT=Path(__file__).resolve().parents[2]
S=TEST_SCOPE_SCHEMA
ARCHIVE_FILES={
 "internal/db/customer_strategy_manifest_a01_openai_runtime.proposal.sql":"0984564d9f869abf3be99b28437ce89723d65948",
 "internal/db/customer_strategy_manifest_a01_openai_derivation.proposal.sql":"12694b1963f5f4877ef27075b60994f685a07789",
 "internal/db/role_deepseek_v1.proposal.sql":"7b32ef7e91f8dea50d3c2ebefeb9ba25fe12a104",
}
HOST_PATH="tests/deploy/current115_metadata_review_scope_host.py"
HOST_BLOB="e93a8b52049350b7856a910dedc3e0e48d2a0fa9"
def need(ok):
    if ok is not True:raise ValueError("product-test current proof source unavailable")
def exact(root,path,digest):
    raw=(root/path).read_bytes()
    need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==digest)
    return raw.decode("utf-8")
def extract(source,name,delimiter):
    starts=("CREATE FUNCTION snapshot_v1."+name+"(","CREATE OR REPLACE FUNCTION snapshot_v1."+name+"(")
    need(sum(source.count(start) for start in starts)==1)
    start=next(start for start in starts if source.count(start)==1)
    a=source.index(start);end="END;"+delimiter+";";b=source.index(end,a)+len(end)
    return source[a:b]

def _sources(source):
    v=extract(source,"a01_sources_current","$fn$")
    v=replace(v,"CREATE OR REPLACE FUNCTION snapshot_v1.a01_sources_current(", "CREATE FUNCTION "+S+".proof_sources_current(")
    v=replace(v,"IF session_user NOT IN ('a01_plan_reader','role_attempt_runtime','a01_promotion_writer','a01_hold_writer')",
        "IF "+S+".proof_scope_current(t,s,j,w,g,"+S+".proof_scope()->>'request_sha') IS DISTINCT FROM true")
    v=replace(v,"\n OR (session_user IN ('role_attempt_runtime','a01_promotion_writer') AND\n    (t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')))","")
    v=replace(v," PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a01_subject',s,true);"," -- Explicit protected proof scope replaces old role-specific RLS GUC.")
    need("snapshot_v1.role_job_provider('A01',t,s,j,g)" in v)
    return v

def _config(source):
    v=extract(source,"manifest_a01_openai_config","$f$")
    v=replace(v,"CREATE FUNCTION snapshot_v1.manifest_a01_openai_config(","CREATE FUNCTION "+S+".proof_openai_config(")
    v=replace(v,"IF session_user NOT IN ('customer_strategy_manifest_gate','a01_hold_writer','role_attempt_runtime')",
        "IF "+S+".proof_scope_current(t,s,j,g.worker_actor,g.lease_generation,"+S+".proof_scope()->>'request_sha') IS DISTINCT FROM true")
    v=replace(v," PERFORM set_config('smarton.openai_a01_reviewer',b.reviewer_actor,true);"," -- Exact protected proof scope already binds the independent reviewer.")
    return v

def _runtime(source):
    v=extract(source,"manifest_a01_runtime_current","$f$")
    v=replace(v,"CREATE FUNCTION snapshot_v1.manifest_a01_runtime_current(","CREATE FUNCTION "+S+".proof_runtime_current(")
    v=replace(v,"IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR wactor IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN false;END IF;",
        "IF "+S+".proof_scope_current(t,s,j,wactor,gen,req) IS DISTINCT FROM true THEN RETURN false;END IF;")
    v=replace(v," PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);\n PERFORM set_config('smarton.manifest_a01_runtime_job',j,true);\n -- Existing union hold rows are visible only under this exact subject setting; A01 claim does not set it itself.\n PERFORM set_config('smarton.union_subject',s,true);"," -- No runtime impersonation or caller-set scope. Protected proof scope.")
    v=replace(v," IF NOT FOUND THEN\n  RETURN NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,'A01') AND mm.envelope->'A01'?'execution_plan_sha');\n END IF;"," IF NOT FOUND THEN RETURN false; END IF;")
    v=replace(v," PERFORM set_config('smarton.manifest_a01_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a01_runtime_job',j,true);"," -- Exact protected product-test request; no runtime GUC.")
    v=replace(v,"snapshot_v1.manifest_a01_openai_config(t,s,plan.request_key,j,w,g)",S+".proof_openai_config(t,s,plan.request_key,j,w,g)")
    v=replace(v,"snapshot_v1.a01_sources_current(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256)",S+".proof_sources_current(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256)")
    return v

def _witness_query(host):
    tree=ast.parse(host)
    fn=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="locked_root_context"]
    need(len(fn)==1)
    values=[n.args[0].value for n in ast.walk(fn[0]) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=="execute" and n.args and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str) and "SELECT jsonb_build_object(" in n.args[0].value and "FOR SHARE OF m,u,n,prepared" in n.args[0].value]
    need(len(values)==1)
    v=values[0]
    v=replace(v,"'manifest_sha',encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex'),","'manifest_sha',encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex'),'run_policy_version',m.run_policy_version,'limit_version',m.limit_version,")
    v=replace(v,")\n      FROM snapshot_v1.customer_strategy_manifest m",") INTO actual\n      FROM snapshot_v1.customer_strategy_manifest m")
    v=replace(v,"(%s,%s,%s,%s,'A01','A01')","(t,s,k,j,'A01','A01')")
    need("%s" not in v)
    # Existing exact canonical row locks remain required; NOWAIT fail closed.
    v=replace(v,"FOR SHARE OF m,u,n,prepared,q,a,g,p,l,observed,h,b,rv,ob,cb","FOR SHARE OF m,u,n,prepared,q,a,g,p,l,observed,h,b,rv,ob,cb NOWAIT")
    return v

def compile_current_proof(archive):
    """Pure SQL text only; not executed. Verified immutable archive required."""
    archive=Path(archive)
    need(archive.is_absolute() and archive.resolve()!=ROOT)
    keys=list(ARCHIVE_FILES)
    runtime,config,source=(exact(archive,p,ARCHIVE_FILES[p]) for p in keys)
    witness=_witness_query(exact(ROOT,HOST_PATH,HOST_BLOB))
    helpers=f"""-- DISPOSABLE PRODUCT TEST ONLY. Review-only clone; no activation or ACL.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION {S}.proof_enabled() RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$ SELECT false $f$;
CREATE FUNCTION {S}.proof_scope() RETURNS jsonb LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT a->'intent' FROM (SELECT {S}.active_scope() a) x
 WHERE session_user='customer_strategy_metadata_review_service' AND {S}.proof_enabled() IS TRUE
 AND a->'intent'->>'review_profile'='{TEST_PROFILE}' AND a->'intent'->'fixture_only'='true'::jsonb
 AND a->'intent'->>'product_identity_policy_sha'=a->>'policy_sha'
$f$;
CREATE FUNCTION {S}.proof_scope_current(t text,s text,j text,w text,g bigint,req text) RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM (SELECT {S}.proof_scope() v) x
 WHERE (v->>'tenant_id',v->>'subject',v->>'job_id',v->>'worker_actor',(v->>'generation')::bigint,v->>'request_sha')=($1,$2,$3,$4,$5,$6))
$f$;
"""
    final=f"""
CREATE FUNCTION {S}.current_proof(t text,s text,k text,j text,w text,g bigint,req text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE expected jsonb;actual jsonb;
BEGIN
 IF {S}.proof_scope_current(t,s,j,w,g,req) IS DISTINCT FROM true THEN RETURN false;END IF;
 expected:={S}.proof_scope();
 IF expected IS NULL OR k IS DISTINCT FROM expected->>'request_key'
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
 OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0))
 OR {S}.proof_runtime_current(t,s,j,w,g,req) IS DISTINCT FROM true THEN RETURN false;END IF;
 {witness};
 IF NOT FOUND OR actual IS NULL OR EXISTS(SELECT FROM jsonb_each(actual) x WHERE expected->x.key IS DISTINCT FROM x.value)
 OR {S}.proof_scope() IS DISTINCT FROM expected
 OR EXISTS(SELECT FROM snapshot_v1.manifest_broker_binding x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR EXISTS(SELECT FROM snapshot_v1.production_dispatch x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR EXISTS(SELECT FROM snapshot_v1.production_usage_receipt x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RETURN false;END IF;
 RETURN true;
EXCEPTION WHEN OTHERS THEN RETURN false;
END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA {S} FROM PUBLIC;
COMMIT;
"""
    return helpers+_sources(source)+"\n"+_config(config)+"\n"+_runtime(runtime)+"\n"+final
