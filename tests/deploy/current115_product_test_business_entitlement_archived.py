"""Actual archived PG16 read-only START stop-horizon metadata regression.

No START invocation, customer/entitlement rows, role activation or provider.
Observe exact installed function body digest and scalar least/deadline
predicate; synthetic timestamps only. Actual fresh integrated START separate.
"""
import json,re,subprocess
from tests.deploy.current115_product_test_business_entitlement import business_entitlement_rows_sql,validate_entitlement_rows_vector,need
from tests.deploy.test_current115_product_test_business_entitlement import Cases
START_BODY_SHA="3da3d6408950450bf3f70385b399f4f567d90b66d496f2a22d9fc512fe59a178"
def actual(root,project,db,sql,dc,creds,profile,check):
    need(re.fullmatch(r"[a-f0-9]{64}",db) is not None and profile.core.ADMIN=="smarton_admin")
    def q(text):
        result=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtqw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U","smarton_admin","-c","BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; "+text+"; ROLLBACK"],capture_output=True,timeout=10)
        need(result.returncode==0 and len(result.stdout)<=1024);return result.stdout.decode("ascii").strip()
    zero="SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_request)::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_run)::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_run_job)::text||'|'||(SELECT count(*) FROM snapshot_v1.queue_grant)::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_limit)::text||'|'||(SELECT count(*) FROM snapshot_v1.role_attempt)::text||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)::text||'|'||(SELECT count(*) FROM snapshot_v1.production_usage_receipt)::text"
    before=q(zero)
    observed=q("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.start_customer_strategy(text,text,integer)')")
    check("actual_archived_start_body_exact_unchanged",observed==START_BODY_SHA)
    # Same installed source scalar deadline math. Cases old q/l 240,
    # new q/l 600, boundary exactly 300, each q/l/w/v independently short.
    query="""WITH x AS (SELECT clock_timestamp() instant), cases(ord,w,q,l,v) AS (
      VALUES(1,86400,240,240,86400),(2,86400,600,600,86400),(3,86400,300,300,86400),
      (4,86400,240,600,86400),(5,86400,600,240,86400),(6,240,600,600,86400),(7,86400,600,600,240))
      SELECT json_agg((least(instant+240*interval '1 minute',instant+w*interval '1 second',instant+q*interval '1 second',instant+l*interval '1 second',instant+v*interval '1 second')>instant+interval '5 minutes') ORDER BY ord)::text FROM x CROSS JOIN cases"""
    bounds=json.loads(q(query));check("actual_pg_old_short_refused_new600_metadata_gate_bound_only",bounds==[False,True,False,False,False,False,False])
    c=Cases();c.setUp();entitlement=c.verify()
    check("actual_archived_no_initial_q_l_entitlement_rows_denied",validate_entitlement_rows_vector(q(business_entitlement_rows_sql(c.binding,entitlement))) is False)
    check("actual_archived_entitlement_boundary_zero_authority_unchanged",before==q(zero)=="0|0|0|0|0|0|0|0")
    print(json.dumps(dict(actual_archived_start_metadata_boundary=True,old_240_refused=True,new_600_scalar_bound_pass=True,actual_start=False,actual_customer=False,actual_entitlement_rows=False,actual_role_activation=False,provider=False,production=False),sort_keys=True),flush=True)
if __name__=="__main__":
    from customer_prospective115_host_compose_ci import main
    main(runtime_test=actual)
