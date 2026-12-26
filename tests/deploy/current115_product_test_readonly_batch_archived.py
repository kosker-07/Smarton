"""Actual archived115 READ ONLY equivalence of batched root role/policy checks.

No business/customer history, role activation, provider or positive scope.
Exact original role values remain private; only equality/count/timing logged.
"""
import json,re,subprocess,time
from tests.deploy.current115_product_test_owner_current_panel import ROLE_SQL,ROLE_VECTOR_SQL,TEMP_ROLES,BROWSER,need
from tests.deploy.current115_product_test_owner_current_signer import canonical_policy_queries,canonical_policy_vector_sql,canonical_policy_vector_current,EXPECTED_CANONICAL_POLICY_VECTOR
from tests.deploy.current115_product_test_business_scratch import literal
from test_current115_product_test_canonical_customer_source import fixture
ROLE_COLUMNS=("can_login","password_null","db_connect","superuser","create_role","create_db","replication","bypass_rls","inherit","config","password_digest")
def actual(root,project,db,sql,dc,creds,profile,check):
    need(re.fullmatch(r"[a-f0-9]{64}",db) is not None and profile.core.ADMIN=="smarton_admin")
    calls=0
    def q(text):
        nonlocal calls
        calls+=1
        result=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtqw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U","smarton_admin","-c","BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; "+text+"; ROLLBACK"],capture_output=True,timeout=10)
        need(result.returncode==0 and len(result.stdout)<=65536);return result.stdout.decode("ascii").strip()
    zeros="SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_request)::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_run)::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_session)::text||'|'||(SELECT count(*) FROM snapshot_v1.role_attempt)::text||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)::text||'|'||(SELECT count(*) FROM snapshot_v1.production_usage_receipt)::text||'|'||(SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL)::text"
    before=q(zeros);roles=sorted(TEMP_ROLES|{"snapshot_seed","snapshot_owner",BROWSER})
    columns=",".join(ROLE_COLUMNS)
    calls=0;t0=time.monotonic();old=[]
    for role in roles:
        query=ROLE_SQL.replace("%s",literal(role),1)
        values=json.loads(q("WITH witness("+columns+") AS ("+query+") SELECT json_build_array("+columns+")::text FROM witness"))
        need(type(values) is list and len(values)==len(ROLE_COLUMNS));old.append([role,*values])
    old_password_count=q("SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")
    old_ms=round((time.monotonic()-t0)*1000);old_calls=calls
    calls=0;t0=time.monotonic();vector_sql=ROLE_VECTOR_SQL.replace("%s","ARRAY["+",".join(literal(x) for x in roles)+"]",1)
    observed=json.loads(q("WITH witness(role_name,"+columns+") AS ("+vector_sql+") SELECT json_agg(json_build_array(role_name,"+columns+") ORDER BY role_name)::text FROM witness"))
    new_password_count=q("SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")
    new_ms=round((time.monotonic()-t0)*1000);new_calls=calls
    check("actual_archived_readonly_role_vector_equals_every_original_role_field",observed==old and [x[0] for x in observed]==roles and len(observed)==19 and old_password_count==new_password_count=="19")
    check("actual_archived_readonly_role_vector_reduces_queries",old_calls==20 and new_calls==2)
    # Existing synthetic parser-only binding points to no actual request in
    # this archived empty scratch; no customer/owner/authority row inserted.
    _,_,binding,_,_=fixture()
    calls=0;t1=time.monotonic();old_p=[int(q(query)) for query in canonical_policy_queries(binding)]
    old_p_ms=round((time.monotonic()-t1)*1000);old_p_calls=calls
    calls=0;t1=time.monotonic();raw=q(canonical_policy_vector_sql(binding));batch_p=json.loads(raw);new_p_ms=round((time.monotonic()-t1)*1000);new_p_calls=calls
    check("actual_archived_readonly_policy_vector_equals_all_original_counts",old_p==batch_p==[0,0,0,0,0,0,19])
    check("actual_archived_readonly_empty_policy_denied",canonical_policy_vector_current(raw) is False and old_p_calls==7 and new_p_calls==1)
    # No actual approval, merely strict parser fail-closed each count drift.
    expected=list(EXPECTED_CANONICAL_POLICY_VECTOR)
    check("actual_archived_readonly_every_vector_drift_denied",all(not canonical_policy_vector_current(json.dumps(expected[:i]+[v+1]+expected[i+1:])) for i,v in enumerate(expected)))
    after=q(zeros);check("actual_archived_readonly_batch_zero_authority_unchanged",before==after=="0|0|0|0|0|0|19")
    print(json.dumps(dict(actual_archived_readonly_batch=True,legacy_role_queries=old_calls,batch_role_queries=new_calls,legacy_role_ms=old_ms,batch_role_ms=new_ms,
        legacy_policy_queries=old_p_calls,batch_policy_queries=new_p_calls,legacy_policy_ms=old_p_ms,batch_policy_ms=new_p_ms,actual_customer=False,actual_role_activation=False,provider=False,production=False),sort_keys=True),flush=True)
if __name__=="__main__":
    from customer_prospective115_host_compose_ci import main
    main(runtime_test=actual)
