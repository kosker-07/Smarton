"""Actual immutable current115 no-network root read-only catalogue witness.
No live product or role activation. Same exact SQL as continued host.
"""
import json,re,subprocess
from tests.deploy.current115_product_test_continued_host import catalogue_query,need
def actual(root,project,db,sql,dc,creds,profile,check):
    need(re.fullmatch(r"[a-f0-9]{64}",db) is not None and profile.core.ADMIN=="smarton_admin")
    def q(text):
        result=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtqw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U","smarton_admin","-c","BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; "+text+"; ROLLBACK"],capture_output=True,timeout=10)
        need(result.returncode==0 and len(result.stdout)<=256);return result.stdout.decode("ascii").strip()
    zeros="SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_request)::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_session)::text||'|'||(SELECT count(*) FROM snapshot_v1.role_attempt)::text||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)::text||'|'||(SELECT count(*) FROM snapshot_v1.production_usage_receipt)::text||'|'||(SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL)::text"
    before=q(zeros);a=q(catalogue_query());b=q(catalogue_query());after=q(zeros)
    check("actual_continued_archived_catalogue_fingerprint_stable",re.fullmatch(r"[a-f0-9]{64}",a) is not None and a==b)
    check("actual_continued_archived_catalogue_zero_authority",before==after=="0|0|0|0|0|19")
    print(json.dumps({"actual_continued_archived_catalogue_sha":a,"no_role_activation":True,"production":False},sort_keys=True),flush=True)
if __name__=="__main__":
    from customer_prospective115_host_compose_ci import main
    main(runtime_test=actual)
