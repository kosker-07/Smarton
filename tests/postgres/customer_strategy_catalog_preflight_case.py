"""Disposable fixture test of the static local-admin catalog predicate.
Run only AFTER the separate actual fresh strategy-schema rehearsal.
No product startup, live role enrollment, provider request or customer data.
"""
import os,json
from pathlib import Path
from hashlib import sha256
import psycopg
ROOT=Path(__file__).resolve().parents[2]
SQL=ROOT/"deploy/smarton/customer_strategy_catalog_preflight.sql"
DB="smarton_strategy_fixture"
def main():
    if os.environ.get("SMARTON_STRATEGY_PRODUCT_DISPOSABLE_ONLY")!="yes":
        raise AssertionError("disposable only")
    query=SQL.read_text()
    checks=[]
    def connect():return psycopg.connect(host="127.0.0.1",port=55443,user="smarton_ci",dbname=DB,sslmode="disable")
    def check(name,value,want=True):
        if value!=want:raise AssertionError((name,value,want))
        checks.append(name)
    with connect() as c:
        c.execute("SET LOCAL search_path=pg_catalog")
        check("actual_fixture_identity",c.execute("SELECT current_database(),current_user,session_user,current_setting('server_version_num')::int/10000").fetchone(),(DB,"smarton_ci","smarton_ci",16))
        check("actual_fixture_only_tenant",c.execute("SELECT tenant_id FROM snapshot_v1.tenant").fetchall(),[("strategy-fixture",)])
        check("actual_fixture_five_jobs",c.execute("SELECT count(*) FROM snapshot_v1.queue_job").fetchone(),(5,))
        check("actual_fixture_no_provider_dispatch",c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone(),(0,))
        check("catalog_match_exact",c.execute(query,prepare=False).fetchone(),(True,))
    mutations=(
        ("dormant_connect","GRANT CONNECT ON DATABASE smarton_strategy_fixture TO customer_strategy_starter"),
        ("dormant_password","ALTER ROLE customer_strategy_dispatcher PASSWORD 'synthetic-do-not-use-fixture-only'"),
        ("reader_connect_revoked","REVOKE CONNECT ON DATABASE smarton_strategy_fixture FROM customer_strategy_requester"),
        ("role_membership","GRANT queue_runtime TO customer_strategy_requester"),
        ("raw_table_read","GRANT SELECT ON snapshot_v1.customer_strategy_request TO customer_strategy_requester"),
        ("raw_public_column","GRANT SELECT(request_key) ON snapshot_v1.customer_strategy_request TO PUBLIC"),
        ("rls_force_removed","ALTER TABLE snapshot_v1.customer_strategy_run_job NO FORCE ROW LEVEL SECURITY"),
        ("old_draft_endpoint","GRANT EXECUTE ON FUNCTION snapshot_v1.read_gm_customer_draft(bytea) TO gm_customer_draft_reader"),
        ("foreign_reader_endpoint","GRANT EXECUTE ON FUNCTION snapshot_v1.read_gm_evidence_readiness(bytea) TO customer_strategy_requester"),
        ("schema_create","GRANT CREATE ON SCHEMA snapshot_v1 TO customer_strategy_requester"),
        ("function_security_drift","ALTER FUNCTION snapshot_v1.request_customer_strategy(bytea,text) SECURITY INVOKER"),
        ("deny_trigger_disabled","ALTER TABLE snapshot_v1.production_dispatch DISABLE TRIGGER manifest_a02_dispatch_stopped"),
        ("old_ledger_source_pin","UPDATE snapshot_v1.schema_migrations SET sha256=repeat('a',64) WHERE version='024_a13_ga4_source_lineage'"),
    )
    for name,statement in mutations:
        with connect() as c:
            c.execute("SET LOCAL search_path=pg_catalog")
            c.execute(statement,prepare=False)
            check("catalog_rejects_"+name,c.execute(query,prepare=False).fetchone(),(False,))
            c.rollback()
        with connect() as c:
            c.execute("SET LOCAL search_path=pg_catalog")
            check("catalog_rollback_restores_"+name,c.execute(query,prepare=False).fetchone(),(True,))
    print(json.dumps({"passed":len(checks),"failed":0,"checks":checks,"fixture_actual_pg16":True,"provider_calls":0,"external_calls":0,"product_startup":False,"production":False,"catalog_source_sha256":sha256(SQL.read_bytes()).hexdigest()},sort_keys=True))
if __name__=="__main__":main()
