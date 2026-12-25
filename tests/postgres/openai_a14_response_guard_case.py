"""Disposable A14 response schema pre-wire default-off checks; no fabricated witness."""
import os
import w07_service_harness as pg
OBS='snapshot_v1.broker_observe_openai_a14_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)'
CONF='snapshot_v1.confirm_managed_a14_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
def verify_dormant(admin,check):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A14_RESPONSE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    with admin() as c:
        check('stage_A14_response_exact_composed_prereqs',c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.managed_a02_response_prereqs(),snapshot_v1.managed_a13_response_prereqs(),snapshot_v1.managed_a14_response_prereqs()").fetchone(),(True,)*4)
        check('stage_A14_response_default_callbacks_ungranted',c.execute("SELECT has_function_privilege('role_attempt_runtime',%s,'EXECUTE'),has_function_privilege('production_usage_reviewer',%s,'EXECUTE')",(OBS,CONF)).fetchone(),(False,False))
        check('stage_A14_response_default_tables_no_direct_access',c.execute("""SELECT count(*) FROM pg_class c CROSS JOIN (VALUES('role_attempt_runtime'),('production_usage_reviewer'),('customer_strategy_a14_stage_transport_broker')) roles(r) WHERE c.oid IN ('snapshot_v1.manifest_stage_a14_response_observed'::regclass,'snapshot_v1.manifest_stage_a14_response_reviewed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND NOT(has_any_column_privilege(roles.r,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(roles.r,c.oid,'DELETE,TRUNCATE,TRIGGER'))""").fetchone()[0],6)
        check('stage_A14_response_default_no_witness',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_stage_a14_response_observed),(SELECT count(*) FROM snapshot_v1.manifest_stage_a14_response_reviewed)").fetchone(),(0,0))
