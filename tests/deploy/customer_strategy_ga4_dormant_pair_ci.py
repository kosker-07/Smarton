"""Actual fresh prospective 024+52+split+GA4 SQL with dormant GA4 roles.

Reuse exact reviewed same-catalog reader/key/START fixture (unmodified).
All Google/consent/provider roles remain ungranted, all inputs fictional.
No live installer or production adoption.
"""
from hashlib import sha256,sha1
import json,os,sys
from pathlib import Path
from psycopg import sql
import customer_strategy_reader_key_start_ci as base
ROOT=Path(__file__).resolve().parents[2]
PINS=(
    ("ga4_core_collector_preflight_v1","82eb785a7d639154f416b6d1f54c3313889ba022042db1e789d8986d78a030e5"),
    ("ga4_core_consent_operator_v1","e1397ed7abf181b666ec6c1177d7c5cf7aa552e2a54ec2a5583389133a03a49e"),
    ("ga4_core_execution_v1","3598f5d2da7943981e8e65253ae7e1392f06c86ae27d4dafd87c61129b19bb4e"),
)
ROLES=sorted(("ga4_core_preflight_reader","ga4_core_consent_reviewer","ga4_core_consent_operator",
              "ga4_core_execution_source","ga4_core_execution_audit","ga4_observation_writer"))
CHECKS=[]
def check(name,actual,expected=True):
    if name in CHECKS or actual!=expected:raise AssertionError(name)
    CHECKS.append(name)

_raw_base=(ROOT/"tests/deploy/customer_strategy_reader_key_start_ci.py").read_bytes()
if sha1(b"blob "+str(len(_raw_base)).encode()+b"\0"+_raw_base).hexdigest()!="db7c13e45b3c47fa39d4d807feecfce4e33318c8":
    raise RuntimeError("exact reader/key/START fixture source required")
original_install=base.install
def install():
    passwords,connect,admin,setup_count=original_install()
    with admin() as c:
        history=c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
        check("actual_fresh_024_catalog_before_GA4",len(history)==23 and history[-1][0]=="024_a13_ga4_source_lineage")
        check("prospective_GA4_roles_initially_only_dormant_writer",c.execute("""
          SELECT rolname,rolpassword IS NULL,NOT has_database_privilege(r.oid,'smarton','CONNECT')
          FROM pg_authid r WHERE rolname=ANY(%s) ORDER BY rolname""",(ROLES,)).fetchall(),[("ga4_observation_writer",True,True)])
        for role in ROLES:
            if role=="ga4_observation_writer":continue
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL").format(sql.Identifier(role)))
        deny_before=c.execute("""SELECT tgname,tgenabled,encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
          FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid WHERE NOT tgisinternal AND tgname LIKE '%manifest_transport%' ORDER BY tgname""").fetchall()
        check("managed_transport_deny_present_before_GA4",bool(deny_before))
    for filename,pin in PINS:
        raw=(ROOT/"internal/db"/(filename+".proposal.sql")).read_bytes()
        check("exact_source_"+filename,sha256(raw).hexdigest(),pin)
        with admin() as c:c.execute(raw.decode("utf-8"),prepare=False);c.commit()
        check("installed_"+filename,True)
    guard_raw=(ROOT/"deploy/smarton/customer_strategy_ga4_dormant_catalog_review.sql").read_bytes()
    check("exact_dormant_GA4_guard_pin",sha256(guard_raw).hexdigest(),"f46cdc72f64273799fa387731be79bb9f302e963ac47bcfbb3a59a252c43ee06")
    guard=guard_raw.decode("utf-8")
    with admin() as c:
        check("actual_combined_GA4_dormant_catalog",c.execute(guard).fetchone(),(True,))
        check("canonical_024_ledger_unchanged_on_actual_combination",c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall(),history)
        check("managed_transport_deny_exact_unchanged",c.execute("""SELECT tgname,tgenabled,encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
          FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid WHERE NOT tgisinternal AND tgname LIKE '%manifest_transport%' ORDER BY tgname""").fetchall(),deny_before)
        check("actual_six_GA4_roles_dormant_exact",c.execute("""SELECT rolname,rolpassword IS NULL,NOT has_database_privilege(r.oid,'smarton','CONNECT'),
          NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
          FROM pg_authid r WHERE rolname=ANY(%s) ORDER BY rolname""",(ROLES,)).fetchall(),[(r,True,True,True) for r in ROLES])
        check("actual_19_reader_CONNECT_unchanged",c.execute("SELECT count(*) FROM pg_roles r WHERE rolname=ANY(%s) AND has_database_privilege(r.oid,'smarton','CONNECT')",(sorted(base.CUSTOMER_ROLES),)).fetchone(),(19,))
        check("empty_GA4_and_no_provider_dispatch",c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.ga4_core_preflight_review),
          (SELECT count(*) FROM snapshot_v1.ga4_core_consent_challenge),(SELECT count(*) FROM snapshot_v1.ga4_core_execution_run),
          (SELECT count(*) FROM snapshot_v1.ga4_live_observation),(SELECT count(*) FROM snapshot_v1.production_dispatch),
          (SELECT count(*) FROM snapshot_v1.role_attempt_grant)""").fetchone(),(0,0,0,0,0,0))
    mutations=(
      ("GA4_CONNECT","GRANT CONNECT ON DATABASE smarton TO ga4_core_consent_operator"),
      ("GA4_password","ALTER ROLE ga4_core_execution_source PASSWORD 'fictional-drift-only'"),
      ("GA4_legacy_append","GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_append_proven(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint,bytea,bigint,bytea,bytea,bigint) TO ga4_observation_writer"),
      ("GA4_forced_RLS","ALTER TABLE snapshot_v1.ga4_core_execution_audit NO FORCE ROW LEVEL SECURITY"),
      ("GA4_proconfig","ALTER FUNCTION snapshot_v1.ga4_core_execution_peer() RESET ALL"),
      ("GA4_other_table","GRANT SELECT ON snapshot_v1.customer_api_vault TO ga4_core_execution_source"),
    )
    for name,statement in mutations:
        with admin() as c:
            c.execute(statement)
            check("actual_combined_drift_denied_"+name,c.execute(guard).fetchone(),(False,))
            c.rollback()
    with admin() as c:check("actual_combined_drift_rollback_exact",c.execute(guard).fetchone(),(True,))
    for role in ROLES:
        try:
            with connect(role):pass
        except Exception:check("actual_dormant_connect_denied_"+role,True)
        else:raise AssertionError("actual dormant GA4 connection unexpectedly admitted")
    print(json.dumps({"combinedGA4DormantCatalog":True,"checks":CHECKS,"passed":len(CHECKS),"failed":0,
        "actualPG16":True,"GA4NetworkRolesActivated":0,"actualCustomer":False,"externalProviderCalls":0,
        "production":False},sort_keys=True),flush=True)
    return passwords,connect,admin,setup_count+len(CHECKS)

if __name__=="__main__":
    if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("SMARTON_STRATEGY_GA4_DORMANT_PAIR_DISPOSABLE_ONLY")!="yes":
        raise RuntimeError("disposable exact choice only")
    base.install=install
    base.main()
