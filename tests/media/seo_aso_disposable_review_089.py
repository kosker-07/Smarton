"""Exact throwaway PostgreSQL 16/TLS role source-gate review only."""
import json,os,secrets,sys
from pathlib import Path
from psycopg import sql
import psycopg
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'postgres'))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import w07_service_harness as pg
from seo_aso_source_pg_checks import run_checks,ROLES
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13,ROLES as A13_ROLES
from internal.db.a13_source_migration import migrate_a13_source
def main():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.environ.get("SMARTON_SEO_ASO_DISPOSABLE_ONLY"))!=("127.0.0.1","55432","smarton_ci","cr18_disposable_test_only","yes"):
        raise AssertionError("fixture_only")
    ca=Path(os.environ["SMARTON_SEO_ASO_TEST_CA"]).resolve()
    if not ca.is_file():raise AssertionError("fixture_ca")
    pg.DB="smarton_seo_aso_review_fixture"
    sys.path.insert(0,str(pg.ROOT/"deploy/smarton"))
    from roles import CANONICAL
    pg.ROLES.update({r:"fixture_seo_aso_"+secrets.token_hex(24) for r in CANONICAL})
    pg.ROLES.update({r:"fixture_seo_aso_"+secrets.token_hex(24) for r in ROLES})
    pg.ensure_roles_and_database()
    def tls(role):return psycopg.connect(host="127.0.0.1",port=55432,dbname=pg.DB,user=role,password=pg.ADMIN_PASSWORD if role==pg.ADMIN_USER else pg.ROLES[role],sslmode="verify-full",sslrootcert=str(ca),connect_timeout=5)
    def admin():return tls(pg.ADMIN_USER)
    checks=[]
    def expect(name,value,target):
        if value!=target:raise AssertionError(name)
        checks.append(name)
    with admin() as c:
        expect("actual_pg16",c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        expect("admin_verified_tls",c.execute("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone(),(True,))
    with tls("snapshot_owner") as c:expect("canonical018",migrate(c,expected_database=pg.DB)["applied"][-1],"018_tenant_onboarding")
    with admin() as c:expect("canonical019",migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords={r:"fixture_"+secrets.token_hex(24) for r in ("profile_reader","profile_writer","profile_approver")})["current"],"019_profile")
    with admin() as c:expect("canonical020",migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password="fixture_"+secrets.token_hex(24))["current"],"020_ga4_customer")
    with admin() as c:c.execute(sql.SQL("REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC").format(sql.Identifier(pg.DB)))
    with admin() as c:migrate_a13(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords={r:"fixture_"+secrets.token_hex(24) for r in A13_ROLES})
    with admin() as c:expect("canonical024",migrate_a13_source(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)["current"],"024_a13_ga4_source_lineage")
    with admin() as c:
        c.execute(sql.SQL("REVOKE CONNECT,CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC").format(sql.Identifier(pg.DB)))
        for r in ("snapshot_owner",*ROLES):
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(pg.DB),sql.Identifier(r)))
        for r in ROLES:
            expect("least_role_"+r,c.execute("""SELECT NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolinherit AND NOT rolreplication AND rolcanlogin AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=pg_roles.oid),has_database_privilege(rolname,current_database(),'CONNECT'),has_database_privilege(rolname,current_database(),'CREATE'),has_database_privilege(rolname,current_database(),'TEMP') FROM pg_roles WHERE rolname=%s""",(r,)).fetchone(),(True,True,False,False))
        ledger=c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
        c.execute((pg.ROOT/"internal/db/seo_aso_durable_source.proposal.sql").read_text(),prepare=False)
    run_checks(admin,tls,expect,ca=ca)
    with admin() as c:
        expect("wrapper_canonical_ledger_unchanged",c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall(),ledger)
        expect("no_gpt_dispatch",c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone(),(0,))
    if len(checks)!=104:raise AssertionError("reviewed_source_count")
    if os.environ.get("SMARTON_SEO_ASO_GRANT_BINDING_ONLY")!="yes":raise AssertionError("fixture_grant_only")
    with admin() as c:
        c.execute((pg.ROOT/"internal/db/seo_aso_review_grant_binding.proposal.sql").read_text(),prepare=False)
    from seo_aso_review_grant_binding_pg_checks import run_review_grant_binding_checks
    run_review_grant_binding_checks(admin,tls,expect,ca=ca,ledger=ledger)
    from seo_aso_source_race_pg_checks import run_race_checks
    run_race_checks(admin,tls,expect,ca=ca,ledger=ledger)
    print(json.dumps({"actualPg16":True,"actualVerifiedTls":True,"passed":len(checks),"failed":0,"checks":checks,"externalProviderCalls":0,"canonicalAdopted":False,"roleActivation":False}))
if __name__=="__main__":main()
