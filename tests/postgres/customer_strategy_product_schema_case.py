"""Disposable actual PG16 role/schema rehearsal. Never a deploy or migration service.

Uses only localhost:55443 and a newly created fixture database. No real customer,
provider, HTTP, key or owner policy data. Every strategy actor stays dormant
except the already existing bounded reader role inventory; one synthetic request
and START/round are exercised only inside the isolated fixture, then access removed.
"""
import os, json, secrets, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
import psycopg
from psycopg import sql
from deploy.smarton.roles import CANONICAL
from deploy.smarton.customer_strategy_schema_plan import (
    A13_DEFERRED, PRE_CANONICAL_CUSTOMER_ROLES, STRATEGY_ROLES,
    ZERO_PARAMETER_LOGGING, source_inventory)
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile, _combined
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13
from internal.db.a13_source_migration import migrate_a13_source, verify_a13_source
from internal.runtime.customer_strategy_request import CustomerStrategyRequest
from internal.runtime.customer_strategy_dispatch import CustomerStrategyStart, CustomerStrategyDispatch
from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository
from internal.runtime.gm_readiness_repository import GMReadinessRepository
from internal.runtime.gm_final_status_repository import GMFinalStatusRepository
from internal.runtime.a13_customer_repository import CustomerA13ProjectionReader
from internal.auth.session import PostgresSessionAuthority, VerifiedIdentity, _digest

DB="smarton_strategy_fixture"
ADMIN="smarton_ci"
ADDR={"host":"127.0.0.1","port":55443,"sslmode":"disable"}
def main():
    if os.environ.get("SMARTON_STRATEGY_PRODUCT_DISPOSABLE_ONLY")!="yes":
        raise RuntimeError("disposable fixture only")
    sources=source_inventory()
    checks=[]
    def check(name,actual,expected=True):
        if actual!=expected:raise AssertionError((name,actual,expected))
        checks.append(name)
    passwords={r:secrets.token_hex(32) for r in (CUSTOMER_ROLES|A13_DEFERRED|{"profile_writer","profile_approver"})}
    def connect(role,dbname=DB,autocommit=False):
        return psycopg.connect(**ADDR,user=role,dbname=dbname,autocommit=autocommit)
    def admin():return connect(ADMIN)
    def factory(role):return lambda:connect(role)
    initial=frozenset(CANONICAL)-{"owner_password_runtime"}|PRE_CANONICAL_CUSTOMER_ROLES|{"snapshot_owner"}
    with connect(ADMIN,"postgres",True) as c:
        check("fixture_exact_actual_pg16",c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        check("fixture_cluster_has_only_initial_databases",c.execute("SELECT datname FROM pg_database ORDER BY datname").fetchall(),[("postgres",),("template0",),("template1",)])
        check("fixture_cluster_has_only_test_admin",c.execute("SELECT rolname FROM pg_roles WHERE left(rolname::text,3)<>'pg_' ORDER BY rolname").fetchall(),[(ADMIN,)])
        check("fixture_database_absent",c.execute("SELECT count(*) FROM pg_database WHERE datname=%s",(DB,)).fetchone(),(0,))
        check("fixture_roles_absent",c.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)",(sorted(initial|A13_DEFERRED|STRATEGY_ROLES),)).fetchone(),(0,))
        for r in sorted(initial):
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD {}").format(
                sql.Identifier(r),sql.Literal(passwords.get(r))))
        c.execute(sql.SQL("CREATE DATABASE {} OWNER snapshot_owner").format(sql.Identifier(DB)))
        c.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(DB)))
        for r in sorted(PRE_CANONICAL_CUSTOMER_ROLES|{"snapshot_owner"}):
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(DB),sql.Identifier(r)))
    with connect("snapshot_owner") as c:check("canonical_018",migrate(c,expected_database=DB)["applied"][-1],"018_tenant_onboarding")
    with admin() as c:check("canonical_019",migrate_profile(c,expected_database=DB,expected_admin=ADMIN,passwords={r:passwords[r] for r in ("profile_reader","profile_writer","profile_approver")})["current"],"019_profile")
    with admin() as c:
        for r in ("profile_writer","profile_approver"):
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(r)))
            c.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(sql.Identifier(DB),sql.Identifier(r)))
    with admin() as c:check("canonical_020",migrate_ga4_customer(c,expected_database=DB,expected_admin=ADMIN,password=passwords["ga4_customer_reader"])["current"],"020_ga4_customer")
    with admin() as c:
        check("a13_precreation_absent",c.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)",(sorted(A13_DEFERRED),)).fetchone(),(0,))
        check("020_still_exact_before_any_overlay",c.execute("SELECT catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version DESC LIMIT 1").fetchone(),(_combined(c),))
    with admin() as c:check("canonical_023",migrate_a13(c,expected_database=DB,expected_admin=ADMIN,passwords={r:passwords[r] for r in A13_DEFERRED})["current"],"023_a13_preapproved_claim")
    with admin() as c:check("canonical_024",migrate_a13_source(c,expected_database=DB,expected_admin=ADMIN)["current"],"024_a13_ga4_source_lineage")
    with connect("snapshot_owner") as c:check("exact_024_before_retirement",verify_a13_source(c,expected_database=DB)["current"],"024_a13_ga4_source_lineage")
    with admin() as c:
        ledger=c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
        for r in sorted(A13_DEFERRED-CUSTOMER_ROLES):
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(r)))
            c.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(sql.Identifier(DB),sql.Identifier(r)))
        for r in sorted(STRATEGY_ROLES):
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL").format(sql.Identifier(r)))
        for r in sorted(ZERO_PARAMETER_LOGGING):
            for key in ("log_parameter_max_length","log_parameter_max_length_on_error"):
                c.execute(sql.SQL("ALTER ROLE {} SET {}=0").format(sql.Identifier(r),sql.Identifier(key)))
    for filename,pin,role,source in sources:
        print("SCHEMA_STAGE "+filename,flush=True)
        with (admin() if role=="smarton_admin" else connect("snapshot_owner")) as c:
            try:c.execute(source,prepare=False);c.commit()
            except Exception as exc:
                print("SCHEMA_STAGE_FAILURE",filename,exc.diag.message_primary,repr(exc.diag.message_detail)[:200],flush=True)
                raise
        checks.append("installed_pinned_"+filename)
    with admin() as c:
        check("24_ledger_unchanged_by_proposals",c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall(),ledger)
        dormant=sorted((STRATEGY_ROLES|A13_DEFERRED|{"profile_writer","profile_approver"})-CUSTOMER_ROLES)
        check("all_new_strategy_actors_dormant",c.execute("""SELECT rolname,rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                     rolpassword IS NULL,NOT has_database_privilege(rolname,current_database(),'CONNECT'),
                     NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                     FROM pg_authid r WHERE rolname=ANY(%s) ORDER BY rolname""",(dormant,)).fetchall(),[(r,True,True,True,True) for r in dormant])
        check("reader_inventory_exact",c.execute("SELECT rolname FROM pg_authid WHERE rolname=ANY(%s) AND has_database_privilege(rolname,current_database(),'CONNECT') ORDER BY rolname",(sorted(CUSTOMER_ROLES),)).fetchall(),[(r,) for r in sorted(CUSTOMER_ROLES)])
        check("no_provider_dispatches",c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone(),(0,))
        check("managed_transport_deny_trigger_present",c.execute("SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgenabled='O' AND tgname LIKE '%manifest_transport%'").fetchone()[0]>0)
    for role,cls,kwargs in (
        ("customer_strategy_requester",CustomerStrategyRequest,{}),
        ("a13_customer_reader",CustomerA13ProjectionReader,{}),
        ("gm_readiness_reader",GMReadinessRepository,{}),
        ("gm_final_status_reader",GMFinalStatusRepository,{}),
        ("gm_customer_draft_reader",GMCustomerDraftRepository,{"accepted_display":True}),
    ):
        check("actual_reader_ready_"+role,cls(factory(role),expected_database=DB,**kwargs).ready())
    # A closed role cannot access this prospective product, even with local
    # fixture authentication. No worker credentials or provider calls.
    for r in ("customer_strategy_starter","customer_strategy_dispatcher","customer_strategy_limit_admin","gm_display_approver","role_attempt_runtime"):
        try:
            with connect(r): pass
        except psycopg.Error:checks.append("dormant_connect_refused_"+r)
        else:raise AssertionError("non-customer role connected unexpectedly: "+r)
    # Disposable-only actor test: distinct exact logins and offline enrolled
    # principals. Open only three actor CONNECT rights in this local fixture;
    # the proposed real profile keeps them closed until separate mTLS approval.
    tenant,subject,owner,operator="strategy-fixture","synthetic-customer","synthetic-owner","synthetic-operator"
    transient=("customer_strategy_limit_admin","customer_strategy_starter","customer_strategy_dispatcher")
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.tenant VALUES(%s)",(tenant,))
        for actor,kind in ((subject,"viewer"),(owner,"customer_strategy_owner"),(operator,"customer_strategy_operator")):
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(tenant,actor,kind))
        c.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,%s,true,clock_timestamp()+interval '6 hours')",(tenant,subject))
        for role in transient:c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(DB),sql.Identifier(role)))
    with connect("snapshot_owner") as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,))
        for duty,actor in (("POLICY",owner),("START",operator)):
            c.execute("INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES(%s,%s,%s)",(duty,tenant,actor))
    authority=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database=DB)
    session=authority.issue(VerifiedIdentity(tenant,subject,True))
    digest=_digest(session);request_key=secrets.token_hex(24)
    api=CustomerStrategyRequest(factory("customer_strategy_requester"),expected_database=DB)
    start=CustomerStrategyStart(factory("customer_strategy_starter"),expected_database=DB,subject=subject)
    round_=CustomerStrategyDispatch(factory("customer_strategy_dispatcher"),expected_database=DB,tenant=tenant,subject=subject)
    check("fixture_request_without_approved_limit_denied",api.ask(digest,request_key).status,403)
    with connect("customer_strategy_limit_admin") as c:
        check("fixture_independent_limit_approved",c.execute("SELECT snapshot_v1.set_customer_strategy_limit(1,3,clock_timestamp()+interval '1 day')").fetchone(),(1,))
    check("fixture_customer_request_commits",api.ask(digest,request_key).status,202)
    check("fixture_customer_queued",api.status(digest).body,{"state":"QUEUED"})
    with admin() as c:check("fixture_click_creates_no_jobs",c.execute("SELECT count(*) FROM snapshot_v1.queue_job").fetchone(),(0,))
    check("fixture_no_window_no_start",start.start(request_key,240),"REFUSED")
    with connect("customer_strategy_limit_admin") as c:
        check("fixture_independent_window_approved",c.execute("SELECT snapshot_v1.set_customer_strategy_run_window(240,clock_timestamp()+interval '1 day')").fetchone(),(1,))
    check("fixture_bounded_start",start.start(request_key,240),"STARTED")
    check("fixture_start_replay_closed",start.start(request_key,240),"ALREADY")
    check("fixture_dispatch_round",round_.round(),("STARTED",request_key))
    with admin() as c:
        check("fixture_exact_five_mapped_jobs",c.execute("""SELECT x.stage,j.state,j.generation,j.producer IS NULL,j.draft_sha256 IS NULL
              FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job j
              ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key)
              WHERE x.tenant_id=%s AND x.subject=%s AND x.request_key=%s ORDER BY x.stage""",(tenant,subject,request_key)).fetchall(),
              [(stage,"PLANNED",0,True,True) for stage in ("A01","A02","A13","A14","GM")])
        check("fixture_no_provider_or_grants",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.role_attempt_grant)").fetchone(),(0,0,0))
    check("fixture_customer_working",api.status(digest).body,{"state":"WORKING"})
    check("fixture_no_fake_accepted_draft",GMCustomerDraftRepository(factory("gm_customer_draft_reader"),expected_database=DB,accepted_display=True).latest(digest).status,404)
    with admin() as c:
        for role in transient:c.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(sql.Identifier(DB),sql.Identifier(role)))
    for r in transient:
        try:
            with connect(r):pass
        except psycopg.Error:checks.append("fixture_transient_actor_closed_"+r)
        else:raise AssertionError("fixture actor remained open "+r)
    print(json.dumps({"passed":len(checks),"failed":0,"checks":checks,"scope":"actual local PG16 prospective schema dormant role staging and isolated five-job admission","source_count":len(sources),"real_customer":False,"provider_calls":0,"external_calls":0,"product_runtime":False,"production":False},sort_keys=True))
if __name__=="__main__":main()
