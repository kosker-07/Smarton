"""Actual disposable PG canonical 012->013 read-only authority proof."""
from dataclasses import replace
from datetime import date
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json,os,subprocess,sys,time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.budget.report import BudgetReportRepository,ReportScope,BudgetReadUnavailable,project
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request
from internal.contracts.service import Context
from internal.recovery.quarantine import RecoveryQuarantine

def main():
    pg.ROLES.update({r:"fixture_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
      "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review","budget_runtime",
      "budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime","artifact_writer","artifact_evidence_writer",
      "artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor",
      "role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review",
      "budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(n,a,b):
        if a!=b:raise AssertionError(n)
        checks.append(n)
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    source=subprocess.check_output(["git","show","e01aba0551f28c00955a31f29c61e13195033845:internal/db/migration_authority.py"],cwd=pg.ROOT)
    expect("historical_012_source_pin",sha256(source).hexdigest(),"0f8137b43d8e8a5d1ca9d1f091ac285bdbbc214576f784dfc41ff6525324155e")
    ns={"__file__":str(pg.ROOT/"internal/db/migration_authority.py"),"__name__":"historical_012"}
    exec(compile(source,"historical_012","exec"),ns)
    with db("snapshot_owner") as conn:
        expect("fresh_012",len(ns["migrate"](conn,expected_database=pg.DB)["applied"]),11)
        ledger=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    pg.seed()
    period=date(2026,12,1)
    budget=BudgetAuthority(factory("budget_runtime"),factory("budget_receipt_issuer"),factory("budget_reconciler"),expected_database=pg.DB)
    ctx=Context("Lale","Okur",True,True)
    for key,n in (("ordinary",10),("unknown",7),("settle",5)):
        expect("hold_"+key,budget.reserve(ctx,Request(key,"operating",period,"USD",n),enabled=True).reason,"reserved")
    expect("actual_unknown",budget.mark_unknown(ctx,Request("unknown","operating",period,"USD",7)).reason,"marked")
    settled=Request("settle","operating",period,"USD",5)
    expect("receipt",budget.record_verified_receipt(ctx,settled,sha256(b"fixture receipt").digest(),3,verified=True).reason,"receipt_recorded")
    expect("settled",budget.settle(ctx,settled).reason,"settled")
    with db("snapshot_seed") as conn:
        pg.bind(conn,"Lale")
        for kind,currency,cap in (("ads","USD",0),("operating","EUR",20),("operating","TRY",2**53)):
            conn.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Lale',%s,%s,%s,%s)",(kind,period,currency,cap))
    with db("snapshot_owner") as conn:
        expect("upgrade_only_013",migrate(conn,expected_database=pg.DB)["applied"],["013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"])
        expect("ledger_012_preserved",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:len(ledger)],ledger)
    def grant(s,ttl=60):
        with db("budget_read_fixture_seed") as conn:
            pg.bind(conn,s.tenant)
            conn.execute("""INSERT INTO snapshot_v1.budget_read_grant
                (tenant_id,subject,grant_id,generation,kind,period_start,currency,expires_at,fixture_only)
                VALUES(%s,%s,%s,%s,%s,%s,%s,clock_timestamp()+%s*interval '1 second',true)""",
                (s.tenant,s.subject,s.grant_id,s.generation,s.kind,s.period,s.currency,ttl))
    def repo(s,enabled=True):
        return BudgetReportRepository(factory("budget_report_reader"),s,expected_database=pg.DB,fixture_mode=enabled)
    scope=ReportScope("Lale","Okur","scope-1",1,"operating",period,"USD")
    grant(scope)
    expected=project(scope,(100,17,3,7,1,80))
    expect("real_ledger_conservation_and_unknown_subset",repo(scope).read(scope),expected)
    expect("disabled_no_live_permission",repo(scope,False).read(scope),None)
    for label,s in (("wrong_grant",replace(scope,grant_id="wrong")),("wrong_generation",replace(scope,generation=2)),
                    ("wrong_currency",replace(scope,currency="EUR")),("wrong_kind",replace(scope,kind="ads")),
                    ("wrong_month",replace(scope,period=date(2027,1,1))),("cross_tenant",replace(scope,tenant="Çam"))):
        expect(label,repo(s).read(s),None)
    with db("budget_report_reader") as conn:
        pg.bind(conn,"Lale")
        conn.execute("SELECT set_config('smarton.budget_read_subject','Okur',true)")
        expect("direct_cross_tenant",conn.execute("SELECT * FROM snapshot_v1.budget_report('Çam','Okur','scope-1',1,'operating',%s,'USD')",(period,)).fetchall(),[])
    zero=replace(scope,grant_id="zero",kind="ads");grant(zero)
    expect("configured_zero_not_unknown",repo(zero).read(zero),project(zero,(0,0,0,0,0,0)))
    eur=replace(scope,grant_id="eur",currency="EUR");grant(eur)
    expect("exact_eur_minor_units",repo(eur).read(eur),project(eur,(20,0,0,0,0,20)))
    huge=replace(scope,grant_id="overflow",currency="TRY");grant(huge)
    expect("unsafe_js_numeric_denied",repo(huge).read(huge),None)
    def deny_sql(role,sql):
        with db(role) as conn:
            pg.bind(conn,"Lale")
            try:conn.execute(sql)
            except Exception as e:expect(role+"_"+sql.split()[0],e.sqlstate,"42501");conn.rollback()
            else:raise AssertionError("unexpected privilege")
    deny_sql("budget_report_reader","SELECT * FROM snapshot_v1.reservation")
    deny_sql("budget_report_reader","UPDATE snapshot_v1.budget SET held=0")
    deny_sql("budget_report_reader","SELECT * FROM snapshot_v1.budget_read_grant")
    deny_sql("budget_read_fixture_seed","UPDATE snapshot_v1.budget_read_grant SET active=true")
    def wait_for_reader(future):
        deadline=time.monotonic()+2
        with pg.admin_connect(pg.DB) as conn:
            while time.monotonic()<deadline:
                waiting=conn.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='budget_report_reader' AND wait_event_type='Lock')").fetchone()[0]
                if waiting:return True
                if future.done():return False
                time.sleep(.025)
        return False
    revoked=replace(scope,grant_id="revoked");grant(revoked)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with db("budget_read_revoker") as blocker:
            pg.bind(blocker,"Lale")
            expect("revoke_lock",blocker.execute("UPDATE snapshot_v1.budget_read_grant SET active=false WHERE grant_id='revoked'").rowcount,1)
            future=pool.submit(repo(revoked).read,revoked)
            expect("real_revoke_lock_wait",wait_for_reader(future),True)
        expect("revoked_during_read",future.result(timeout=8),None)
    expires=replace(scope,grant_id="expiry");grant(expires,ttl=2)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB,autocommit=False) as blocker:
            blocker.execute("SELECT 1 FROM snapshot_v1.budget WHERE tenant_id='Lale' AND kind='operating' AND currency='USD' FOR UPDATE")
            future=pool.submit(repo(expires).read,expires)
            expect("real_budget_lock_wait",wait_for_reader(future),True)
            time.sleep(2.1)
        expect("expiry_while_waiting_budget_lock",future.result(timeout=8),None)
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id='Lale' AND subject='Okur'")
    expect("membership_revoked",repo(scope).read(scope),None)
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id='Lale' AND subject='Okur'")
    expect("fixture_membership_restored",repo(scope).read(scope),expected)
    expect("quarantine",RecoveryQuarantine(factory("recovery_operator"),expected_database=pg.DB).quarantine(),True)
    expect("quarantine_blocks_read",repo(scope).read(scope),None)
    with db("snapshot_owner") as conn:
        expect("idempotent_013",migrate(conn,expected_database=pg.DB)["applied"],[])
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"checks":checks,"failed":[]}))
if __name__=="__main__":main()
