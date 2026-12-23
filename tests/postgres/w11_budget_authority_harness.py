"""Disposable PG16 W11 concurrency/ACL/evidence checks; no real provider."""
import json,sys,subprocess,os,time
from pathlib import Path
from hashlib import sha256
from datetime import date
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request,Decision,StorageError
from internal.contracts.service import Context

def main():
    pg.ROLES.update({r:"synthetic_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
      "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review",
      "budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review")})
    pg.ROLES.update(oidc_challenge_runtime="synthetic_oidc_challenge_runtime")
    pg.ROLES.update({r:"synthetic_"+r for r in ("artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor")})
    pg.ROLES.update({r:"synthetic_"+r for r in ("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name)
        checks.append(name)
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    old=subprocess.check_output(["git","show","069baf3ebc88982933f87009d41e3056d50be219:internal/db/migration_authority.py"],cwd=pg.ROOT)
    expect("historical_006_pin",sha256(old).hexdigest(),"10964fc099b940342ada6e74888391fb8991b865fd3a2e04a3277f3087e7a641")
    ns={"__file__":str(pg.ROOT/"internal/db/migration_authority.py"),"__name__":"historical_006"}
    exec(compile(old,"historical_006","exec"),ns)
    with db("snapshot_owner") as conn:
        expect("fresh_006",len(ns["migrate"](conn,expected_database=pg.DB)["applied"]),5)
        ledger=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    pg.seed()
    period=date(2026,12,1);other=date(2027,1,1)
    with db("snapshot_seed") as conn:
        pg.bind(conn,"Lale")
        conn.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES ('Lale','ads',%s,'USD',0),('Lale','ads',%s,'USD',100)",(period,other))
    # Historical 006 fixture writer had direct DML. Preserve its old hold
    # during upgrade but never reinterpret it as approved ad dispatch.
    with db("snapshot_seed") as conn:
        pg.bind(conn,"Ege")
        conn.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Ege','operating',%s,'USD',30)",(period,))
    with db("budget_fixture") as conn:
        pg.bind(conn,"Lale")
        conn.execute("UPDATE snapshot_v1.budget SET held=20 WHERE tenant_id='Lale' AND kind='ads' AND period_start=%s AND currency='USD'",(other,))
        conn.execute("INSERT INTO snapshot_v1.reservation VALUES('Lale','historical-ad','ads',%s,'USD',20)",(other,))
        conn.execute("INSERT INTO snapshot_v1.outbox(tenant_id,request_key) VALUES('Lale','historical-ad')")
    with db("snapshot_owner") as conn:
        expect("upgrade_007",migrate(conn,expected_database=pg.DB)["applied"],["007_budget_authority","008_oidc_challenge","009_artifact_receipts","010_session_digest_revoke","011_recovery_quarantine","012_role_attempt_authority","013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"])
        expect("ledger_006_preserved",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:5],ledger)
    l=Context("Lale","Okur",True,True);c=Context("Çam","Okur",True,True)
    authority=BudgetAuthority(factory("budget_runtime"),factory("budget_receipt_issuer"),factory("budget_reconciler"),expected_database=pg.DB)
    def req(key,amount,kind="operating",p=period):return Request(key,kind,p,"USD",amount)
    def bal(t="Lale",kind="operating",p=period):
        with pg.admin_connect(pg.DB) as conn:
            return conn.execute("SELECT cap,settled,held FROM snapshot_v1.budget WHERE tenant_id=%s AND kind=%s AND period_start=%s AND currency='USD'",(t,kind,p)).fetchone()
    def concurrent(fn,x,y):
        barrier=Barrier(2)
        def run(arg):barrier.wait(timeout=10);return fn(arg)
        with ThreadPoolExecutor(max_workers=2) as pool:
            return [f.result(timeout=20) for f in (pool.submit(run,x),pool.submit(run,y))]
    expect("initial_balance",bal(),(100,0,0))
    expect("zero_ad_limit",authority.reserve(l,req("zero",1,"ads"),enabled=True).reason,"limit")
    expect("positive_ad_cap_without_approval",authority.reserve(l,req("paid",1,"ads",other),enabled=True).reason,"approval_required")
    historic=req("historical-ad",20,"ads",other)
    expect("historical_ad_replay_denied",authority.reserve(l,historic,enabled=True),Decision("approval_required"))
    expect("historical_ad_mark_unknown",authority.mark_unknown(l,historic),Decision("marked","UNKNOWN_EXTERNAL"))
    expect("historical_ad_hold_preserved",bal("Lale","ads",other),(100,0,20))
    expect("historical_unknown_ad_replay_denied",authority.reserve(l,historic,enabled=True),Decision("approval_required"))
    expect("stopped",authority.reserve(l,req("stop",1),enabled=False).reason,"stopped")
    expect("untrusted_member",authority.reserve(Context("Lale","Unknown",True,True),req("no",1),enabled=True).reason,"invalid")
    a,b=req("a",70),req("b",70)
    results=concurrent(lambda r:authority.reserve(l,r,enabled=True),a,b)
    expect("concurrent_cap",sorted(x.reason for x in results),["limit","reserved"])
    winner=a if results[0].reason=="reserved" else b
    expect("single_hold",bal(),(100,0,70))
    expect("same_request_replay",authority.reserve(l,winner,enabled=True),Decision("replay","HELD"))
    expect("same_key_changed_amount",authority.reserve(l,req(winner.key,10),enabled=True).reason,"conflict")
    expect("settle_requires_receipt",authority.settle(l,winner).reason,"receipt_required")
    digest=sha256(b"synthetic-final-receipt").digest()
    expect("unverified_receipt",authority.record_verified_receipt(l,winner,digest,45,verified=False).reason,"receipt_required")
    expect("over_quote_receipt",authority.record_verified_receipt(l,winner,digest,71,verified=True).reason,"over_quote")
    expect("verified_receipt",authority.record_verified_receipt(l,winner,digest,45,verified=True).reason,"receipt_recorded")
    expect("receipt_replay",authority.record_verified_receipt(l,winner,digest,45,verified=True).reason,"replay")
    expect("receipt_conflict",authority.record_verified_receipt(l,winner,digest,44,verified=True).reason,"receipt_conflict")
    settled=concurrent(lambda r:authority.settle(l,r),winner,winner)
    expect("concurrent_settle_once",sorted(d.reason for d in settled),["replay","settled"])
    expect("settled_balance",bal(),(100,45,0))
    expect("settled_request_replay",authority.reserve(l,winner,enabled=True),Decision("replay","SETTLED"))
    ambiguous=req("ambiguous",25)
    expect("reserve_unknown_candidate",authority.reserve(l,ambiguous,enabled=True).reason,"reserved")
    expect("duplicate_receipt_cannot_move_hold",authority.record_verified_receipt(l,ambiguous,digest,5,verified=True).reason,"receipt_conflict")
    expect("unknown_marks",authority.mark_unknown(l,ambiguous),Decision("marked","UNKNOWN_EXTERNAL"))
    expect("unknown_replay",authority.mark_unknown(l,ambiguous).reason,"replay")
    expect("unknown_hold_no_receipt",authority.record_verified_receipt(l,ambiguous,sha256(b"new").digest(),5,verified=True).reason,"unknown_blocked")
    expect("unknown_hold_no_settle",authority.settle(l,ambiguous).reason,"unknown_blocked")
    expect("unknown_hold_retained",bal(),(100,45,25))
    expect("unknown_no_top_up",authority.reserve(l,req("too-much",31),enabled=True).reason,"limit")
    expect("cross_tenant_same_key",authority.reserve(c,winner,enabled=True).reason,"reserved")
    expect("cross_tenant_balance",bal("Çam"),(100,0,70))
    with db("budget_audit_review") as conn:
        pg.bind(conn,"Lale")
        decisions=conn.execute("SELECT decision FROM snapshot_v1.budget_audit").fetchall()
        expect("durable_audit_reserve_unknown_settle",all((x,) in decisions for x in ("reserved","marked","settled","unknown_blocked","limit","receipt_conflict")),True)
        expect("audit_rls_cross_tenant",conn.execute("SELECT count(*) FROM snapshot_v1.budget_audit WHERE tenant_id='Çam'").fetchone()[0],0)
        expect("receipt_only_digest",conn.execute("SELECT receipt_digest,actual FROM snapshot_v1.budget_receipt").fetchall(),[(digest,45)])
    def denied(name,role,stmt):
        with db(role) as conn:
            pg.bind(conn,"Lale")
            try:conn.execute(stmt)
            except Exception as e:
                expect(name,e.sqlstate,"42501");conn.rollback()
            else:raise AssertionError(name)
    denied("legacy_fixture_cannot_write","budget_fixture","UPDATE snapshot_v1.budget SET held=0")
    denied("runtime_cannot_write_budget","budget_runtime","UPDATE snapshot_v1.budget SET held=0")
    denied("issuer_cannot_mutate_receipt","budget_receipt_issuer","DELETE FROM snapshot_v1.budget_receipt")
    denied("audit_cannot_erase","budget_audit_review","DELETE FROM snapshot_v1.budget_audit")
    denied("reconciler_cannot_change_cap","budget_reconciler","UPDATE snapshot_v1.budget SET cap=1000")
    with db("budget_runtime") as conn:
        pg.bind(conn,"Lale");conn.execute("SELECT set_config('smarton.budget_subject','Okur',true)")
        expect("runtime_cannot_settle",conn.execute("SELECT * FROM snapshot_v1.budget_apply(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",("Lale","Okur",ambiguous.key,ambiguous.kind,period,"USD",25,"settle",False,None,None)).fetchone(),("invalid",None))
        expect("direct_scope_mismatch",conn.execute("SELECT * FROM snapshot_v1.budget_apply(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",("Çam","Okur","cross","operating",period,"USD",1,"reserve",True,None,None)).fetchone(),("invalid",None))
    # Observe a real lock wait rather than relying on a guessed delay. Revoke
    # the member while the reservation is waiting; the second authority check
    # must deny before any hold is written.
    e=Context("Ege","Okur",True,True)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with db("snapshot_owner") as blocker:
            pg.bind(blocker,"Ege")
            blocker.execute("SELECT * FROM snapshot_v1.budget WHERE tenant_id='Ege' AND kind='operating' AND period_start=%s FOR UPDATE",(period,))
            pending=pool.submit(authority.reserve,e,req("wait-revoked",10),enabled=True)
            deadline=time.monotonic()+2
            waiting=False
            with pg.admin_connect(pg.DB) as admin:
                while time.monotonic()<deadline:
                    waiting=admin.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='budget_runtime' AND wait_event_type='Lock' AND query LIKE '%budget_apply%')").fetchone()[0]
                    if waiting:break
                    if pending.done():break
                    time.sleep(0.025)
            expect("actual_budget_lock_wait",waiting,True)
            with db("snapshot_revoke") as conn:
                pg.bind(conn,"Ege")
                expect("member_revoked_during_wait",conn.execute("UPDATE snapshot_v1.membership SET active=false WHERE subject='Okur'").rowcount,1)
        expect("revoked_waiting_member_denied",pending.result(timeout=10),Decision("invalid"))
    expect("revoked_waiting_member_no_hold",bal("Ege"),(30,0,0))
    # Mandatory audit row is in same transaction; injecting an audit failure
    # must roll back reservation and hold, not merely fail response.
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("CREATE FUNCTION public.w11_audit_abort() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END; $$")
        conn.execute("CREATE TRIGGER w11_audit_abort BEFORE INSERT ON snapshot_v1.budget_audit FOR EACH ROW EXECUTE FUNCTION public.w11_audit_abort()")
    try:
        try:authority.reserve(l,req("audit-failed",5),enabled=True)
        except StorageError:checks.append("audit_failure_denies")
        else:raise AssertionError("audit_failure_denies")
        expect("audit_failure_rolls_back",bal(),(100,45,25))
    finally:
        with pg.admin_connect(pg.DB) as conn:
            conn.execute("DROP TRIGGER w11_audit_abort ON snapshot_v1.budget_audit")
            conn.execute("DROP FUNCTION public.w11_audit_abort()")
    with db("snapshot_owner") as conn:
        expect("idempotent_007",migrate(conn,expected_database=pg.DB)["applied"],[])
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"checks":checks,"failed":[]}))
if __name__=="__main__":main()
