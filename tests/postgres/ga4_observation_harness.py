"""Actual disposable PG scoped receipt and A13 projection; no provider call."""
from dataclasses import replace
from datetime import datetime, timezone,timedelta
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json,os,sys,time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.contracts.service import Context,Submission
from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,GA4StrategyReader,_request
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.postgres import PostgresReadBroker
from internal.db.migration_authority import migrate,_PLAN
from unittest.mock import patch
from internal.recovery.quarantine import RecoveryQuarantine
from internal.queue.postgres import PostgresQueue

def main():
    pg.ROLES.update({r:"fixture_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
       "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review","budget_runtime",
       "budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime","artifact_writer","artifact_evidence_writer",
       "artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor","role_attempt_runtime",
       "role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed",
       "budget_read_revoker","ga4_observation_writer","ga4_binding_approver","ga4_strategy_reader")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name)
        checks.append(name)
    with patch("internal.db.migration_authority._PLAN",tuple(item for item in _PLAN if item[0][:3]<="014")), db("snapshot_owner") as conn:
        expect("canonical_014",len(migrate(conn,expected_database=pg.DB)["applied"]),13)
        prior_ledger=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    initial_014_ledger=prior_ledger
    pg.seed()
    for version in ("015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"):
        with patch("internal.db.migration_authority._PLAN",tuple(item for item in _PLAN if item[0]<=version)), db("snapshot_owner") as conn:
            expect("upgrade_only_"+version[:3],migrate(conn,expected_database=pg.DB)["applied"],[version])
            ledger=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
            expect("previous_ledger_preserved_"+version[:3],ledger[:-1],prior_ledger)
            expect("canonical_014_ledger_preserved_"+version[:3],ledger[:len(initial_014_ledger)],initial_014_ledger)
            prior_ledger=ledger
    with db("snapshot_owner") as conn:
        expect("canonical_018_idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    def bind(c,t="Lale"):
        pg.bind(c,t);c.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
    def grant(t,generation=1,ttl=3600):
        with db("connector_seed") as conn:
            bind(conn,t)
            conn.execute("""INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at)
               VALUES(%s,'Okur','ga4_firebase','acct','property:read:sessions',%s,floor(extract(epoch FROM clock_timestamp()))+%s)""",(t,generation,ttl))
    def binding(g,bg=1,ttl=3600):
        b=Binding(MarketingBinding("Lale",GOOGLE,"acct","111","com.fixture.app",None,"222","333","Android","1:111:android:af1200","UTC","EUR",bg,g),"Okur","fixture")
        with db("ga4_binding_approver") as conn:
            bind(conn)
            conn.execute("""INSERT INTO snapshot_v1.ga4_live_binding
             (tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at)
             VALUES('Lale','Okur','acct',%s,%s,'222','333','Android','UTC',%s,clock_timestamp()+%s*interval '1 second')""",(g,bg,b.inventory.fingerprint,ttl))
        return b
    def observation(b,marker):
        now=int(time.time());d=(datetime.fromtimestamp(now,timezone.utc).date()-timedelta(days=1)).isoformat()
        return Observation(b.inventory.fingerprint,b.inventory.grant_generation,sha256(_request(b,d)).digest(),sha256(marker.encode()).digest(),d,now,7)
    grant("Lale");b=binding(1)
    ctx=Context("Lale","Okur",True,True)
    broker=PostgresReadBroker(factory("connector_reader"),factory("connector_audit"),expected_database=pg.DB)
    writer=PostgresObservationWriter(factory("ga4_observation_writer"),expected_database=pg.DB)
    def current():return broker._grant(ctx,"Lale","Okur",GOOGLE,"acct")
    g=current();obs=observation(b,"initial")
    expect("approved_source_preflight",writer.authorize(ctx,b,g),True)
    expect("non_mfa_source_denied",writer.authorize(Context("Lale","Okur",False,True),b,g),False)
    expect("non_mfa_receipt_denied",writer(Context("Lale","Okur",False,True),b,g,obs),False)
    expect("wrong_source_preflight",writer.authorize(ctx,replace(b,inventory=replace(b.inventory,property_id="999")),g),False)
    receipt=writer(ctx,b,g,obs)
    expect("authorized_receipt_commit",type(receipt) is bytes and len(receipt)==32,True)
    expect("duplicate_receipt_denied",writer(ctx,b,g,obs),False)
    expect("wrong_tenant_denied",writer(Context("Çam","Okur",True,False),b,g,obs),False)
    expect("wrong_dispatch_hash_denied",writer(ctx,b,g,replace(obs,request_sha256=b"x"*32)),False)
    expect("wrong_day_denied",writer(ctx,b,g,replace(obs,day="2000-01-01")),False)
    expect("wrong_binding_denied",writer(ctx,replace(b,inventory=replace(b.inventory,stream_id="999")),g,replace(obs,binding_sha256=replace(b.inventory,stream_id="999").fingerprint)),False)
    expect("wrong_db_role_denied",PostgresObservationWriter(factory("connector_reader"),expected_database=pg.DB)(ctx,b,g,obs),False)
    for role in ("ga4_observation_writer","ga4_strategy_reader"):
        for query in ("SELECT * FROM snapshot_v1.ga4_live_observation","UPDATE snapshot_v1.ga4_live_observation SET total=0","DELETE FROM snapshot_v1.ga4_live_observation","INSERT INTO snapshot_v1.ga4_live_ok VALUES('Lale','Okur','x','OK')"):
            with db(role) as conn:
                try:conn.execute(query)
                except Exception as exc:expect(role+"_deny_"+query.split()[0],exc.sqlstate,"42501");conn.rollback()
                else:raise AssertionError("unexpected privilege")
    with db("snapshot_seed") as conn:
        pg.bind(conn,"Lale")
        conn.execute("INSERT INTO snapshot_v1.membership VALUES('Lale','A13-worker','artifact_producer_A13',true)")
        conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES('Lale','Okur',true,statement_timestamp()+interval '1 hour')")
    queue=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"))
    expect("a13_job_submit",queue.submit(ctx,"strategy"),Submission.COMMITTED)
    lease=queue.claim("Lale","Okur","strategy","A13-worker",seconds=60)
    expect("a13_lease_claimed",lease is not None,True)
    reader=GA4StrategyReader(factory("ga4_strategy_reader"),expected_database=pg.DB)
    def read(r=receipt,**kwargs):
        args=dict(tenant="Lale",subject="Okur",job_id="strategy",worker="A13-worker",generation=lease.generation,account="acct",receipt_sha=r.hex())
        return reader.read(**{**args,**kwargs})
    expect("exact_a13_projection",read(),{"day":obs.day,"asOf":datetime.fromtimestamp(obs.as_of,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),"sessions":7,"quality":"observed_not_final","provider":"GA4 Data API","receiptSha":receipt.hex()})
    expect("wrong_worker",read(worker="foreign"),None)
    expect("wrong_lease",read(generation=2 if lease.generation==1 else 1),None)
    expect("wrong_receipt",read(b"x"*32),None)
    def wait_lock(future,role="ga4_observation_writer"):
        deadline=time.monotonic()+2
        with pg.admin_connect(pg.DB) as conn:
            while time.monotonic()<deadline:
                if conn.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename=%s AND wait_event_type='Lock')",(role,)).fetchone()[0]:return True
                if future.done():return False
                time.sleep(.025)
        return False
    with ThreadPoolExecutor(1) as pool:
        with db("connector_revoker") as lock:
            bind(lock)
            expect("revoke_lock",lock.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE account='acct' AND generation=1").rowcount,1)
            waiting=pool.submit(writer,ctx,b,g,observation(b,"revoked"))
            expect("real_revoke_wait",wait_lock(waiting),True)
        expect("concurrent_revoke_denies",waiting.result(timeout=8),False)
    expect("revoked_receipt_not_projected",read(),None)
    grant("Lale",2,ttl=3);b=binding(2);g=current()
    with ThreadPoolExecutor(1) as pool:
        with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB,autocommit=False) as lock:
            lock.execute("SELECT 1 FROM snapshot_v1.membership WHERE tenant_id='Lale' AND subject='Okur' FOR UPDATE")
            waiting=pool.submit(writer,ctx,b,g,observation(b,"expired"))
            expect("real_expiry_wait",wait_lock(waiting),True)
            time.sleep(3.1)
        expect("expiry_during_lock_denies",waiting.result(timeout=8),False)
    grant("Lale",3);b=binding(3);g=current();obs=observation(b,"fresh")
    receipt2=writer(ctx,b,g,obs)
    expect("new_generation_receipt",type(receipt2) is bytes and len(receipt2)==32,True)
    def held_source(conn,b,g):
        bind(conn)
        return conn.execute("SELECT snapshot_v1.ga4_source_allowed(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            ("Lale","Okur","acct",g.generation,b.inventory.generation,b.inventory.fingerprint,"222","333","Android","UTC")).fetchone()
    with ThreadPoolExecutor(1) as pool:
        with db("ga4_observation_writer") as lock:
            expect("source_scope_lock",held_source(lock,b,g),(True,))
            waiting=pool.submit(grant,"Lale",4)
            expect("grant_generation_insert_waits",wait_lock(waiting,"connector_seed"),True)
        waiting.result(timeout=8)
    expect("new_grant_fences_previous_receipt",writer.authorize(ctx,b,g),False)
    b=binding(4);g=current()
    with ThreadPoolExecutor(1) as pool:
        with db("ga4_observation_writer") as lock:
            expect("source_scope_lock_binding",held_source(lock,b,g),(True,))
            waiting=pool.submit(binding,4,2)
            expect("binding_generation_insert_waits",wait_lock(waiting,"ga4_binding_approver"),True)
        latest_binding=waiting.result(timeout=8)
    expect("new_binding_fences_old",writer.authorize(ctx,b,g),False)
    expect("current_binding_after_wait",writer.authorize(ctx,latest_binding,g),True)
    b=latest_binding
    expect("quarantine",RecoveryQuarantine(factory("recovery_operator"),expected_database=pg.DB).quarantine(),True)
    expect("recovery_fence",writer(ctx,b,g,observation(b,"quarantined")),False)
    expect("quarantine_projection",read(receipt2),None)
    with pg.admin_connect(pg.DB) as admin:
        expect("two_exact_receipt_and_ok_pairs",admin.execute("SELECT count(*) FROM snapshot_v1.ga4_live_observation o JOIN snapshot_v1.ga4_live_ok k USING(tenant_id,subject,receipt_sha256)").fetchone()[0],2)
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"checks":checks,"failed":[],"provider_calls":0}))
if __name__=="__main__":main()
