"""Actual disposable PG16/TLS review harness, not a provider execution test."""
import json,os,secrets,sys
from pathlib import Path
from contextlib import closing
from datetime import datetime,timezone,timedelta
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'postgres'))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13,ROLES as A13_ROLES
from internal.db.a13_source_migration import migrate_a13_source
from internal.skills.higgsfield_transport import *
from internal.skills.higgsfield_transport import _make_binding
from internal.skills.media_postgres import MediaPostgresRepository,MediaPostgresReconciler
from psycopg import sql
import psycopg

def main():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.environ.get("SMARTON_CR18_DISPOSABLE_ONLY"))!=("127.0.0.1","55432","smarton_ci","cr18_disposable_test_only","yes"):raise AssertionError("fixture_only")
    ca=Path(os.environ["CR18_TEST_CA"]).resolve()
    if not ca.is_file():raise AssertionError("fixture_ca")
    sys.path.insert(0,str(pg.ROOT/"deploy/smarton"))
    from roles import CANONICAL
    extra=("media_runtime","media_reconciler","media_authority","media_receipt_issuer")
    pg.ROLES.update({r:"fixture_cr18_"+secrets.token_hex(24) for r in CANONICAL})
    pg.ensure_roles_and_database()
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    def tls(role):return psycopg.connect(host="127.0.0.1",port=55432,dbname=pg.DB,user=role,password=pg.ROLES[role],sslmode="verify-full",sslrootcert=str(ca),connect_timeout=5)
    checks=[]
    def expect(name,value,target):
        if value!=target:raise AssertionError(name)
        checks.append(name)
    with admin() as c:expect("actual_pg16",c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db("snapshot_owner") as c:expect("canonical018",migrate(c,expected_database=pg.DB)["applied"][-1],"018_tenant_onboarding")
    p19={r:"fixture_"+secrets.token_hex(24) for r in ("profile_reader","profile_writer","profile_approver")}
    with admin() as c:expect("canonical019",migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=p19)["current"],"019_profile")
    with admin() as c:expect("canonical020",migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password="fixture_"+secrets.token_hex(24))["current"],"020_ga4_customer")
    with admin() as c:c.execute(sql.SQL("REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC").format(sql.Identifier(pg.DB)))
    with admin() as c:migrate_a13(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords={r:"fixture_"+secrets.token_hex(24) for r in A13_ROLES})
    with admin() as c:expect("canonical024",migrate_a13_source(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)["current"],"024_a13_ga4_source_lineage")
    pg.ROLES.update({r:"fixture_cr18_"+secrets.token_hex(24) for r in extra})
    pg.ensure_roles_and_database()
    with admin() as c:
        c.execute(sql.SQL("REVOKE CONNECT,CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC").format(sql.Identifier(pg.DB)))
        for role in ("snapshot_owner",*extra):
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(pg.DB),sql.Identifier(role)))
        for role in extra:
            expect("least_role_"+role,c.execute("""SELECT NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid),has_database_privilege(r.rolname,current_database(),'CONNECT'),has_database_privilege(r.rolname,current_database(),'CREATE'),has_database_privilege(r.rolname,current_database(),'TEMP') FROM pg_roles r WHERE r.rolname=%s""",(role,)).fetchone(),(True,True,False,False))
        expect("unrelated_role_connect_denied",c.execute("SELECT has_database_privilege('queue_runtime',current_database(),'CONNECT')").fetchone(),(False,))
        ledger=c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
        c.execute((pg.ROOT/"internal/db/cr18_media_repository.proposal.sql").read_text(),prepare=False)
    scope=MediaScope("cr18-tenant","cr18-subject","cr18-job","intent-one","acct-one","A05")
    other=MediaScope("cr18-tenant","cr18-subject","cr18-job","intent-two","acct-one","A05")
    actor="cr18-worker"; brief=Brief(MODEL_VIDEO,"Abstract adult-facing product",5,"9:16")
    allowed=frozenset({MODEL_VIDEO})
    binding=_make_binding(scope,brief,allowed,None,None)
    with admin() as c:
        # Only disposable superuser can seed fixture parent and exact grants.
        for tenant in (scope.tenant,"other-tenant"):
            c.execute("INSERT INTO snapshot_v1.tenant VALUES(%s)",(tenant,))
            for member in (scope.subject,actor):
                c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'operator',true)",(tenant,member))
        c.execute("INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(scope.tenant,scope.subject))
        c.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,revision,generation,lease_owner,lease_until,deadline)
                     VALUES(%s,%s,%s,'RUNNING',1,1,%s,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')""",(scope.tenant,scope.subject,scope.job,actor))
        c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'RUNNING')",(scope.tenant,scope.subject,scope.job))
        c.execute("INSERT INTO snapshot_v1.media_cap VALUES(%s,100,0,0,false)",(scope.tenant,))
        for s in (scope,other):
            c.execute("""INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,expires_at)
                  VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,80,clock_timestamp()+interval '1 hour')""",(s.tenant,s.subject,s.job,s.intent,s.account_ref,s.role,actor,binding.fingerprint))
    def repo(s=scope,worker=actor,generation=1):return MediaPostgresRepository(runtime=lambda:tls("media_runtime"),expected_database=pg.DB,expected_tls_ca=str(ca),scope=s,worker_actor=worker,lease_generation=generation,seal_locator=lambda aad,data:b"fixture-encrypted-opaque-not-real-output"*2)
    def reconcile():return MediaPostgresReconciler(reconciler=lambda:tls("media_reconciler"),expected_database=pg.DB,expected_tls_ca=str(ca),scope=scope,historical_worker_actor=actor,lease_generation=1)
    def cap():
        with admin() as c:return c.execute("SELECT held,settled FROM snapshot_v1.media_cap WHERE tenant_id=%s",(scope.tenant,)).fetchone()
    a=repo();r=a.prepare(binding);expect("durable_hold",cap(),(80,0))
    expect("same_uuid_after_restart",repo().prepare(binding),r)
    expect("separate_cap_denial",repo(other).prepare(_make_binding(other,brief,allowed,None,None)),None)
    expect("claim_once",a.authorize_io(r,"submit"),True)
    expect("concurrent_claim_denial",repo().authorize_io(r,"submit"),False)
    expect("wrong_worker_denied",repo(worker="stale-worker").authorize_io(r,"submit"),False)
    expect("wrong_generation_denied",repo(generation=2).authorize_io(r,"submit"),False)
    rid="d7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff"
    q=a.record(r,Observation(rid,"queued",body_sha256="1"*64))
    expect("durable_receipt",repo().load(scope),q)
    with admin() as c:c.execute("UPDATE snapshot_v1.media_cap SET stopped=true WHERE tenant_id=%s",(scope.tenant,))
    expect("stop_new_intent",repo(other).prepare(_make_binding(other,brief,allowed,None,None)),None)
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_grant SET active=false WHERE tenant_id=%s",(scope.tenant,))
    expect("current_queue_grant_required_for_poll",a.authorize_io(q,"poll"),False)
    expect("current_queue_grant_required_for_cancel",a.authorize_io(q,"cancel"),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_grant SET active=true WHERE tenant_id=%s",(scope.tenant,))
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_owner='different-worker' WHERE tenant_id=%s",(scope.tenant,))
    expect("current_parent_actor_required",a.authorize_io(q,"poll"),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_owner=%s,generation=2 WHERE tenant_id=%s",(actor,scope.tenant))
    expect("current_parent_generation_required",a.authorize_io(q,"cancel"),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET generation=1 WHERE tenant_id=%s",(scope.tenant,))

    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=%s",(scope.tenant,))
    expect("current_lease_required_for_poll",a.authorize_io(q,"poll"),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()+interval '1 hour' WHERE tenant_id=%s",(scope.tenant,))
    import threading,time
    with admin() as c:
        c.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()+interval '1 second' WHERE tenant_id=%s",(scope.tenant,))
    # Contest the cap lock across expiry. Wrapper lock timeout is 3 seconds,
    # so a 1.4-second hold must fail authority, not merely timeout.
    held=threading.Event()
    def hold_cap():
        with admin() as c:
            c.execute("SELECT * FROM snapshot_v1.media_cap WHERE tenant_id=%s FOR UPDATE",(scope.tenant,))
            held.set();time.sleep(1.4)
    th=threading.Thread(target=hold_cap);th.start()
    if not held.wait(3):raise AssertionError("cap_lock")
    try:expect("lease_expires_during_lock_wait",a.authorize_io(q,"poll"),False)
    finally:th.join(4)
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()+interval '1 hour' WHERE tenant_id=%s",(scope.tenant,))
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()+interval '1 second' WHERE tenant_id=%s",(scope.tenant,))
    stale=repo()
    expect("bounded_claim",stale.authorize_io(q,"poll"),True)
    time.sleep(1.3)
    try:stale.record(q,Observation(rid,"in_progress",body_sha256="2"*64))
    except ValueError:checks.append("expired_claim_record_denied")
    else:raise AssertionError("expired claim accepted")
    time.sleep(.8) # bounded fixture-only delay for two-second poll cadence
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()+interval '1 hour' WHERE tenant_id=%s",(scope.tenant,))
    expect("known_id_poll_after_stop",a.authorize_io(q,"poll"),True)
    try:a.record(q,Observation(rid,"completed",body_sha256="2"*64))
    except ValueError:checks.append("missing_sealed_locator_denied")
    else:raise AssertionError("missing locator accepted")
    done=a.record(q,Observation(rid,"completed",("https://cdn.example.invalid/test",),"2030-01-01T00:00:00Z","2"*64))
    expect("worker_cannot_settle",a.settle_verified(done),False)
    expect("unverified_cost_no_settle",reconcile().settle_verified(done),False)
    with admin() as c:
        c.execute("UPDATE snapshot_v1.media_grant SET active=false WHERE tenant_id=%s",(scope.tenant,))
        c.execute("UPDATE snapshot_v1.queue_grant SET active=false WHERE tenant_id=%s",(scope.tenant,))
        c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s",(scope.tenant,))
    expect("revoked_worker_load_denied",a.load(scope),None)
    expect("revoked_worker_io_denied",a.authorize_io(done,"poll"),False)
    with tls("media_receipt_issuer") as c:
        for k,v in (("smarton.tenant",scope.tenant),("smarton.media_subject",scope.subject)):
            c.execute("SELECT set_config(%s,%s,true)",(k,v))
        def receipt(request_id,fingerprint,digest,actual):
            return c.execute("SELECT snapshot_v1.media_record_receipt(%s,%s,%s,%s,%s::uuid,%s,%s,%s)",
                  (scope.tenant,scope.subject,scope.job,scope.intent,request_id,fingerprint,digest,actual)).fetchone()
        expect("issuer_direct_insert_denied",c.execute("SELECT has_table_privilege(current_user,'snapshot_v1.media_verified_receipt','INSERT')").fetchone(),(False,))
        expect("issuer_wrong_request_denied",receipt("d7e6c0f3-6699-4f6c-bb45-2ad7fd915800",binding.fingerprint,"3"*64,30),(False,))
        expect("issuer_wrong_fingerprint_denied",receipt(rid,"f"*64,"3"*64,30),(False,))
        expect("issuer_over_reservation_denied",receipt(rid,binding.fingerprint,"3"*64,81),(False,))
        expect("issuer_receipt_exact",receipt(rid,binding.fingerprint,"3"*64,30),(True,))
        expect("issuer_receipt_replay",receipt(rid,binding.fingerprint,"3"*64,30),(True,))
        expect("issuer_conflicting_replay",receipt(rid,binding.fingerprint,"4"*64,31),(False,))
    expect("worker_still_cannot_settle",a.settle_verified(done),False)
    expect("verified_settle_after_revocation_stop",reconcile().settle_verified(done),True)
    expect("settle_once",reconcile().settle_verified(done),True)
    expect("cost_reconciled_exactly",cap(),(0,30))
    x=MediaScope("other-tenant",scope.subject,scope.job,scope.intent,scope.account_ref,scope.role)
    expect("cross_tenant_denied",repo(x).load(x),None)
    # Independent tenant with its own valid parent/approval cannot attach the
    # first tenant's exact provider request ID to its own held intent.
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(x.tenant,x.subject))
        c.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,revision,generation,lease_owner,lease_until,deadline)
                     VALUES(%s,%s,%s,'RUNNING',1,1,%s,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')""",(x.tenant,x.subject,x.job,actor))
        c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'RUNNING')",(x.tenant,x.subject,x.job))
        c.execute("INSERT INTO snapshot_v1.media_cap VALUES(%s,100,0,0,false)",(x.tenant,))
        c.execute("""INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,expires_at)
                  VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,80,clock_timestamp()+interval '1 hour')""",(x.tenant,x.subject,x.job,x.intent,x.account_ref,x.role,actor,binding.fingerprint))
    second=repo(x);sr=second.prepare(_make_binding(x,brief,allowed,None,None))
    expect("separate_tenant_uuid",sr.idempotency_key!=r.idempotency_key,True)
    expect("second_tenant_claim",second.authorize_io(sr,"submit"),True)
    try:second.record(sr,Observation(rid,"queued",body_sha256="1"*64))
    except psycopg.errors.UniqueViolation:checks.append("duplicate_provider_id_cross_tenant_denied")
    else:raise AssertionError("duplicate request accepted across tenant")
    expect("second_tenant_no_foreign_request",second.load(x).request_id,None)

    with tls("media_runtime") as c:
        for table in ("media_cap","media_intent","media_verified_receipt"):
            expect("no_direct_read_"+table,c.execute("SELECT has_table_privilege(current_user,%s,'SELECT')",("snapshot_v1."+table,)).fetchone(),(False,))
    with admin() as c:
        expect("canonical_ledger_unchanged",c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall(),ledger)
        expect("distinct_tenants_two_intents",c.execute("SELECT count(*) FROM snapshot_v1.media_intent").fetchone(),(2,))
        expect("one_provider_receipt_identity",c.execute("SELECT count(*) FROM snapshot_v1.media_intent WHERE request_id IS NOT NULL").fetchone(),(1,))
        expect("no_gpt_spend",c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone(),(0,))
    print(json.dumps({"actualPg16":True,"actualVerifiedTls":True,"passed":len(checks),"failed":0,"checks":checks,"externalProviderCalls":0,"canonicalAdopted":False}))
if __name__=="__main__":main()
