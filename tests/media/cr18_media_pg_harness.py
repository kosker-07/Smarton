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
    extra=("media_runtime","media_reconciler","media_authority","media_receipt_issuer","media_owner_approver","media_quote_reviewer","media_rights_reviewer","media_a15_reviewer")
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
    binding=_make_binding(scope,brief,allowed,None,3600)
    old_month=MediaScope(scope.tenant,scope.subject,scope.job,"old-month",scope.account_ref,scope.role)
    low=MediaScope("low-prepaid",scope.subject,scope.job,"low-balance",scope.account_ref,scope.role)
    # Synthetic microUSD amounts and fixture digests only: not owner spend,
    # actual prepaid funds, real quotes, rights or media approval.
    period=datetime.now(timezone.utc).date().replace(day=1)
    approve_roles=(("owner","media_owner_approver"),("quote","media_quote_reviewer"),("rights","media_rights_reviewer"),("a15_preflight","media_a15_reviewer"))
    def approve(s,limit=4):
        for idx,(kind,role) in enumerate(approve_roles[:limit]):
            with tls(role) as c:
                for k,v in (("smarton.tenant",s.tenant),("smarton.media_subject",s.subject)):c.execute("SELECT set_config(%s,%s,true)",(k,v))
                params=(s.tenant,s.subject,s.job,s.intent)
                digest=c.execute("SELECT snapshot_v1.media_binding_digest(%s,%s,%s,%s)",params).fetchone()[0]
                expiry=datetime.now(timezone.utc)+timedelta(minutes=45)
                evidence=str(idx+1)*64
                def call(k,d,e):return c.execute("SELECT snapshot_v1.media_approve(%s,%s,%s,%s,%s,%s,%s,%s)",(*params,k,d,e,expiry)).fetchone()
                expect("approval_wrong_binding_"+s.intent+"_"+kind,call(kind,"f"*64,evidence),(False,))
                expect("approval_wrong_role_"+s.intent+"_"+kind,call("quote" if kind!="quote" else "rights",digest,evidence),(False,))
                expect("approval_exact_"+s.intent+"_"+kind,call(kind,digest,evidence),(True,))
                expect("approval_same_replay_"+s.intent+"_"+kind,call(kind,digest,evidence),(True,))
                expect("approval_changed_evidence_"+s.intent+"_"+kind,call(kind,digest,"e"*64),(False,))
    def seed_budget(c,s,identity,monthly=100,prepaid=100):
        c.execute("INSERT INTO snapshot_v1.media_cap(tenant_id,period_start,owner_cap_sha256,cap,stopped) VALUES(%s,%s,%s,%s,false)",(s.tenant,period,"a"*64,monthly))
        c.execute("""INSERT INTO snapshot_v1.media_prepaid(tenant_id,account_ref,account_sha256,balance_evidence_sha256,owner_ceiling_sha256,available_ceiling,valid_until,stopped)
                     VALUES(%s,%s,%s,%s,%s,%s,clock_timestamp()+interval '1 hour',false)""",(s.tenant,s.account_ref,identity,"b"*64,"c"*64,prepaid))

    with admin() as c:
        # Only disposable superuser can seed fixture parent and exact grants.
        for tenant in (scope.tenant,"other-tenant",low.tenant):
            c.execute("INSERT INTO snapshot_v1.tenant VALUES(%s)",(tenant,))
            for member in (scope.subject,actor):
                c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'operator',true)",(tenant,member))
        c.execute("INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(scope.tenant,scope.subject))
        c.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,revision,generation,lease_owner,lease_until,deadline)
                     VALUES(%s,%s,%s,'RUNNING',1,1,%s,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')""",(scope.tenant,scope.subject,scope.job,actor))
        c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'RUNNING')",(scope.tenant,scope.subject,scope.job))
        seed_budget(c,scope,"d"*64,monthly=100,prepaid=1000)
        past=(period-timedelta(days=1)).replace(day=1)
        c.execute("INSERT INTO snapshot_v1.media_cap(tenant_id,period_start,owner_cap_sha256,cap,stopped) VALUES(%s,%s,%s,100,false)",(scope.tenant,past,"a"*64))
        c.execute("""INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,period_start,model,retention_seconds,replay_seconds,expires_at)
                     VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,80,%s,%s,3600,300,clock_timestamp()+interval '1 hour')""",(old_month.tenant,old_month.subject,old_month.job,old_month.intent,old_month.account_ref,old_month.role,actor,binding.fingerprint,past,MODEL_VIDEO))
        c.execute("INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(low.tenant,low.subject))
        c.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,revision,generation,lease_owner,lease_until,deadline)
                     VALUES(%s,%s,%s,'RUNNING',1,1,%s,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')""",(low.tenant,low.subject,low.job,actor))
        c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'RUNNING')",(low.tenant,low.subject,low.job))
        seed_budget(c,low,"f"*64,monthly=1000,prepaid=70)
        c.execute("""INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,period_start,model,retention_seconds,replay_seconds,expires_at)
                     VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,80,%s,%s,3600,300,clock_timestamp()+interval '1 hour')""",(low.tenant,low.subject,low.job,low.intent,low.account_ref,low.role,actor,binding.fingerprint,period,MODEL_VIDEO))

        for s in (scope,other):
            c.execute("""INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,period_start,model,retention_seconds,replay_seconds,expires_at)
                  VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,80,%s,%s,3600,300,clock_timestamp()+interval '1 hour')""",(s.tenant,s.subject,s.job,s.intent,s.account_ref,s.role,actor,binding.fingerprint,period,MODEL_VIDEO))
    def repo(s=scope,worker=actor,generation=1):return MediaPostgresRepository(runtime=lambda:tls("media_runtime"),expected_database=pg.DB,expected_tls_ca=str(ca),scope=s,worker_actor=worker,lease_generation=generation,seal_locator=lambda aad,data:b"fixture-encrypted-opaque-not-real-output"*2)
    def reconcile():return MediaPostgresReconciler(reconciler=lambda:tls("media_reconciler"),expected_database=pg.DB,expected_tls_ca=str(ca),scope=scope,historical_worker_actor=actor,lease_generation=1)
    def cap():
        with admin() as c:return c.execute("SELECT held,settled FROM snapshot_v1.media_cap WHERE tenant_id=%s AND period_start=%s",(scope.tenant,period)).fetchone()
    a=repo()
    expect("missing_all_approvals_denied",a.prepare(binding),None)
    approve(scope,3)
    expect("missing_a15_preflight_denied",a.prepare(binding),None)
    # Complete fourth role without changing existing immutable evidence.
    with tls("media_a15_reviewer") as c:
        for k,v in (("smarton.tenant",scope.tenant),("smarton.media_subject",scope.subject)):c.execute("SELECT set_config(%s,%s,true)",(k,v))
        ids=(scope.tenant,scope.subject,scope.job,scope.intent)
        digest=c.execute("SELECT snapshot_v1.media_binding_digest(%s,%s,%s,%s)",ids).fetchone()[0]
        expiry=datetime.now(timezone.utc)+timedelta(minutes=45)
        expect("a15_preflight_exact",c.execute("SELECT snapshot_v1.media_approve(%s,%s,%s,%s,'a15_preflight',%s,%s,%s)",(*ids,digest,"4"*64,expiry)).fetchone(),(True,))
    approve(other)
    approve(old_month)
    approve(low)
    expect("past_month_denied",repo(old_month).prepare(_make_binding(old_month,brief,allowed,None,3600)),None)
    expect("prepaid_ceiling_independent_denial",repo(low).prepare(_make_binding(low,brief,allowed,None,3600)),None)
    with admin() as c:
        expect("low_prepaid_no_hold",c.execute("SELECT held,settled FROM snapshot_v1.media_prepaid WHERE tenant_id=%s",(low.tenant,)).fetchone(),(0,0))
        expect("old_month_no_hold",c.execute("SELECT held,settled FROM snapshot_v1.media_cap WHERE tenant_id=%s AND period_start=%s",(scope.tenant,past)).fetchone(),(0,0))
    with tls("media_authority") as c:
        expect("authority_cannot_create_cap",c.execute("SELECT has_column_privilege(current_user,'snapshot_v1.media_cap','cap','INSERT')").fetchone(),(False,))
        expect("authority_cannot_create_prepaid",c.execute("SELECT has_column_privilege(current_user,'snapshot_v1.media_prepaid','available_ceiling','INSERT')").fetchone(),(False,))
    with tls("media_owner_approver") as c:
        expect("owner_cannot_silently_reset_cap",c.execute("SELECT has_column_privilege(current_user,'snapshot_v1.media_cap','cap','UPDATE')").fetchone(),(False,))
        expect("owner_cannot_silently_reset_prepaid",c.execute("SELECT has_column_privilege(current_user,'snapshot_v1.media_prepaid','available_ceiling','UPDATE')").fetchone(),(False,))

    expect("omitted_retention_denied",a.prepare(_make_binding(scope,brief,allowed,None,None)),None)
    expect("changed_retention_denied",a.prepare(_make_binding(scope,brief,allowed,None,7200)),None)
    r=a.prepare(binding);expect("durable_hold",cap(),(80,0))
    def prepaid():
        with admin() as c:return c.execute("SELECT held,settled FROM snapshot_v1.media_prepaid WHERE tenant_id=%s AND account_ref=%s",(scope.tenant,scope.account_ref)).fetchone()
    expect("prepaid_reserved_atomically",prepaid(),(80,0))
    expect("same_uuid_after_restart",repo().prepare(binding),r)
    expect("separate_cap_denial",repo(other).prepare(_make_binding(other,brief,allowed,None,3600)),None)
    # In disposable fixture only alter monthly cap evidence? Do not mutate
    # immutable approvals. A separate third tenant exercises prepaid ceiling.

    expect("claim_once",a.authorize_io(r,"submit"),True)
    expect("concurrent_claim_denial",repo().authorize_io(r,"submit"),False)
    expect("wrong_worker_denied",repo(worker="stale-worker").authorize_io(r,"submit"),False)
    expect("wrong_generation_denied",repo(generation=2).authorize_io(r,"submit"),False)
    rid="d7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff"
    try:a.record(r,Observation(rid,"queued",body_sha256="1"*64))
    except ValueError:checks.append("record_without_presend_denied")
    else:raise AssertionError("unfenced record")
    permit=a.dispatch_permit(r,"submit")
    expect("exact_claim_expiry_present",type(permit.expiry_ms) is int and permit.expiry_ms>datetime.now(timezone.utc).timestamp()*1000,True)
    with admin() as c:c.execute("UPDATE snapshot_v1.media_cap SET stopped=true WHERE tenant_id=%s AND period_start=%s",(scope.tenant,period))
    expect("stop_between_claim_and_presend_denied",a.presend(permit),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.media_cap SET stopped=false WHERE tenant_id=%s AND period_start=%s",(scope.tenant,period))
    expect("presend_once",a.presend(permit),True)
    expect("presend_replay_denied",a.presend(permit),False)
    q=a.record(r,Observation(rid,"queued",body_sha256="1"*64))
    expect("durable_receipt",repo().load(scope),q)
    with admin() as c:c.execute("UPDATE snapshot_v1.media_cap SET stopped=true WHERE tenant_id=%s",(scope.tenant,))
    expect("stop_new_intent",repo(other).prepare(_make_binding(other,brief,allowed,None,3600)),None)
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
            c.execute("SELECT * FROM snapshot_v1.media_cap WHERE tenant_id=%s AND period_start=%s FOR UPDATE",(scope.tenant,period))
            held.set();time.sleep(1.4)
    th=threading.Thread(target=hold_cap);th.start()
    if not held.wait(3):raise AssertionError("cap_lock")
    try:expect("lease_expires_during_lock_wait",a.authorize_io(q,"poll"),False)
    finally:th.join(4)
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()+interval '1 hour' WHERE tenant_id=%s",(scope.tenant,))
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()+interval '1 second' WHERE tenant_id=%s",(scope.tenant,))
    stale=repo()
    expect("bounded_claim",stale.authorize_io(q,"poll"),True)
    stale_permit=stale.dispatch_permit(q,"poll")
    time.sleep(1.3)
    expect("expired_presend_denied",stale.presend(stale_permit),False)
    try:stale.record(q,Observation(rid,"in_progress",body_sha256="2"*64))
    except ValueError:checks.append("expired_claim_record_denied")
    else:raise AssertionError("expired claim accepted")
    time.sleep(.8) # bounded fixture-only delay for two-second poll cadence
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()+interval '1 hour' WHERE tenant_id=%s",(scope.tenant,))
    expect("known_id_poll_after_stop",a.authorize_io(q,"poll"),True)
    expect("poll_presend_after_stop",a.presend(a.dispatch_permit(q,"poll")),True)
    try:a.record(q,Observation(rid,"completed",body_sha256="2"*64))
    except ValueError:checks.append("missing_sealed_locator_denied")
    else:raise AssertionError("missing locator accepted")
    done=a.record(q,Observation(rid,"completed",("https://cdn.example.invalid/test",),(datetime.now(timezone.utc)+timedelta(minutes=10)).isoformat(),"2"*64))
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
    expect("prepaid_reconciled_exactly",prepaid(),(0,30))
    x=MediaScope("other-tenant",scope.subject,scope.job,scope.intent,scope.account_ref,scope.role)
    expect("cross_tenant_denied",repo(x).load(x),None)
    # Independent tenant with its own valid parent/approval cannot attach the
    # first tenant's exact provider request ID to its own held intent.
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(x.tenant,x.subject))
        c.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,revision,generation,lease_owner,lease_until,deadline)
                     VALUES(%s,%s,%s,'RUNNING',1,1,%s,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')""",(x.tenant,x.subject,x.job,actor))
        c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'RUNNING')",(x.tenant,x.subject,x.job))
        seed_budget(c,x,"e"*64)
        c.execute("""INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,period_start,model,retention_seconds,replay_seconds,expires_at)
                  VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,80,%s,%s,3600,300,clock_timestamp()+interval '1 hour')""",(x.tenant,x.subject,x.job,x.intent,x.account_ref,x.role,actor,binding.fingerprint,period,MODEL_VIDEO))
    approve(x)
    replay=MediaScope(x.tenant,x.subject,x.job,"bounded-replay",x.account_ref,x.role)
    with admin() as c:
        c.execute("""INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,period_start,model,retention_seconds,replay_seconds,expires_at)
                     VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,5,%s,%s,3600,1,clock_timestamp()+interval '1 hour')""",(replay.tenant,replay.subject,replay.job,replay.intent,replay.account_ref,replay.role,actor,binding.fingerprint,period,MODEL_VIDEO))
    approve(replay)
    expired_repo=repo(replay); expired=expired_repo.prepare(_make_binding(replay,brief,allowed,None,3600))
    time.sleep(1.2)
    expect("approved_replay_window_expiry_denies_submit",expired_repo.authorize_io(expired,"submit"),False)
    expect("replay_key_retained_no_new_intent",repo(replay).prepare(_make_binding(replay,brief,allowed,None,3600)),expired)
    second=repo(x);sr=second.prepare(_make_binding(x,brief,allowed,None,3600))
    expect("separate_tenant_uuid",sr.idempotency_key!=r.idempotency_key,True)
    expect("second_tenant_claim",second.authorize_io(sr,"submit"),True)
    expect("second_tenant_presend",second.presend(second.dispatch_permit(sr,"submit")),True)
    try:second.record(sr,Observation(rid,"queued",body_sha256="1"*64))
    except psycopg.errors.UniqueViolation:checks.append("duplicate_provider_id_cross_tenant_denied")
    else:raise AssertionError("duplicate request accepted across tenant")
    expect("second_tenant_no_foreign_request",second.load(x).request_id,None)
    quarantine=MediaScope(x.tenant,x.subject,x.job,"locator-quarantine",x.account_ref,x.role)
    with admin() as c:
        c.execute("""INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,period_start,model,retention_seconds,replay_seconds,expires_at)
                     VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,5,%s,%s,3600,300,clock_timestamp()+interval '1 hour')""",(quarantine.tenant,quarantine.subject,quarantine.job,quarantine.intent,quarantine.account_ref,quarantine.role,actor,binding.fingerprint,period,MODEL_VIDEO))
    approve(quarantine)
    qr=repo(quarantine); start=qr.prepare(_make_binding(quarantine,brief,allowed,None,3600))
    expect("quarantine_claim",qr.authorize_io(start,"submit"),True)
    expect("quarantine_presend",qr.presend(qr.dispatch_permit(start,"submit")),True)
    qr_id="e7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff"
    queued=qr.record(start,Observation(qr_id,"queued",body_sha256="8"*64))
    expect("quarantine_poll_claim",qr.authorize_io(queued,"poll"),True)
    expect("quarantine_poll_presend",qr.presend(qr.dispatch_permit(queued,"poll")),True)
    qdone=qr.record(queued,Observation(qr_id,"completed",("https://cdn.example.invalid/signed",),(datetime.now(timezone.utc)+timedelta(days=1)).isoformat(),"9"*64))
    expect("future_locator_quarantine_terminal",(qdone.state,qdone.output_error),("completed",True))
    with admin() as c:
        expect("future_locator_no_ciphertext",c.execute("SELECT sealed_locator,locator_expires_at FROM snapshot_v1.media_intent WHERE tenant_id=%s AND intent=%s",(quarantine.tenant,quarantine.intent)).fetchone(),(None,None))
    with tls("media_receipt_issuer") as c:
        for k,v in (("smarton.tenant",quarantine.tenant),("smarton.media_subject",quarantine.subject)):
            c.execute("SELECT set_config(%s,%s,true)",(k,v))
        expect("quarantine_exact_receipt",c.execute("SELECT snapshot_v1.media_record_receipt(%s,%s,%s,%s,%s::uuid,%s,%s,1)",(quarantine.tenant,quarantine.subject,quarantine.job,quarantine.intent,qr_id,binding.fingerprint,"8"*64)).fetchone(),(True,))
    rec=MediaPostgresReconciler(reconciler=lambda:tls("media_reconciler"),expected_database=pg.DB,expected_tls_ca=str(ca),scope=quarantine,historical_worker_actor=actor,lease_generation=1)
    expect("quarantine_cost_settles",rec.settle_verified(qdone),True)


    with tls("media_runtime") as c:
        for table in ("media_cap","media_prepaid","media_approval","media_intent","media_verified_receipt"):
            expect("no_direct_read_"+table,c.execute("SELECT has_table_privilege(current_user,%s,'SELECT')",("snapshot_v1."+table,)).fetchone(),(False,))
    with admin() as c:
        expect("canonical_ledger_unchanged",c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall(),ledger)
        expect("distinct_tenants_two_intents_plus_replay_and_quarantine",c.execute("SELECT count(*) FROM snapshot_v1.media_intent").fetchone(),(4,))
        expect("two_unique_provider_receipt_identities",c.execute("SELECT count(*) FROM snapshot_v1.media_intent WHERE request_id IS NOT NULL").fetchone(),(2,))
        expect("no_gpt_spend",c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone(),(0,))
    if len(checks)!=230:raise AssertionError("reviewed_base_count")
    from cr18_media_vault_pg_checks import run_vault_overlay_checks
    run_vault_overlay_checks(pg,admin,tls,expect,ca,ledger)
    if len(checks)!=429:raise AssertionError("reviewed_vault_count")
    from cr18_media_vault_runtime_pg_checks import run_vault_runtime_checks
    run_vault_runtime_checks(pg,admin,tls,expect,ca,ledger)
    from cr18_media_no_send_release_pg_checks import run_no_send_release_checks
    run_no_send_release_checks(pg,admin,tls,expect,ca,ledger)
    from cr18_media_no_send_release_race_pg_checks import run_no_send_release_race_checks
    run_no_send_release_race_checks(pg,admin,tls,expect,ca,ledger)
    from cr18_media_vault_race_checks import run_vault_race_checks
    run_vault_race_checks(pg,admin,tls,expect,ca,ledger)
    print(json.dumps({"actualPg16":True,"actualVerifiedTls":True,"passed":len(checks),"failed":0,"checks":checks,"externalProviderCalls":0,"canonicalAdopted":False}))
if __name__=="__main__":main()
