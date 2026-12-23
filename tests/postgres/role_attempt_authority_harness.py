"""Disposable PG16 role-attempt synthetic coordinator/authority proof."""
from dataclasses import replace
from datetime import date
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from hashlib import sha256
import sys,time,os,json,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
sys.path.insert(0,str(pg.ROOT/"tests/skills"))
from test_role_execution import Spy
from internal.skills.role_attempts import RoleAttemptRepository,_COLUMNS,_digest,AttemptUnavailable
from internal.skills.role_execution import AttemptBinding,AuditEvent,Completion,ExecutionKey,State,Usage,TransportReply,ApprovedEvidence
from internal.db.migration_authority import migrate
from internal.queue.postgres import PostgresQueue
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request
from internal.contracts.service import Context,Submission
from internal.recovery.quarantine import RecoveryQuarantine
from internal.runtime.worker import QueueWorker,WorkerScope,Tick
from threading import Event

def h(value):return sha256(value.encode()).hexdigest()
def main():
    pg.ROLES.update({r:"synthetic_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
      "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review","budget_runtime",
      "budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime","artifact_writer","artifact_evidence_writer",
      "artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor",
      "role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name)
        checks.append(name)
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    old=subprocess.check_output(["git","show","63491eb000672bc8645cf7065a45b1426a8dffe9:internal/db/migration_authority.py"],cwd=pg.ROOT)
    expect("historical_011_pin",sha256(old).hexdigest(),"788e1138943b29b0373dc2fc645e1d643ffd2c80215df02f8722cde0e31b4f5b")
    ns={"__file__":str(pg.ROOT/"internal/db/migration_authority.py"),"__name__":"historical_011"}
    exec(compile(old,"historical_011","exec"),ns)
    with db("snapshot_owner") as conn:
        expect("fresh_011",len(ns["migrate"](conn,expected_database=pg.DB)["applied"]),10)
        ledger=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    pg.seed()
    fixture=Spy()
    worker="fixture-worker"
    for t in ("Lale","Çam"):
        with db("snapshot_seed") as conn:
            pg.bind(conn,t)
            conn.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_GM',true)",(t,worker))
            conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,'Okur',true,statement_timestamp()+interval '1 hour')",(t,))
    with db("snapshot_owner") as conn:
        expect("upgrade_only_012",migrate(conn,expected_database=pg.DB)["applied"],["012_role_attempt_authority","013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"])
        expect("ledger_011_preserved",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:10],ledger)
    queue=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"))
    budget=BudgetAuthority(factory("budget_runtime"),factory("budget_receipt_issuer"),factory("budget_reconciler"),expected_database=pg.DB)
    period=date(2026,12,1)
    with pg.admin_connect(pg.DB) as conn:
        production_period=conn.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    if production_period!=period:
        with db("snapshot_seed") as conn:
            pg.bind(conn,"Lale");conn.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Lale','operating',%s,'USD',100)",(production_period,))
    def make(name,*,tenant="Lale",cents=1,microusd=None,ttl=50,production=False,claimed_key=None):
        ctx=Context(tenant,"Okur",True,True)
        if claimed_key is None:
            expect(name+"_submit",queue.submit(ctx,name),Submission.COMMITTED)
            lease=queue.claim(tenant,"Okur",name,worker,seconds=60)
            if lease is None:raise AssertionError("lease")
            key=ExecutionKey(tenant,"Okur",name,worker,lease.generation)
        else:
            key=claimed_key
            expect(name+"_dispatched_scope",(key.tenant,key.subject,key.job_id,key.worker_actor),(tenant,"Okur",name,worker))
        job=replace(fixture.auth.role_job,tenant=tenant,actor_id=worker,
                    inputs=tuple(replace(x,tenant=tenant) for x in fixture.auth.role_job.inputs))
        reserve="r-"+name
        request=Request(reserve,"operating",production_period if production else period,"USD",cents)
        expect(name+"_hold",budget.reserve(ctx,request,enabled=True).reason,"reserved")
        with pg.admin_connect(pg.DB) as conn:
            deadline,lease_until=conn.execute("""SELECT floor(extract(epoch FROM deadline))::bigint,
                floor(extract(epoch FROM lease_until))::bigint FROM snapshot_v1.queue_job
                WHERE tenant_id=%s AND subject='Okur' AND request_key=%s""",(tenant,name)).fetchone()
        now=int(time.time())
        a=replace(fixture.auth,key=key,role_job=job,scope_grant_id="scope-"+name,reservation_id=reserve,
            idempotency_key="idem-"+name,deadline=deadline,lease_until=lease_until,
            grant_expires_at=now+ttl,reservation_expires_at=now+ttl,
            model="gpt-approved-test" if production else "gpt-fixture-only",reserved_microusd=cents*10000 if microusd is None else microusd)
        vals=dict(tenant_id=tenant,subject="Okur",job_id=name,worker_actor=worker,lease_generation=key.lease_generation,
            role=a.role,skill=a.skill,version=a.version,skill_sha256=a.skill_sha256,envelope_sha256=a.envelope_sha256,
            manifest_sha256=a.manifest_sha256,role_job_sha256=_digest(job),authority_sha256=_digest(a),policy_version=a.policy_version,
            scope_grant_id=a.scope_grant_id,scope_generation=a.scope_generation,reservation_id=reserve,
            reservation_generation=a.reservation_generation,reserved_microusd=a.reserved_microusd,model=a.model,route=a.route,
            idempotency_key=a.idempotency_key,deadline=deadline,lease_until=lease_until,grant_expires_at=a.grant_expires_at,
            reservation_expires_at=a.reservation_expires_at,max_input_tokens=a.max_input_tokens,max_output_tokens=a.max_output_tokens,
            fixture_only=not production,active=True,kill_switch_clear=True,inputs_reviewed=True)
        with db("production_grant_issuer" if production else "role_attempt_fixture_seed") as conn:
            pg.bind(conn,tenant)
            conn.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(["%s"]*len(_COLUMNS))+")",tuple(vals[c] for c in _COLUMNS))
        repo=RoleAttemptRepository(factory("role_attempt_runtime"),key,lambda _:job,expected_database=pg.DB,fixture_mode=not production,production_mode=production)
        return repo,a,request,vals
    def audit_setup(repo,a,request_hash):
        expect(a.key.job_id+"_skill_audit",repo.audit(AuditEvent("SKILL_LOAD","ALLOW",None,manifest_sha256=a.manifest_sha256,skill_sha256=a.skill_sha256)),True)
        expect(a.key.job_id+"_preclaim",repo.audit(AuditEvent("PRECLAIM","AUTHORIZED",request_hash)),True)
    def claim_send(repo,a,request_hash):
        audit_setup(repo,a,request_hash)
        bind=AttemptBinding(a,request_hash);c=repo.claim(bind)
        if c is None:raise AssertionError("claim")
        expect(a.key.job_id+"_presend",repo.audit(AuditEvent("PRESEND","AUTHORIZED",request_hash)),True)
        return c,bind
    def attempt_row(a):
        with pg.admin_connect(pg.DB) as conn:
            return conn.execute("""SELECT state,output_sha256,input_tokens,output_tokens,cost_microusd
               FROM snapshot_v1.role_attempt WHERE tenant_id=%s AND subject=%s AND job_id=%s""",
               (a.key.tenant,a.key.subject,a.key.job_id)).fetchone()
    def hold_state(a):
        with pg.admin_connect(pg.DB) as conn:
            return conn.execute("SELECT state FROM snapshot_v1.outbox WHERE tenant_id=%s AND request_key=%s",
                               (a.key.tenant,a.reservation_id)).fetchone()[0]
    def revoke(a):
        with db("role_attempt_revoker") as conn:
            pg.bind(conn,a.key.tenant)
            return conn.execute("""UPDATE snapshot_v1.role_attempt_grant SET active=false,kill_switch_clear=false
                                    WHERE job_id=%s""",(a.key.job_id,)).rowcount
    r,a,req,vals=make("one")
    disabled=RoleAttemptRepository(factory("role_attempt_runtime"),a.key,lambda _:a.role_job,expected_database=pg.DB)
    expect("default_disabled",disabled.current(a.key),None)
    expect("exact_current_authority",r.current(a.key),a)
    forged=RoleAttemptRepository(factory("role_attempt_runtime"),a.key,lambda _:replace(a.role_job,handoffs=()),expected_database=pg.DB,fixture_mode=True)
    expect("role_job_digest_pin",forged.current(a.key),None)
    request_hash=h("request-one");binding=AttemptBinding(a,request_hash)
    expect("claim_without_audit_denied",r.claim(binding),None)
    expect("preclaim_without_skill_audit_denied",r.audit(AuditEvent("PRECLAIM","AUTHORIZED",request_hash)),False)
    audit_setup(r,a,request_hash)
    barrier=Barrier(2)
    def race():barrier.wait(timeout=5);return r.claim(binding)
    with ThreadPoolExecutor(max_workers=2) as pool:
        c1,c2=pool.submit(race),pool.submit(race)
        claims=(c1.result(timeout=12),c2.result(timeout=12))
    expect("exactly_one_claim",sum(x is not None for x in claims),1)
    claim=next(x for x in claims if x is not None)
    expect("first_presend",r.audit(AuditEvent("PRESEND","AUTHORIZED",request_hash)),True)
    expect("duplicate_presend_denied",r.audit(AuditEvent("PRESEND","AUTHORIZED",request_hash)),False)
    # Real independent budget ledger must not settle a bound unresolved hold.
    bctx=Context("Lale","Okur",True,True);receipt=sha256(b"synthetic final receipt").digest()
    expect("receipt_evidence_separate",budget.record_verified_receipt(bctx,req,receipt,1,verified=True).reason,"receipt_recorded")
    try:budget.settle(bctx,req)
    except Exception:checks.append("premature_settlement_rolled_back")
    else:raise AssertionError("premature settlement")
    expect("hold_still_held",hold_state(a),"HELD")
    output=b'{"fixture":"normalized"}'
    completion=Completion(State.REVIEW_PENDING,request_hash,sha256(output).hexdigest(),output,h("raw"),Usage(3,2,12))
    expect("no_precommit_no_output",r.finish(claim,binding,completion),State.AUDIT_BLOCKED)
    expect("no_precommit_usage_only",attempt_row(a),("AUDIT_BLOCKED",None,3,2,12))
    expect("unknown_hold_conservative",hold_state(a),"UNKNOWN_EXTERNAL")
    expect("terminal_no_retry_current",r.current(a.key),None)
    expect("terminal_no_new_claim",r.claim(binding),None)
    # Actual exact #42 coordinator, static review bytes and fake transport only.
    valid,av,valid_req,vvals=make("coordinator")
    def fixture_insert_denied(label,changed,sqlstate,constraint=None):
        with db("role_attempt_fixture_seed") as conn:
            pg.bind(conn,"Lale")
            try:
                conn.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(["%s"]*len(_COLUMNS))+")",tuple(changed[k] for k in _COLUMNS))
            except Exception as e:
                expect(label,e.sqlstate,sqlstate)
                if constraint: expect(label+"_exact_constraint",e.diag.constraint_name,constraint)
                conn.rollback()
            else:raise AssertionError(label)
    fixture_insert_denied("real_provider_model_never_allowed",dict(vvals,model="gpt-4o"),"23514")
    expect("second_valid_job_submit",queue.submit(Context("Lale","Okur",True,True),"reuse-try"),Submission.COMMITTED)
    reuse_lease=queue.claim("Lale","Okur","reuse-try",worker,seconds=60)
    if reuse_lease is None:raise AssertionError("second job lease")
    fixture_insert_denied("reservation_cannot_be_reused",dict(vvals,job_id="reuse-try",reservation_id=a.reservation_id,
                           lease_generation=reuse_lease.generation,scope_grant_id="new-scope",idempotency_key="another"),"23505",
                           "role_attempt_grant_tenant_id_reservation_id_key")
    expect("spoof_final_before_attempt_denied",valid.audit(AuditEvent("FINAL","REVIEW_PENDING",h("not-attempted"),h("spoof-output"))),False)
    expect("premature_unrelated_receipt_recorded",budget.record_verified_receipt(bctx,valid_req,sha256(b"unrelated preexisting receipt").digest(),1,verified=True).reason,"receipt_recorded")
    calls=[]
    def evidence(key,artifact_id):
        ref=next(item for item in av.role_job.inputs if item.id==artifact_id)
        return ApprovedEvidence(key.tenant,ref.id,ref.digest,ref.kind.encode(),True,"openai",av.scope_grant_id)
    def transport(request):
        calls.append(request.request_sha256)
        return fixture.transport_reply
    coordinator=fixture.build(current=valid.current,claim=valid.claim,finish=valid.finish,audit=valid.audit,evidence=evidence,
        transport=transport,clock=time.time,model_routes={"gpt-primary":frozenset({"gpt-fixture-only"})})
    result=coordinator.execute(av.key)
    expect("exact_42_coordinator_fixture",result.state,State.REVIEW_PENDING)
    expect("one_fixture_transport",len(calls),1)
    expect("durable_normalized_digest_usage",attempt_row(av),("REVIEW_PENDING",result.output_sha256,10,5,12))
    expect("valid_final_audit",valid.audit(AuditEvent("FINAL","REVIEW_PENDING",calls[0],result.output_sha256)),True)
    expect("spoof_final_output_denied",valid.audit(AuditEvent("FINAL","REVIEW_PENDING",calls[0],h("wrong"))),False)
    expect("spoof_final_state_denied",valid.audit(AuditEvent("FINAL","BLOCKED",calls[0],result.output_sha256)),False)
    expect("spoof_final_request_denied",valid.audit(AuditEvent("FINAL","REVIEW_PENDING",h("wrong-request"),result.output_sha256)),False)
    expect("unknown_final_cannot_have_output",valid.audit(AuditEvent("FINAL","UNKNOWN_EXTERNAL",calls[0],result.output_sha256)),False)
    expect("unknown_final_conservative_telemetry",valid.audit(AuditEvent("FINAL","UNKNOWN_EXTERNAL",calls[0])),True)
    try:budget.settle(bctx,valid_req)
    except Exception:checks.append("terminal_success_mismatched_receipt_settlement_denied")
    else:raise AssertionError("terminal success must not settle against unrelated receipt")
    expect("terminal_success_hold_retained",hold_state(av),"HELD")
    expect("terminal_success_usage_unchanged",attempt_row(av),("REVIEW_PENDING",result.output_sha256,10,5,12))
    expect("no_auto_retry",coordinator.execute(av.key).state,State.DENIED)
    expect("still_one_fixture_transport",len(calls),1)
    # Revoke scope after valid precommit, before atomic finish.
    revoked,ar,_,_=make("revoked")
    rh=h("revoked-request");cr,br=claim_send(revoked,ar,rh)
    expect("precommit_before_revocation",revoked.audit(AuditEvent("PRECOMMIT","REVIEW_PENDING",rh,sha256(output).hexdigest())),True)
    expect("scope_revoked",revoke(ar),1)
    expect("late_authority_change",revoked.finish(cr,br,Completion(State.REVIEW_PENDING,rh,sha256(output).hexdigest(),output,h("raw-revoked"),Usage(2,2,8))),State.AUTHORIZATION_CHANGED)
    expect("revoked_no_output_usage_retained",attempt_row(ar),("AUTHORIZATION_CHANGED",None,2,2,8))
    expect("revoked_unknown_hold",hold_state(ar),"UNKNOWN_EXTERNAL")
    unknown,au,_,_=make("unknown");uh=h("unknown-r");cu,bu=claim_send(unknown,au,uh)
    expect("unknown_usage_audit",unknown.audit(AuditEvent("PRECOMMIT","UNKNOWN_EXTERNAL",uh)),True)
    expect("unknown_terminal",unknown.finish(cu,bu,Completion(State.UNKNOWN_EXTERNAL,uh,None,None,None,Usage(2,0,7))),State.UNKNOWN_EXTERNAL)
    expect("unknown_verified_partial_usage",attempt_row(au),("UNKNOWN_EXTERNAL",None,2,0,7))
    expect("unknown_hold_retained",hold_state(au),"UNKNOWN_EXTERNAL")
    mismatch,am,_,_=make("mismatch",microusd=9999)
    expect("currency_conversion_mismatch_denied",mismatch.current(am.key),None)
    expired,ae,_,_=make("expiry",ttl=2)
    time.sleep(2.1)
    expect("database_expiry_denied",expired.current(ae.key),None)
    waiting,aw,_,_=make("waiting")
    wh=h("waiting-r");audit_setup(waiting,aw,wh)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with db("role_attempt_revoker") as blocker:
            pg.bind(blocker,aw.key.tenant)
            expect("revoke_lock_held",blocker.execute("UPDATE snapshot_v1.role_attempt_grant SET active=false,kill_switch_clear=false WHERE job_id=%s",(aw.key.job_id,)).rowcount,1)
            pending=pool.submit(waiting.claim,AttemptBinding(aw,wh));deadline=time.monotonic()+2;blocked=False
            with pg.admin_connect(pg.DB) as admin:
                while time.monotonic()<deadline:
                    blocked=admin.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='role_attempt_runtime' AND wait_event_type='Lock')").fetchone()[0]
                    if blocked or pending.done():break
                    time.sleep(.025)
            expect("real_revocation_lock_wait",blocked,True)
        expect("revoked_waiting_claim_denied",pending.result(timeout=8),None)
    expect("revoked_no_attempt_row",attempt_row(aw),None)
    auditfail,af,_,_=make("audit-fail");fh=h("audit-fail-r")
    audit_setup(auditfail,af,fh);cf=auditfail.claim(AttemptBinding(af,fh))
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("CREATE FUNCTION public.attempt_audit_abort() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END; $$")
        conn.execute("CREATE TRIGGER attempt_audit_abort BEFORE INSERT ON snapshot_v1.role_attempt_audit FOR EACH ROW EXECUTE FUNCTION public.attempt_audit_abort()")
    try:
        expect("presend_atomic_audit_failure",auditfail.audit(AuditEvent("PRESEND","AUTHORIZED",fh)),False)
        expect("presend_transition_rolled_back",attempt_row(af)[0],"CLAIMED")
    finally:
        with pg.admin_connect(pg.DB) as conn:
            conn.execute("DROP TRIGGER attempt_audit_abort ON snapshot_v1.role_attempt_audit")
            conn.execute("DROP FUNCTION public.attempt_audit_abort()")
    expect("definitely_not_sent_terminal",auditfail.finish(cf,AttemptBinding(af,fh),Completion(State.NOT_SENT,fh,None,None,None,None)),State.NOT_SENT)
    def denied(name,role,stmt):
        with db(role) as conn:
            pg.bind(conn,"Lale")
            try:conn.execute(stmt)
            except Exception as e:expect(name,e.sqlstate,"42501");conn.rollback()
            else:raise AssertionError(name)
    denied("runtime_no_direct_attempt_mutation","role_attempt_runtime","DELETE FROM snapshot_v1.role_attempt")
    denied("fixture_no_direct_grant_update","role_attempt_fixture_seed","UPDATE snapshot_v1.role_attempt_grant SET active=true")
    denied("reviewer_no_raw_attempt_access","role_attempt_audit_review","SELECT * FROM snapshot_v1.role_attempt")
    denied("runtime_no_budget_mutation","role_attempt_runtime","UPDATE snapshot_v1.budget SET held=0")
    with pg.admin_connect(pg.DB) as conn:
        expect("no_raw_output_storage",conn.execute("""SELECT count(*) FROM information_schema.columns WHERE table_schema='snapshot_v1'
              AND table_name='role_attempt' AND (column_name LIKE '%bytes%' OR column_name LIKE '%content%' OR data_type='bytea')""").fetchone()[0],0)
    # Production-shaped authority is explicit and independently approved.
    # The real HTTPS adapter is injected with a synthetic transport callback;
    # no network, actual credentials or charge is exercised.
    from internal.skills.openai_transport import OpenAIResponsesTransport,_payload
    from internal.skills.production_receipt import ProductionUsageReviewer
    # Real 017 fixture admin consent, stable browser pointer and encrypted key.
    from internal.vault.customer_keys import VaultCipher,VaultAdminRepository,VaultSessionBinding,ProviderMode,TenantKeyResolver
    from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest as session_digest
    from internal.contracts.service import Response
    session=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database=pg.DB)
    token=session.issue(VerifiedIdentity("Lale","Okur",True))
    if type(token) is not str:raise AssertionError("vault session fixture")
    bd=sha256(b"production-vault-browser").digest();sd=session_digest(token)
    with db("browser_session_runtime") as conn:
        expect("vault_browser_bootstrap",conn.execute("SELECT * FROM snapshot_v1.browser_session_apply('bootstrap',%s,NULL,NULL)",(bd,)).fetchone(),(0,None))
        expect("vault_browser_begin",conn.execute("SELECT * FROM snapshot_v1.browser_session_apply('begin',%s,0,NULL)",(bd,)).fetchone(),(1,None))
        expect("vault_browser_commit",conn.execute("SELECT * FROM snapshot_v1.browser_session_apply('commit',%s,1,%s)",(bd,sd)).fetchone(),(1,sd))
    with db("vault_admin_issuer") as conn:
        pg.bind(conn,"Lale");conn.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES('Lale','Okur',clock_timestamp()+interval '1 hour',true)")
    vcipher=VaultCipher(lambda _:b"z"*32,"fixture-v1")
    vrepo=VaultAdminRepository(factory("vault_writer"),vcipher,expected_database=pg.DB,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    vbinding=VaultSessionBinding(bd,1,sd);vctx=Context("Lale","Okur",True)
    expect("actual_tenant_key_rotate_blank_cap",vrepo.handle(vctx,"rotate",{"apiKey":"sk-synthetic-provider-never-sent","monthlyCapMinor":None},vbinding),Response(200,{"configured":True}))
    with pg.admin_connect(pg.DB) as conn:
        vref=conn.execute("SELECT key_ref FROM snapshot_v1.customer_api_vault WHERE tenant_id='Lale'").fetchone()[0]
    production,ap,preq,pvals=make("production",production=True)
    expect("production_no_approval_denied",production.current(ap.key),None)
    def approved_evidence(key,artifact_id):
        ref=next(item for item in ap.role_job.inputs if item.id==artifact_id)
        return ApprovedEvidence(key.tenant,ref.id,ref.digest,ref.kind.encode(),True,"openai",ap.scope_grant_id)
    # Isolated approval preparation uses reviewed exact inputs and schema only.
    preview=fixture.build(audit=lambda _:True,evidence=approved_evidence,model_routes={"gpt-primary":frozenset({"gpt-approved-test"})})
    _,request=preview._prepare(ap.key,ap)
    payload=h(_payload(request).decode("ascii"))
    with db("production_provider_approver") as conn:
        pg.bind(conn,ap.key.tenant)
        conn.execute("""INSERT INTO snapshot_v1.production_provider_approval
          (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,clock_timestamp()+interval '45 seconds')""",
          (ap.key.tenant,ap.key.subject,ap.key.job_id,ap.key.lease_generation,_digest(ap),ap.model,request.request_sha256,payload,h("approved-config"),vref))
    expect("production_blank_cap_denies_current",production.current(ap.key),None)
    with db("owner_spend_approver") as conn:
        conn.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES(%s,1000,%s)",(production_period,h("fixture verified server charge")))
    expect("actual_explicit_monthly_cap",vrepo.handle(vctx,"cap",{"monthlyCapMinor":100},vbinding),Response(200,{"configured":True}))
    # Actual DB denies impossible pre-send quote and excessive approved input
    # even though a canonical hold and independent approval row exist.
    for name,approved_tokens,cap in (("overquote",1000,1),("oversized-input",1001,10000)):
        bad,ab,_,_=make(name,production=True)
        with db("production_provider_approver") as conn:
            pg.bind(conn,ab.key.tenant)
            conn.execute("""INSERT INTO snapshot_v1.production_provider_approval
              (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,
               approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
              VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1000000,1000000,%s,clock_timestamp()+interval '45 seconds')""",
              (ab.key.tenant,ab.key.subject,ab.key.job_id,ab.key.lease_generation,_digest(ab),ab.model,h(name+"request"),h(name+"body"),h("approved-config"),vref,approved_tokens,cap))
        expect(name+"_database_current_denied",bad.current(ab.key),None)
        expect(name+"_no_attempt",attempt_row(ab),None)
    expect("production_approved_current",production.current(ap.key),ap)
    resolver=TenantKeyResolver(production,vcipher,ap.key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    expect("no_credential_before_consumed_permit",resolver(vref,h("approved-config")),None)
    expect("production_no_presend_permit",production.consume_dispatch(request,payload),None)
    with pg.admin_connect(pg.DB) as conn:
        expiry_value,expiry_epoch=conn.execute("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()+interval '25 seconds' WHERE tenant_id='Lale' AND subject='Okur' RETURNING expires_at,floor(extract(epoch FROM expires_at))::bigint").fetchone()
    wrong_hash=h("wrong-production-request")
    audit_setup(production,ap,wrong_hash)
    expect("production_wrong_request_claim_denied",production.claim(AttemptBinding(ap,wrong_hash)),None)
    calls=[]
    def fake_openai_once(body,credential,timeout):
        expect("exact_decrypted_tenant_fixture_key",credential,"sk-synthetic-provider-never-sent")
        calls.append(h(body.decode("ascii")))
        return json.dumps({"id":"resp_fixture_prod","status":"completed","model":ap.model,
          "output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":fixture.transport_reply.raw_reply.decode()}]}],
          "usage":{"input_tokens":10,"output_tokens":5}}).encode()
    review=ProductionUsageReviewer(factory("production_usage_reviewer"),ap.key,lambda evidence:Usage(evidence.input_tokens,evidence.output_tokens,12),expected_database=pg.DB)
    def exact_permit(req,digest):
        expect("production_wrong_payload_denied",production.consume_dispatch(req,h("wrong-payload")),None)
        permit=production.consume_dispatch(req,digest)
        expect("production_permit_includes_queue_expiry",permit.deadline,expiry_epoch)
        # Simulate a queue grant expiring during a credential-resolution delay
        # in isolated fixture; recheck must refuse the existing durable permit.
        with pg.admin_connect(pg.DB) as conn:
            conn.execute("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id='Lale' AND subject='Okur'")
        expect("production_expired_queue_grant_reverify_denied",production.reverify_dispatch(req,digest),None)
        # Restore only the historical fixture grant to exercise positive path.
        with pg.admin_connect(pg.DB) as conn:
            conn.execute("UPDATE snapshot_v1.queue_grant SET expires_at=%s WHERE tenant_id='Lale' AND subject='Okur'",(expiry_value,))
        return permit
    excess_review=ProductionUsageReviewer(factory("production_usage_reviewer"),ap.key,
       lambda evidence:Usage(evidence.input_tokens,evidence.output_tokens,2001),expected_database=pg.DB)
    cap_review=ProductionUsageReviewer(factory("production_usage_reviewer"),ap.key,
       lambda evidence:Usage(evidence.input_tokens,evidence.output_tokens,10001),expected_database=pg.DB)
    def verify_exact(evidence):
        expect("actual_over_quote_receipt_denied",excess_review(evidence),None)
        expect("actual_over_owner_cap_receipt_denied",cap_review(evidence),None)
        return review(evidence)
    transport=OpenAIResponsesTransport(consume_permit=exact_permit,reverify_permit=production.reverify_dispatch,token_count=lambda *_:100,resolve_credential=resolver,
       verify_usage=verify_exact,allowed_models=frozenset({ap.model}),enabled=True,send_once=fake_openai_once)
    coord=fixture.build(current=production.current,claim=production.claim,finish=production.finish,audit=production.audit,
       evidence=approved_evidence,transport=transport,clock=time.time,model_routes={"gpt-primary":frozenset({ap.model})})
    prod_result=coord.execute(ap.key)
    expect("production_mock_provider_success_review_pending",prod_result.state,State.REVIEW_PENDING)
    expect("production_exact_body_one_send",calls,[payload])
    expect("production_verified_usage_persisted",attempt_row(ap),("REVIEW_PENDING",prod_result.output_sha256,10,5,12))
    expect("production_permit_single_use",production.consume_dispatch(request,payload),None)
    expect("production_no_auto_retry",coord.execute(ap.key).state,State.DENIED)
    expect("production_no_second_transport",len(calls),1)
    expect("production_receipt_does_not_settle",hold_state(ap),"HELD")
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()+interval '1 hour' WHERE tenant_id='Lale' AND subject='Okur'")
    # Separate production-shaped attempt: exact permit consumed, normalized
    # completion proposed but independent usage receipt deliberately absent.
    absent,amiss,_,missing_vals=make("production-missing-receipt",production=True)
    def missing_evidence(key,artifact_id):
        ref=next(item for item in amiss.role_job.inputs if item.id==artifact_id)
        return ApprovedEvidence(key.tenant,ref.id,ref.digest,ref.kind.encode(),True,"openai",amiss.scope_grant_id)
    preview2=fixture.build(audit=lambda _:True,evidence=missing_evidence,model_routes={"gpt-primary":frozenset({amiss.model})})
    _,request2=preview2._prepare(amiss.key,amiss)
    payload2=h(_payload(request2).decode("ascii"))
    with db("production_provider_approver") as conn:
        pg.bind(conn,amiss.key.tenant)
        conn.execute("""INSERT INTO snapshot_v1.production_provider_approval
          (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,clock_timestamp()+interval '45 seconds')""",
          (amiss.key.tenant,amiss.key.subject,amiss.key.job_id,amiss.key.lease_generation,_digest(amiss),amiss.model,request2.request_sha256,payload2,h("approved-config"),vref))
    cmiss,bmiss=claim_send(absent,amiss,request2.request_sha256)
    expect("production_missing_receipt_permit_consumed",absent.consume_dispatch(request2,payload2) is not None,True)
    # Old PRESEND cannot resolve under a replacement lease even if a new
    # independently approved grant deliberately uses the same request/body.
    replacement_key=replace(amiss.key,lease_generation=2)
    replacement_reserve="r-stale-replacement"
    expect("replacement_distinct_hold",budget.reserve(bctx,Request(replacement_reserve,"operating",production_period,"USD",1),enabled=True).reason,"reserved")
    replacement=replace(amiss,key=replacement_key,reservation_id=replacement_reserve,scope_grant_id="scope-replacement",idempotency_key="idem-replacement")
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("UPDATE snapshot_v1.queue_job SET generation=2 WHERE tenant_id=%s AND subject=%s AND request_key=%s",(amiss.key.tenant,amiss.key.subject,amiss.key.job_id))
    vals=dict(missing_vals,lease_generation=2,reservation_id=replacement_reserve,scope_grant_id=replacement.scope_grant_id,idempotency_key=replacement.idempotency_key,authority_sha256=_digest(replacement))
    with db("production_grant_issuer") as conn:
        pg.bind(conn,amiss.key.tenant)
        conn.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(["%s"]*len(_COLUMNS))+")",tuple(vals[k] for k in _COLUMNS))
    with db("production_provider_approver") as conn:
        pg.bind(conn,amiss.key.tenant)
        conn.execute("""INSERT INTO snapshot_v1.production_provider_approval
          (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
          VALUES(%s,%s,%s,2,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,clock_timestamp()+interval '45 seconds')""",
          (amiss.key.tenant,amiss.key.subject,amiss.key.job_id,_digest(replacement),replacement.model,request2.request_sha256,payload2,h("approved-config"),vref))
    replacement_repo=RoleAttemptRepository(factory("role_attempt_runtime"),replacement_key,lambda _:replacement.role_job,expected_database=pg.DB,production_mode=True)
    expect("replacement_current_grant_fixture",replacement_repo.current(replacement_key),replacement)
    replacement_resolver=TenantKeyResolver(replacement_repo,vcipher,replacement_key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    expect("old_presend_cannot_resolve_replacement_lease",replacement_resolver(vref,h("approved-config")),None)
    # Fixture restore only; real production never rewinds lease generation.
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("UPDATE snapshot_v1.queue_job SET generation=1 WHERE tenant_id=%s AND subject=%s AND request_key=%s",(amiss.key.tenant,amiss.key.subject,amiss.key.job_id))
    out=b'{"fixture":"missing-receipt"}';out_sha=sha256(out).hexdigest()
    expect("production_missing_receipt_precommit",absent.audit(AuditEvent("PRECOMMIT","REVIEW_PENDING",request2.request_sha256,out_sha)),True)
    expect("production_missing_receipt_finish_unknown",absent.finish(cmiss,bmiss,Completion(State.REVIEW_PENDING,
       request2.request_sha256,out_sha,out,h("missing-raw"),Usage(10,5,12))),State.UNKNOWN_EXTERNAL)
    expect("production_missing_receipt_no_output",attempt_row(amiss)[:2],("UNKNOWN_EXTERNAL",None))
    expect("production_missing_receipt_unknown_hold",hold_state(amiss),"UNKNOWN_EXTERNAL")
    # Actual worker process loop on a dedicated scope. Only the disposable
    # fixture can mint 012 synthetic grants; never in production launch.
    worker_name="runtime-worker-fixture"
    expect("worker_job_queued",queue.submit(Context("Çam","Okur",True,True),worker_name),Submission.COMMITTED)
    worker_calls=[];worker_authorities=[]
    def factory_for_claim(key):
        repo,authority,_,_=make(worker_name,tenant="Çam",claimed_key=key)
        worker_authorities.append(authority)
        def approved_evidence(k,artifact_id):
            ref=next(x for x in authority.role_job.inputs if x.id==artifact_id)
            return ApprovedEvidence(k.tenant,ref.id,ref.digest,ref.kind.encode(),True,"openai",authority.scope_grant_id)
        def deterministic_transport(request):
            worker_calls.append(request.request_sha256)
            return fixture.transport_reply
        return fixture.build(current=repo.current,claim=repo.claim,finish=repo.finish,audit=repo.audit,
            evidence=approved_evidence,transport=deterministic_transport,clock=time.time,
            model_routes={"gpt-primary":frozenset({"gpt-fixture-only"})})
    scope=WorkerScope("Çam","Okur",worker)
    disabled_worker=QueueWorker(queue,scope,ready=lambda:False,coordinator_for=factory_for_claim,receipt_confirmed=lambda *_:False)
    expect("worker_prerequisite_hold",disabled_worker.run(Event()),Tick.HOLD)
    def queue_state():
        with pg.admin_connect(pg.DB) as conn:
            return conn.execute("""SELECT state,generation,draft_sha256 FROM snapshot_v1.queue_job
                WHERE tenant_id='Çam' AND subject='Okur' AND request_key=%s""",(worker_name,)).fetchone()
    expect("worker_hold_no_claim",queue_state(),("PLANNED",0,None))
    actual_worker=QueueWorker(queue,scope,ready=lambda:True,coordinator_for=factory_for_claim,receipt_confirmed=lambda *_:False)
    expect("worker_real_attempt_without_content_not_promoted",actual_worker.run(Event()),Tick.NOT_PROMOTED)
    expect("worker_exactly_one_transport",len(worker_calls),1)
    expect("worker_persisted_attempt",attempt_row(worker_authorities[0])[0],"REVIEW_PENDING")
    expect("worker_digest_only_no_queue_promotion",queue_state(),("RUNNING",1,None))
    # No real provider or completion receipt exists; expire only this
    # isolated fixture lease and prove conservative reconciliation.
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("""UPDATE snapshot_v1.queue_job SET lease_until=statement_timestamp()-interval '1 second'
          WHERE tenant_id='Çam' AND subject='Okur' AND request_key=%s""",(worker_name,))
    expect("worker_sweep_does_not_retry",actual_worker.tick(),Tick.IDLE)
    expect("worker_unknown_terminal",queue_state(),("UNKNOWN_EXTERNAL",1,None))
    expect("worker_no_second_transport",len(worker_calls),1)
    quarantine,aq,_,_=make("recovery")
    qh=h("recovery-request");cq,bq=claim_send(quarantine,aq,qh)
    op=RecoveryQuarantine(factory("recovery_operator"),expected_database=pg.DB)
    expect("recovery_quarantine",op.quarantine(),True)
    expect("quarantine_blocks_current",quarantine.current(aq.key),None)
    expect("quarantine_unknown_terminal",quarantine.finish(cq,bq,Completion(State.UNKNOWN_EXTERNAL,qh,None,None,None,Usage(1,0,2))),State.UNKNOWN_EXTERNAL)
    expect("quarantine_unknown_hold",hold_state(aq),"UNKNOWN_EXTERNAL")
    with db("snapshot_owner") as conn:
        expect("idempotent_012",migrate(conn,expected_database=pg.DB)["applied"],[])
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"checks":checks,"failed":[]}))
if __name__=="__main__":
    try:main()
    except AttemptUnavailable as e:
        cause=e.__context__
        # This harness uses only fixed synthetic fixture data. Preserve the
        # DB SQLSTATE and exact synthetic SQL diagnostic for CI triage without
        # changing the sanitized production-facing repository exception.
        print(json.dumps({"synthetic_sqlstate":getattr(cause,"sqlstate",None),
            "synthetic_primary":getattr(getattr(cause,"diag",None),"message_primary",None),
            "synthetic_context":getattr(getattr(cause,"diag",None),"context",None)}),file=sys.stderr)
        raise
