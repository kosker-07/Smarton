"""Disposable PG16: provider harness flow repeated on deepseek_full_context_v1, plus context limit cases."""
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
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor","owner_password_runtime")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name)
        checks.append(name)
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    with db("snapshot_owner") as conn:
        expect("canonical_018",migrate(conn,expected_database=pg.DB)["applied"][-1],"018_tenant_onboarding")
    pg.seed()
    fixture=Spy();worker="fixture-worker"
    for t in ("Lale","Çam"):
        with db("snapshot_seed") as conn:
            pg.bind(conn,t)
            conn.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_GM',true)",(t,worker))
            conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,'Okur',true,statement_timestamp()+interval '1 hour')",(t,))
    with db("snapshot_owner") as conn:
        conn.execute((pg.ROOT/"internal/db/owner_password_v1.sql").read_text(),prepare=False)
        conn.execute((pg.ROOT/"internal/db/deepseek_strategy_v1.proposal.sql").read_text(),prepare=False)
        conn.execute((pg.ROOT/"internal/db/deepseek_full_context_v1.proposal.sql").read_text(),prepare=False)
    queue=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"))
    budget=BudgetAuthority(factory("budget_runtime"),factory("budget_receipt_issuer"),factory("budget_reconciler"),expected_database=pg.DB)
    period=date(2026,12,1)
    with pg.admin_connect(pg.DB) as conn:
        production_period=conn.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    if production_period!=period:
        with db("snapshot_seed") as conn:
            pg.bind(conn,"Lale");conn.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Lale','operating',%s,'USD',100)",(production_period,))
    def make(name,*,tenant="Lale",cents=1,microusd=None,ttl=50,production=False,claimed_key=None,deepseek=False,limits=None):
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
            model="deepseek-flash" if deepseek else "gpt-approved-test" if production else "gpt-fixture-only",provider="deepseek" if deepseek else "openai",policy_version="gm-strategy-v2" if deepseek else fixture.auth.policy_version,reserved_microusd=cents*10000 if microusd is None else microusd)
        if limits:a=replace(a,max_input_tokens=limits[0],max_output_tokens=limits[1])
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
        repo=RoleAttemptRepository(factory("role_attempt_runtime"),key,lambda _:job,expected_database=pg.DB,fixture_mode=not production,production_mode=production,provider_mode="deepseek" if deepseek else "openai")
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

    with db("owner_password_runtime") as conn:
        expect("owner_password_enrollment_unchanged",conn.execute("SELECT owner_password_v1.enroll(%s,%s)",(b"s"*32,b"v"*32)).fetchone(),(True,))
        expect("owner_password_session_issue_unchanged",conn.execute("SELECT owner_password_v1.issue_session(%s)",(b"d"*32,)).fetchone(),(True,))
    from internal.vault.deepseek_keys import DeepSeekCipher,DeepSeekKeyResolver,DeepSeekVaultAdminRepository
    from internal.vault.customer_keys import VaultCipher,VaultAdminRepository,VaultSessionBinding,ProviderMode,TenantKeyResolver
    from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest as session_digest
    from internal.contracts.service import Response
    from internal.skills import deepseek_strategy_transport as ds
    from internal.skills.production_receipt import ProductionUsageReviewer
    from internal.skills.openai_transport import OpenAIResponsesTransport,_payload as openai_payload
    from unittest.mock import patch
    from test_gm_strategy_output import draft
    secret="sk-fixture-deepseek-never-real"
    cipher=DeepSeekCipher(lambda _:b"y"*32,"fixture-ds-v1")
    session=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database=pg.DB)
    token=session.issue(VerifiedIdentity("Lale","Okur",True));bd=sha256(b"deepseek-fixture-browser").digest();sd=session_digest(token)
    with db("browser_session_runtime") as conn:
        expect("browser_bootstrap",conn.execute("SELECT * FROM snapshot_v1.browser_session_apply('bootstrap',%s,NULL,NULL)",(bd,)).fetchone(),(0,None))
        expect("browser_begin",conn.execute("SELECT * FROM snapshot_v1.browser_session_apply('begin',%s,0,NULL)",(bd,)).fetchone(),(1,None))
        expect("browser_commit",conn.execute("SELECT * FROM snapshot_v1.browser_session_apply('commit',%s,1,%s)",(bd,sd)).fetchone(),(1,sd))
    ctx=Context("Lale","Okur",True);binding=VaultSessionBinding(bd,1,sd)
    writer=DeepSeekVaultAdminRepository(factory("vault_writer"),cipher,expected_database=pg.DB,enabled=True)
    with db("owner_spend_approver") as conn:
        conn.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES(%s,1000,%s)",(production_period,h("server fixture")))
    with db("vault_admin_issuer") as conn:
        pg.bind(conn,"Lale");conn.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES('Lale','Okur',clock_timestamp()+interval '1 hour',true)")
    expect("ordinary_vault_grant_insufficient",writer.handle(ctx,"rotate",{"apiKey":secret,"monthlyCapMinor":100},binding),Response(403))
    open_cipher=VaultCipher(lambda _:b"z"*32,"fixture-openai")
    open_writer=VaultAdminRepository(factory("vault_writer"),open_cipher,expected_database=pg.DB,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    expect("openai_explicit_cap",open_writer.handle(ctx,"rotate",{"apiKey":"sk-fixture-openai-never-real","monthlyCapMinor":100},binding),Response(200,{"configured":True}))
    with db("vault_admin_issuer") as conn:
        pg.bind(conn,"Lale");conn.execute("INSERT INTO snapshot_v1.deepseek_vault_admin_grant VALUES('Lale','Okur',clock_timestamp()+interval '1 hour',true)")
    expect("password_only_owner_cannot_provision",writer.handle(Context("Lale","Okur",False),"rotate",{"apiKey":secret,"monthlyCapMinor":100},binding),Response(403))
    expect("shared_cap_mismatch_denied",writer.handle(ctx,"rotate",{"apiKey":secret,"monthlyCapMinor":101},binding),Response(403))
    expect("explicit_scoped_provision",writer.handle(ctx,"rotate",{"apiKey":secret,"monthlyCapMinor":100},binding),Response(200,{"configured":True}))
    def allocation():
        with pg.admin_connect(pg.DB) as conn:
            return conn.execute("SELECT allocation_minor FROM snapshot_v1.tenant_model_allocation WHERE tenant_id='Lale' AND period_start=%s",(production_period,)).fetchone()[0]
    # Reverse OpenAI writes: an active DeepSeek cap cannot be changed by the
    # old OpenAI endpoint, while disabling/revoking OpenAI preserves its peer.
    expect("openai_lower_conflicting_cap_denied",open_writer.handle(ctx,"cap",{"monthlyCapMinor":99},binding),Response(403))
    expect("openai_higher_conflicting_cap_denied",open_writer.handle(ctx,"rotate",{"apiKey":"sk-fixture-openai-new-never-real","monthlyCapMinor":101},binding),Response(403))
    expect("openai_blank_cap_preserves_deepseek",open_writer.handle(ctx,"cap",{"monthlyCapMinor":None},binding),Response(200,{"configured":True}))
    expect("shared_allocation_after_openai_blank",allocation(),100)
    expect("openai_revoke_preserves_deepseek",open_writer.handle(ctx,"revoke",{},binding),Response(200,{"configured":False}))
    expect("shared_allocation_after_openai_revoke",allocation(),100)
    expect("openai_blank_rotate_preserves_deepseek",open_writer.handle(ctx,"rotate",{"apiKey":"sk-fixture-openai-blank-never-real","monthlyCapMinor":None},binding),Response(200,{"configured":True}))
    expect("shared_allocation_after_openai_blank_rotate",allocation(),100)
    expect("openai_restore_equal_cap",open_writer.handle(ctx,"cap",{"monthlyCapMinor":100},binding),Response(200,{"configured":True}))
    expect("deepseek_revoke_preserves_openai",writer.handle(ctx,"revoke",{},binding),Response(200,{"configured":False}))
    expect("shared_allocation_after_deepseek_revoke",allocation(),100)
    with pg.admin_connect(pg.DB) as conn:
        expect("deepseek_revoked_cipher_wiped_generation_advanced",conn.execute("SELECT generation,active,key_ref,nonce,ciphertext,monthly_cap_minor FROM snapshot_v1.deepseek_vault WHERE tenant_id='Lale'").fetchone(),(2,False,None,None,None,None))
    expect("deepseek_restore_equal_cap",writer.handle(ctx,"rotate",{"apiKey":secret,"monthlyCapMinor":100},binding),Response(200,{"configured":True}))
    # Cross-provider concurrent mutation, distinct CAS and same serialized allocation.
    admin_barrier=Barrier(2)
    def open_blank():
        admin_barrier.wait(timeout=5);return open_writer.handle(ctx,"cap",{"monthlyCapMinor":None},binding)
    def ds_rotate():
        admin_barrier.wait(timeout=5);return writer.handle(ctx,"rotate",{"apiKey":secret,"monthlyCapMinor":100},binding)
    with ThreadPoolExecutor(max_workers=2) as ex:
        w1,w2=ex.submit(open_blank),ex.submit(ds_rotate)
        expect("concurrent_provider_writes_both_preserve_allocation",(w1.result(timeout=12),w2.result(timeout=12)),(Response(200,{"configured":True}),Response(200,{"configured":True})))
    expect("shared_allocation_after_concurrent_admin",allocation(),100)
    expect("restore_openai_equal_cap_after_concurrency",open_writer.handle(ctx,"cap",{"monthlyCapMinor":100},binding),Response(200,{"configured":True}))
    from internal.vault.deepseek_keys import DeepSeekCiphertext
    with pg.admin_connect(pg.DB) as conn:
        row=conn.execute("SELECT key_ref,generation,encryption_key_version,nonce,ciphertext FROM snapshot_v1.deepseek_vault WHERE tenant_id='Lale'").fetchone()
        open_ref=conn.execute("SELECT key_ref FROM snapshot_v1.customer_api_vault WHERE tenant_id='Lale'").fetchone()[0]
        expect("one_shared_allocation",conn.execute("SELECT allocation_minor FROM snapshot_v1.tenant_model_allocation WHERE tenant_id='Lale' AND period_start=%s",(production_period,)).fetchone(),(100,))
    enc=DeepSeekCiphertext(*row)
    expect("cipher_no_plaintext",secret.encode() not in enc.ciphertext,True)
    try:cipher.decrypt("Çam",enc)
    except Exception:checks.append("cipher_cross_tenant_denied")
    else:raise AssertionError("wrong tenant")
    cfg=h("deepseek-reviewed-config");tok=h("synthetic-tokenizer-fixture");price=h("synthetic-price-review-fixture")
    with db("production_provider_approver") as conn:
        pg.bind(conn,"Lale");conn.execute("INSERT INTO snapshot_v1.deepseek_execution_configuration VALUES('Lale',%s,%s,%s,%s,clock_timestamp()+interval '1 hour',true)",(cfg,tok,price,ds.RATE))
    def setup_job(name,*,cents=1,limits=None,approved=1000,owner_cap=10000,current=True):
        repo,a,reserve,vals=make(name,production=True,deepseek=True,cents=cents,limits=limits)
        expect(name+"_no_approval",repo.current(a.key),None)
        def evidence(key,ident):
            e=next(i for i in a.role_job.inputs if i.id==ident)
            return ApprovedEvidence(key.tenant,e.id,e.digest,e.kind.encode(),True,"deepseek",a.scope_grant_id)
        preview=fixture.build(current=repo.current,evidence=evidence,audit=lambda _:True,provider="deepseek",enable_gm_strategy_v2=True,model_routes={"gpt-primary":frozenset({ds.MODEL})})
        _,request=preview._prepare(a.key,a);payload=ds._sha(ds._payload(request))
        with db("production_provider_approver") as conn:
            pg.bind(conn,a.key.tenant)
            conn.execute("""INSERT INTO snapshot_v1.production_provider_approval
                (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
                VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,300000,1200000,%s,clock_timestamp()+interval '40 seconds')""",
                (a.key.tenant,a.key.subject,a.key.job_id,a.key.lease_generation,_digest(a),a.model,request.request_sha256,payload,cfg,enc.ref,approved,owner_cap))
        expect(name+"_provider_alone_insufficient",repo.current(a.key),None)
        with db("production_provider_approver") as conn:
            pg.bind(conn,a.key.tenant)
            conn.execute("INSERT INTO snapshot_v1.deepseek_approval VALUES(%s,%s,%s,%s,%s,%s,clock_timestamp()+interval '40 seconds',true)",(a.key.tenant,a.key.subject,a.key.job_id,a.key.lease_generation,enc.generation,[e.sha256 for e in request.evidence]))
        expect(name+"_exact_current",repo.current(a.key),a if current else None)
        return repo,a,request,payload,evidence
    repo,a,request,payload,evidence=setup_job("ds-real")
    resolver=DeepSeekKeyResolver(repo,cipher,enabled=True)
    expect("key_before_consume_denied",resolver(enc.ref,cfg),None)
    expect("permit_before_claim_denied",repo.consume_dispatch(request,payload),None)
    calls=[]
    def fake(body,key,timeout,presend):
        expect("exact_key_after_committed_consume",key,secret)
        presend()
        expect("post_tls_presend_cannot_replay",repo.reverify_dispatch(request,payload),None)
        expect("key_after_presend_denied",resolver(enc.ref,cfg),None)
        calls.append(ds._sha(body))
        return json.dumps({"id":"fixture-ds-real","model":ds.MODEL,"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":json.dumps(draft(fixture))}}],"usage":{"prompt_tokens":100,"completion_tokens":100,"total_tokens":200}}).encode()
    reviewer=ProductionUsageReviewer(factory("production_usage_reviewer"),a.key,lambda x:Usage(x.input_tokens,x.output_tokens,x.upper_bound_microusd),expected_database=pg.DB,provider_mode="deepseek",provider_marker=True)
    transport=ds.DeepSeekStrategyTransport(repo.consume_dispatch,repo.reverify_dispatch,resolver,reviewer,lambda body,model,config:ds.TokenCountEvidence(ds._sha(body),config,tok,100),True,time.time)
    coord=fixture.build(current=repo.current,evidence=evidence,claim=repo.claim,finish=repo.finish,audit=repo.audit,transport=transport,clock=time.time,provider="deepseek",enable_gm_strategy_v2=True,model_routes={"gpt-primary":frozenset({ds.MODEL})})
    with patch.object(ds,"_send",fake):
        out=coord.execute(a.key)
        expect("actual_pg_mock_only_gm_draft",out.state,State.REVIEW_PENDING)
        expect("duplicate_denied",coord.execute(a.key).state,State.DENIED)
    expect("one_mock_request",calls,[payload])
    expect("bounded_usage_persisted",attempt_row(a),("REVIEW_PENDING",out.output_sha256,100,100,150))
    expect("invoice_settlement_not_fabricated",hold_state(a),"HELD")
    cross,ac,reqc,pc,ec=setup_job("ds-cross-tenant")
    cross_coord=fixture.build(current=cross.current,evidence=lambda k,i:replace(ec(k,i),tenant="Çam"),claim=cross.claim,finish=cross.finish,audit=cross.audit,transport=lambda _:(_ for _ in ()).throw(AssertionError("unexpected transport")),clock=time.time,provider="deepseek",enable_gm_strategy_v2=True,model_routes={"gpt-primary":frozenset({ds.MODEL})})
    expect("cross_tenant_evidence_denied",cross_coord.execute(ac.key).state,State.DENIED)
    # OpenAI and DeepSeek can each reserve their own canonical hold under ONE allocation.
    oprepo,ao,opreserve,_=make("openai-coexist",production=True)
    def oe(k,i):
        e=next(x for x in ao.role_job.inputs if x.id==i);return ApprovedEvidence(k.tenant,e.id,e.digest,e.kind.encode(),True,"openai",ao.scope_grant_id)
    _,orq=fixture.build(evidence=oe,audit=lambda _:True,model_routes={"gpt-primary":frozenset({ao.model})})._prepare(ao.key,ao)
    opay=ds._sha(openai_payload(orq))
    with db("production_provider_approver") as conn:
        pg.bind(conn,"Lale");conn.execute("""INSERT INTO snapshot_v1.production_provider_approval
        (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
        VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,clock_timestamp()+interval '40 seconds')""",(ao.key.tenant,ao.key.subject,ao.key.job_id,ao.key.lease_generation,_digest(ao),ao.model,orq.request_sha256,opay,h("openai-reviewed"),open_ref))
    expect("openai_coexist_current",oprepo.current(ao.key),ao)
    od,ad,reqd,pd,ed=setup_job("ds-coexist")
    co,bo=claim_send(oprepo,ao,orq.request_sha256);cd,bd2=claim_send(od,ad,reqd.request_sha256)
    with ThreadPoolExecutor(max_workers=2) as ex:
        a1=ex.submit(oprepo.consume_dispatch,orq,opay);a2=ex.submit(od.consume_dispatch,reqd,pd)
        expect("both_distinct_dispatches_under_shared_allocation",sum(x is not None for x in (a1.result(timeout=10),a2.result(timeout=10))),2)
    expect("openai_ref_not_deepseek",TenantKeyResolver(oprepo,open_cipher,ao.key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)(enc.ref,h("openai-reviewed")),None)
    expect("deepseek_ref_not_openai",DeepSeekKeyResolver(od,cipher,enabled=True)(open_ref,cfg),None)
    def raw_receipt(cost,tag,denied):
        with db("production_usage_reviewer") as conn:
            pg.bind(conn,"Lale")
            try:
                conn.execute("""INSERT INTO snapshot_v1.production_usage_receipt
                  (tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd,provider)
                  VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,100,100,%s,'deepseek')""",
                  (ad.key.tenant,ad.key.subject,ad.key.job_id,reqd.request_sha256,pd,cfg,h(tag),h(tag+"body"),h(tag+"reply"),cost))
            except Exception as exc:
                if not denied:raise
                expect(tag+"_direct_sql_rejected",exc.sqlstate,"P0001")
                expect(tag+"_specific_guard",exc.diag.message_primary,"deepseek usage unconfirmed")
                conn.rollback()
            else:
                if denied:raise AssertionError(tag)
                checks.append(tag+"_receipt_recorded")
    raw_receipt(150,"before-independent-presend",True)
    expect("coexist_deepseek_presend_committed",od.reverify_dispatch(reqd,pd) is not None,True)
    raw_receipt(149,"forged-lower-than-peak",True)
    raw_receipt(151,"forged-higher-than-peak",True)
    raw_receipt(150,"exact-peak-after-presend",False)
    expect("peak_receipt_is_not_invoice_settlement",hold_state(ad),"HELD")
    with pg.admin_connect(pg.DB) as conn:
        expect("dispatch_exact_config_pins",conn.execute("SELECT tokenizer_sha256,pricing_sha256,rate_version FROM snapshot_v1.deepseek_dispatch_binding WHERE job_id='ds-coexist'").fetchone(),(tok,price,ds.RATE))
    # Provider context limits, marker identity and full-context reservation.
    def rejected(tag,state,fn,message=None):
        try:fn()
        except Exception as exc:
            expect(tag,getattr(exc,"sqlstate",repr(exc)),state)
            if message:expect(tag+"_message",exc.diag.message_primary,message)
        else:raise AssertionError(tag+" accepted")
    rejected("openai_100001_grant_denied","23514",lambda:make("lim-openai",production=True,limits=(100001,1000)))
    rejected("fixture_100001_grant_denied","23514",lambda:make("lim-fixture",limits=(100001,1000)))
    rejected("deepseek_1048577_grant_denied","23514",lambda:make("lim-ds",production=True,deepseek=True,limits=(1048577,4096)))
    rejected("deepseek_4097_output_grant_denied","23514",lambda:make("lim-ds-out",production=True,deepseek=True,limits=(1048576,4097)))
    rejected("deepseek_small_input_4097_output_grant_denied","23514",lambda:make("lim-ds-small",production=True,deepseek=True,limits=(1000,4097)))
    olr,ola,_,_=make("lim-openai-approval",production=True,limits=(100000,1000))
    def wide_openai_approval():
        with db("production_provider_approver") as conn:
            pg.bind(conn,"Lale");conn.execute("""INSERT INTO snapshot_v1.production_provider_approval
            (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,100001,1000000,1000000,10000,clock_timestamp()+interval '40 seconds')""",(*(ola.key.tenant,ola.key.subject,ola.key.job_id,ola.key.lease_generation),_digest(ola),ola.model,h("q"),h("p"),h("c"),open_ref))
    rejected("openai_100001_approval_denied","23514",wide_openai_approval)
    setup_job("ds-full-short-hold",cents=31,limits=(1048576,4096),approved=1048576,owner_cap=310000,current=False)
    fr,fa,frq,fp,_=setup_job("ds-full",cents=32,limits=(1048576,4096),approved=1048576,owner_cap=320000)
    claim_send(fr,fa,frq.request_sha256)
    def forged_dispatch():
        with pg.admin_connect(pg.DB) as conn:
            pg.bind(conn,"Lale");conn.execute("""INSERT INTO snapshot_v1.production_dispatch
            (tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,approved_input_tokens,max_output_tokens,quoted_ceiling_microusd,owner_cap_microusd,reserved_microusd)
            VALUES('Lale','Okur','ds-full',%s,%s,%s,1000,1000,1,320000,320000)""",(frq.request_sha256,fp,cfg))
    rejected("forged_openai_dispatch_marker_denied","P0001",forged_dispatch,"dispatch provider unconfirmed")
    expect("mismatched_payload_dispatch_denied",fr.consume_dispatch(frq,h("other payload")),None)
    permit=fr.consume_dispatch(frq,fp)
    expect("full_context_permit",(permit.approved_input_tokens,permit.owner_cap_microusd),(1048576,320000))
    expect("full_context_replay_denied",fr.consume_dispatch(frq,fp),None)
    with pg.admin_connect(pg.DB) as conn:
        expect("full_context_reserves_319488",conn.execute("SELECT provider,approved_input_tokens,max_output_tokens,quoted_ceiling_microusd FROM snapshot_v1.production_dispatch WHERE job_id='ds-full'").fetchone(),("deepseek",1048576,4096,319488))
        expect("openai_dispatch_marker_default",conn.execute("SELECT provider FROM snapshot_v1.production_dispatch WHERE job_id='openai-coexist'").fetchone(),("openai",))
    def change_marker():
        with pg.admin_connect(pg.DB) as conn:
            pg.bind(conn,"Lale");conn.execute("UPDATE snapshot_v1.production_dispatch SET provider='openai' WHERE job_id='ds-full'")
    rejected("dispatch_marker_immutable","P0001",change_marker,"provider marker immutable")
    expect("full_context_presend",fr.reverify_dispatch(frq,fp) is not None,True)
    def receipt(key,rq,pay,config,inp,out,cost,tag,provider=None):
        with db("production_usage_reviewer") as conn:
            pg.bind(conn,"Lale")
            extra=(",provider",",%s",(provider,)) if provider else ("","",())
            conn.execute("INSERT INTO snapshot_v1.production_usage_receipt(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd"+extra[0]+") VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s"+extra[1]+")",
              (key.tenant,key.subject,key.job_id,rq,pay,config,h(tag),h(tag+"body"),h(tag+"reply"),inp,out,cost,*extra[2]))
    full=(fa.key,frq.request_sha256,fp,cfg)
    rejected("deepseek_receipt_default_marker_denied","23503",lambda:receipt(*full,100,100,150,"full-default"))
    rejected("deepseek_receipt_over_context_denied","23514",lambda:receipt(*full,1048000,4096,319316,"full-over","deepseek"))
    rejected("deepseek_receipt_wrong_peak_denied","P0001",lambda:receipt(*full,1000,10,311,"full-low","deepseek"),"deepseek usage unconfirmed")
    receipt(*full,1000,10,312,"full-ok","deepseek");checks.append("smaller_mock_receipt_accepted")
    rejected("second_receipt_denied","23505",lambda:receipt(*full,1000,10,312,"full-again","deepseek"))
    expect("full_context_receipt_not_settlement",hold_state(fa),"HELD")
    opn=(ao.key,orq.request_sha256,opay,h("openai-reviewed"))
    rejected("openai_receipt_deepseek_marker_denied","23503",lambda:receipt(*opn,100,100,200,"open-forged","deepseek"))
    receipt(*opn,100,100,200,"open-ok");checks.append("openai_receipt_unchanged")
    # Race two oversized same-allocation requests; at most one can reserve.
    def budget_race(label):
        barrier.wait(timeout=5);return budget.reserve(Context("Lale","Okur",True,True),Request(label,"operating",production_period,"USD",amount),enabled=True).reason
    # Run after all other reservations below so this cap check cannot starve tests.
    bad,ab,reqb,pb,_=setup_job("ds-revoke")
    cb,bb=claim_send(bad,ab,reqb.request_sha256)
    barrier=Barrier(2)
    def race():
        barrier.wait(timeout=5);return bad.consume_dispatch(reqb,pb)
    with ThreadPoolExecutor(max_workers=2) as ex:
        x,y=ex.submit(race),ex.submit(race)
        expect("actual_concurrent_one_dispatch",sum(v is not None for v in (x.result(timeout=12),y.result(timeout=12))),1)
    with db("production_provider_revoker") as conn:
        pg.bind(conn,"Lale");conn.execute("UPDATE snapshot_v1.deepseek_approval SET active=false WHERE job_id='ds-revoke'")
    expect("revocation_presend_denied",bad.reverify_dispatch(reqb,pb),None)
    expect("revocation_key_denied",DeepSeekKeyResolver(bad,cipher,enabled=True)(enc.ref,cfg),None)
    def bad_response(label,response_id,expected):
        rr,aa,rq,pp,ee=setup_job(label)
        rv=ProductionUsageReviewer(factory("production_usage_reviewer"),aa.key,lambda x:Usage(x.input_tokens,x.output_tokens,x.upper_bound_microusd),expected_database=pg.DB,provider_mode="deepseek",provider_marker=True)
        tt=ds.DeepSeekStrategyTransport(rr.consume_dispatch,rr.reverify_dispatch,DeepSeekKeyResolver(rr,cipher,enabled=True),rv,lambda body,model,config:ds.TokenCountEvidence(ds._sha(body),config,tok,100),True,time.time)
        cc=fixture.build(current=rr.current,evidence=ee,claim=rr.claim,finish=rr.finish,audit=rr.audit,transport=tt,clock=time.time,provider="deepseek",enable_gm_strategy_v2=True,model_routes={"gpt-primary":frozenset({ds.MODEL})})
        def wire(body,key,timeout,presend):
            presend()
            return json.dumps({"id":response_id,"model":ds.MODEL,"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":json.dumps(draft(fixture))}}],"usage":{"prompt_tokens":100,"completion_tokens":100,"total_tokens":200}}).encode()
        with patch.object(ds,"_send",wire):expect(label+"_denied",cc.execute(aa.key).state,expected)
        expect(label+"_no_output",attempt_row(aa)[1],None)
        expect(label+"_held_unknown",hold_state(aa),"UNKNOWN_EXTERNAL")
    bad_response("ds-duplicate-response","fixture-ds-real",State.UNKNOWN_EXTERNAL)
    bad_response("ds-malformed-response","bad\nresponse",State.UNKNOWN_EXTERNAL)
    rot,ar,rqr,pqr,_=setup_job("ds-rotate")
    cr,br=claim_send(rot,ar,rqr.request_sha256);expect("rotate_consumed",rot.consume_dispatch(rqr,pqr) is not None,True)
    expect("rotate_key_loaded",DeepSeekKeyResolver(rot,cipher,enabled=True)(enc.ref,cfg),secret)
    expect("actual_rotation_after_key",writer.handle(ctx,"rotate",{"apiKey":"sk-new-fixture-deepseek-never-real","monthlyCapMinor":100},binding),Response(200,{"configured":True}))
    expect("rotation_before_post_tls_denied",rot.reverify_dispatch(rqr,pqr),None)
    with pg.admin_connect(pg.DB) as conn:
        held=conn.execute("SELECT held FROM snapshot_v1.budget WHERE tenant_id='Lale' AND kind='operating' AND period_start=%s AND currency='USD'",(production_period,)).fetchone()[0]
    amount=100-held;barrier=Barrier(2)
    with ThreadPoolExecutor(max_workers=2) as ex:
        u,v=ex.submit(budget_race,"openai-cap-race"),ex.submit(budget_race,"deepseek-cap-race")
        expect("one_shared_budget_reservation_wins",sum(x=="reserved" for x in (u.result(timeout=12),v.result(timeout=12))),1)
    def bind_vault(conn):
        pg.bind(conn,"Lale")
        for setting,value in (("smarton.vault_subject","Okur"),("smarton.vault_binding_digest",binding.binding_digest.hex()),("smarton.vault_session_digest",binding.session_digest.hex()),("smarton.vault_binding_generation",str(binding.generation))):
            conn.execute("SELECT set_config(%s,%s,true)",(setting,value))
    def ds_cas(op,generation,candidate=None):
        vals=(candidate.ref,candidate.version,candidate.nonce,candidate.ciphertext,100) if candidate else (None,None,None,None,None)
        with db("vault_writer") as conn:
            bind_vault(conn)
            return conn.execute("SELECT snapshot_v1.deepseek_admin_write(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",("Lale","Okur",op,generation,*vals,sha256(b"fixture-ds-cas").digest())).fetchone()[0]
    def open_cas(op,generation,revision,candidate=None):
        vals=(candidate.ref,candidate.version,candidate.nonce,candidate.ciphertext,100) if candidate else (None,None,None,None,None)
        with db("vault_writer") as conn:
            bind_vault(conn)
            return conn.execute("SELECT snapshot_v1.vault_admin_write(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",("Lale","Okur",op,generation,revision,*vals,sha256(b"fixture-open-cas").digest())).fetchone()[0]
    with db("vault_writer") as conn:
        bind_vault(conn)
        dg=conn.execute("SELECT snapshot_v1.deepseek_admin_generation('Lale','Okur')").fetchone()[0]
        og,orev=conn.execute("SELECT * FROM snapshot_v1.vault_generation('Lale','Okur')").fetchone()
    dcipher=cipher.encrypt("Lale",dg+1,"sk-stale-deepseek-fixture-key")
    ocipher=open_cipher.encrypt("Lale",og+1,"sk-stale-openai-fixture-key")
    # Deterministic revoke-first ordering proves stale prior generation cannot
    # reactivate either provider; all outstanding budget obligations preserved.
    expect("deepseek_cas_revoke",ds_cas("revoke",dg),True)
    expect("deepseek_stale_rotate_after_revoke",ds_cas("rotate",dg,dcipher),False)
    expect("deepseek_stale_revoke_after_revoke",ds_cas("revoke",dg),False)
    expect("openai_cas_revoke",open_cas("revoke",og,orev),True)
    expect("openai_stale_rotate_after_revoke",open_cas("rotate",og,orev,ocipher),False)
    expect("openai_stale_revoke_after_revoke",open_cas("revoke",og,orev),False)
    expect("both_revoked_allocation_keeps_all_held",allocation(),100)
    expect("restore_openai_after_cas",open_writer.handle(ctx,"rotate",{"apiKey":"sk-fixture-openai-restored-never-real","monthlyCapMinor":100},binding),Response(200,{"configured":True}))
    expect("restore_deepseek_after_cas",writer.handle(ctx,"rotate",{"apiKey":secret,"monthlyCapMinor":100},binding),Response(200,{"configured":True}))
    with db("vault_writer") as conn:
        bind_vault(conn)
        dg=conn.execute("SELECT snapshot_v1.deepseek_admin_generation('Lale','Okur')").fetchone()[0]
        og,orev=conn.execute("SELECT * FROM snapshot_v1.vault_generation('Lale','Okur')").fetchone()
    dcipher=cipher.encrypt("Lale",dg+1,"sk-race-deepseek-fixture-key")
    ocipher=open_cipher.encrypt("Lale",og+1,"sk-race-openai-fixture-key")
    for tag,rotate,revoke_fn in (
      ("deepseek",lambda:ds_cas("rotate",dg,dcipher),lambda:ds_cas("revoke",dg)),
      ("openai",lambda:open_cas("rotate",og,orev,ocipher),lambda:open_cas("revoke",og,orev))):
        bar=Barrier(2)
        def run(f):bar.wait(timeout=5);return f()
        with ThreadPoolExecutor(max_workers=2) as ex:
            x,y=ex.submit(run,rotate),ex.submit(run,revoke_fn)
            expect(tag+"_concurrent_same_generation_exactly_one",sum(v is True for v in (x.result(timeout=12),y.result(timeout=12))),1)
    expect("concurrent_cas_keeps_all_held",allocation(),100)
    for role in ("role_attempt_runtime","vault_writer","owner_password_runtime"):
        if role not in pg.ROLES:continue
        with db(role) as conn:
            try:conn.execute("SELECT * FROM snapshot_v1.deepseek_vault")
            except Exception as exc:expect(role+"_direct_vault_denied",exc.sqlstate,"42501");conn.rollback()
            else:raise AssertionError("direct vault")
    with db("owner_password_runtime") as conn:
        expect("owner_password_resolution_unchanged",conn.execute("SELECT owner_password_v1.resolve_session(%s)",(b"d"*32,)).fetchone(),(True,))
    print(json.dumps({"passed":len(checks),"checks":checks,"providerCalls":0,"canonicalSchema":"018 + strategy proposal + full context proposal"}))
if __name__=="__main__":main()
