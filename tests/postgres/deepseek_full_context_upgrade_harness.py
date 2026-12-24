"""Disposable PG16: full context proposal applied to a populated database, rollback, and revoke races. No provider calls."""
from dataclasses import replace
from datetime import date
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from hashlib import sha256
import sys,time,os,json,subprocess,tempfile,secrets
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
from internal.recovery.fenced_restore import fence_source,fenced_restore,fence_violations,gate_problems,FenceError
from internal.auth.owner_password_session import digest as owner_digest
from internal.runtime.worker import QueueWorker,WorkerScope,Tick
from threading import Event

def h(value):return sha256(value.encode()).hexdigest()
def main(mode):
    if mode not in ("","prior-deepseek","send-after-backup","fenced-restore"):raise ValueError("mode")
    prior,late_send,fenced=mode=="prior-deepseek",mode=="send-after-backup",mode=="fenced-restore"
    pg.ROLES.update({r:"synthetic_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
      "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review","budget_runtime",
      "budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime","artifact_writer","artifact_evidence_writer",
      "artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor",
      "role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor","owner_password_runtime")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name+" "+repr(a)[:300]+" != "+repr(b)[:300])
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
    def upgrade():
        with db("snapshot_owner") as conn:
            conn.execute((pg.ROOT/"internal/db/deepseek_full_context_v1.proposal.sql").read_text(),prepare=False)
    def state():
        # A NULL ACL means the owner default; pg_dump restores an explicit default as NULL.
        with pg.admin_connect(pg.DB) as conn:
            q=lambda s:sorted(tuple(map(str,r)) for r in conn.execute(s).fetchall())
            tables=[r[0] for r in q("SELECT quote_ident(n.nspname)||'.'||quote_ident(c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','owner_password_v1') AND c.relkind='r' ORDER BY 1")]
            return {
              "rows":[(t,*q('SELECT count(*),md5(coalesce(string_agg((to_jsonb(x)-\'provider\')::text,\'|\' ORDER BY (to_jsonb(x)-\'provider\')::text),\'\')) FROM '+t+' x')[0]) for t in tables],
              "rows_with_marker":[(t,*q("SELECT count(*),md5(coalesce(string_agg(to_jsonb(x)::text,'|' ORDER BY to_jsonb(x)::text),'')) FROM "+t+" x")[0]) for t in tables],
              "schemas":q("SELECT nspname,nspowner::regrole,(SELECT array_agg(x::text ORDER BY x::text) FROM unnest(coalesce(nspacl,acldefault('n',nspowner))) x) FROM pg_namespace WHERE nspname IN ('snapshot_v1','owner_password_v1')"),
              "default_acl":q("SELECT defaclrole::regrole,defaclnamespace::regnamespace,defaclobjtype,defaclacl FROM pg_default_acl"),
              "sequences":q("SELECT schemaname,sequencename,last_value,start_value,increment_by,cycle FROM pg_sequences WHERE schemaname IN ('snapshot_v1','owner_password_v1')"),
              "roles":[tuple(map(str,r)) for r in conn.execute("SELECT rolname,rolcanlogin,rolsuper,rolbypassrls,rolinherit,rolcreaterole,rolcreatedb,rolreplication,rolconnlimit,rolvaliduntil,rolconfig,ARRAY(SELECT m.roleid::regrole::text FROM pg_auth_members m WHERE m.member=r.oid ORDER BY 1),ARRAY(SELECT m.member::regrole::text FROM pg_auth_members m WHERE m.roleid=r.oid ORDER BY 1) FROM pg_roles r WHERE rolname=ANY(%s) ORDER BY 1",(sorted(pg.ROLES),)).fetchall()],
              "table_acl":q("SELECT c.relname,c.relkind,(SELECT array_agg(x::text ORDER BY x::text) FROM unnest(coalesce(c.relacl,acldefault((CASE c.relkind WHEN 'S' THEN 's' ELSE 'r' END)::\"char\",c.relowner))) x),c.relrowsecurity,c.relforcerowsecurity,c.relowner::regrole FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','owner_password_v1') AND c.relkind IN ('r','v','S') ORDER BY 1"),
              "column_acl":q("SELECT a.attrelid::regclass,a.attname,a.attacl FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','owner_password_v1') AND a.attacl IS NOT NULL ORDER BY 1,2"),
              "policies":q("SELECT * FROM pg_policies WHERE schemaname IN ('snapshot_v1','owner_password_v1') ORDER BY tablename,policyname"),
              "functions":q("SELECT p.oid::regprocedure,(SELECT array_agg(x::text ORDER BY x::text) FROM unnest(coalesce(p.proacl,acldefault('f',p.proowner))) x),p.prosecdef,p.proconfig,p.proowner::regrole,md5(p.prosrc) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','owner_password_v1') ORDER BY 1::text"),
              "columns":q("SELECT table_name,column_name,data_type,column_default,is_nullable,generation_expression FROM information_schema.columns WHERE table_schema IN ('snapshot_v1','owner_password_v1') ORDER BY 1,2"),
              "constraints":q("SELECT conrelid::regclass,conname,convalidated,pg_get_constraintdef(oid) FROM pg_constraint WHERE connamespace IN ('snapshot_v1'::regnamespace,'owner_password_v1'::regnamespace) ORDER BY 1::text,2"),
              "triggers":q("SELECT tgrelid::regclass,tgname,tgenabled,pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal ORDER BY 1::text,2")}
    def same(tag,a,b,keys):
        for k in keys:expect(tag+"_"+k,a[k],b[k])
    def receipt(key,rq,pay,config,tag,cost,provider=None):
        with db("production_usage_reviewer") as conn:
            pg.bind(conn,"Lale");extra=(",provider",",%s",(provider,)) if provider else ("","",())
            conn.execute("INSERT INTO snapshot_v1.production_usage_receipt(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd"+extra[0]+") VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,100,100,%s"+extra[1]+")",
              (key.tenant,key.subject,key.job_id,rq,pay,config,h(tag),h(tag+"b"),h(tag+"r"),cost,*extra[2]))
    def openai_job(name):
        rp,a,_,_=make(name,production=True)
        def ev(k,i):
            e=next(x for x in a.role_job.inputs if x.id==i);return ApprovedEvidence(k.tenant,e.id,e.digest,e.kind.encode(),True,"openai",a.scope_grant_id)
        _,rq=fixture.build(evidence=ev,audit=lambda _:True,model_routes={"gpt-primary":frozenset({a.model})})._prepare(a.key,a)
        pay=ds._sha(openai_payload(rq))
        with db("production_provider_approver") as conn:
            pg.bind(conn,"Lale");conn.execute("""INSERT INTO snapshot_v1.production_provider_approval
            (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,clock_timestamp()+interval '40 seconds')""",(a.key.tenant,a.key.subject,a.key.job_id,a.key.lease_generation,_digest(a),a.model,rq.request_sha256,pay,h("openai-reviewed"),open_ref))
        claim_send(rp,a,rq.request_sha256)
        expect(name+"_dispatched",rp.consume_dispatch(rq,pay) is not None,True)
        receipt(a.key,rq.request_sha256,pay,h("openai-reviewed"),name,200);checks.append(name+"_receipt")
        return a
    openai_job("history-openai")
    if prior:
        hr,ha,hq,hp,_=setup_job("history-deepseek")
        claim_send(hr,ha,hq.request_sha256)
        expect("history_deepseek_dispatched",hr.consume_dispatch(hq,hp) is not None,True)
        before=state()
        try:upgrade()
        except Exception as exc:expect("upgrade_with_prior_deepseek_refused",(exc.sqlstate,exc.diag.message_primary),("P0001","prior deepseek dispatch requires reviewed migration"))
        else:raise AssertionError("prior deepseek relabelled")
        same("rolled_back",before,state(),before)
        expect("old_schema_presend_still_works",hr.reverify_dispatch(hq,hp) is not None,True)
        receipt(ha.key,hq.request_sha256,hp,cfg,"history-deepseek",150);checks.append("old_schema_receipt_still_works")
        openai_job("after-rollback-openai")
    else:
        before=state();upgrade();after=state()
        same("upgraded",before,after,("rows","table_acl","column_acl","policies"))
        old={r[0]:r for r in before["functions"]};new={r[0]:r for r in after["functions"]}
        changed=sorted(k for k in old if old[k]!=new.get(k))
        expect("only_dispatch_function_body_changed",[k.split("(")[0] for k in changed],["snapshot_v1.consume_deepseek_dispatch_base"])
        expect("changed_function_keeps_acl_and_owner",old[changed[0]][:5],new[changed[0]][:5])
        expect("only_guard_functions_added",sorted(set(new)-set(old)),["snapshot_v1.provider_dispatch_guard()","snapshot_v1.provider_marker_immutable()"])
        with pg.admin_connect(pg.DB) as conn:
            expect("history_marked_openai",conn.execute("SELECT d.provider,r.provider FROM snapshot_v1.production_dispatch d JOIN snapshot_v1.production_usage_receipt r USING(tenant_id,subject,job_id)").fetchall(),[("openai","openai")])
        try:upgrade()
        except Exception as exc:expect("second_upgrade_refused",exc.sqlstate,"42704")
        else:raise AssertionError("second upgrade")
        same("second_upgrade_no_change",after,state(),after)
        openai_job("after-upgrade-openai")
        # A wide approval cannot widen a normal grant.
        setup_job("ds-wide-approval",approved=1048576,owner_cap=320000,current=False)
        def full(name):
            r,a,rq,pay,_=setup_job(name,cents=32,limits=(1048576,4096),approved=1048576,owner_cap=320000)
            claim_send(r,a,rq.request_sha256);return r,a,rq,pay
        def revoke_ds(name):
            with db("production_provider_revoker") as conn:
                pg.bind(conn,"Lale");return conn.execute("UPDATE snapshot_v1.deepseek_approval SET active=false WHERE job_id=%s",(name,)).rowcount
        def race(name,action):
            bar=Barrier(2)
            def run(f):bar.wait(timeout=5);return f()
            with ThreadPoolExecutor(max_workers=2) as ex:
                x,y=ex.submit(run,action),ex.submit(run,lambda:revoke_ds(name))
                expect(name+"_revoked",y.result(timeout=15),1)
                try:return x.result(timeout=15) is not None
                except Exception as exc:raise AssertionError(name+" "+repr(exc))
        def count(table,name):
            with pg.admin_connect(pg.DB) as conn:return conn.execute("SELECT count(*) FROM snapshot_v1."+table+" WHERE job_id=%s",(name,)).fetchone()[0]
        def closed(r,a,rq,pay):
            n=a.key.job_id
            expect(n+"_no_new_dispatch",r.consume_dispatch(rq,pay),None)
            expect(n+"_no_presend",r.reverify_dispatch(rq,pay),None)
            expect(n+"_no_key",DeepSeekKeyResolver(r,cipher,enabled=True)(enc.ref,cfg),None)
            expect(n+"_hold_kept",hold_state(a),"HELD")
        if not (late_send or fenced):
            r,a,rq,pay=full("full-revoke-first");expect("full-revoke-first_revoked",revoke_ds("full-revoke-first"),1);closed(r,a,rq,pay)
            expect("full-revoke-first_zero_dispatch",count("production_dispatch","full-revoke-first"),0)
            r,a,rq,pay=full("full-race-dispatch");won=race("full-race-dispatch",lambda:r.consume_dispatch(rq,pay))
            expect("full-race-dispatch_rows_match_winner",count("production_dispatch","full-race-dispatch"),int(won));closed(r,a,rq,pay)
            r,a,rq,pay=full("full-race-presend");expect("full-race-presend_dispatched",r.consume_dispatch(rq,pay) is not None,True)
            won=race("full-race-presend",lambda:r.reverify_dispatch(rq,pay))
            expect("full-race-presend_rows_match_winner",count("deepseek_presend","full-race-presend"),int(won));closed(r,a,rq,pay)
    # Backup and restore into a second, separate PostgreSQL cluster.
    if prior:lr,la,lq,lp=hr,ha,hq,hp
    else:
        lr,la,lq,lp,_=setup_job("full-restore");claim_send(lr,la,lq.request_sha256)
        expect("full-restore_dispatched",lr.consume_dispatch(lq,lp) is not None,True)
        expect("full-restore_presend",lr.reverify_dispatch(lq,lp) is not None,True)
        with pg.admin_connect(pg.DB) as conn:
            expires=conn.execute("SELECT greatest(0,extract(epoch FROM max(expires_at)-clock_timestamp()))::float FROM snapshot_v1.production_provider_approval WHERE job_id='full-restore'").fetchone()[0]
        expired_at=time.monotonic()+expires+2
        if fenced:
            with db("snapshot_owner") as conn:
                conn.execute((pg.ROOT/"internal/db/owner_recovery_gate_v1.proposal.sql").read_text(),prepare=False)
            def write_matrix():
                """Every login role, every table, every verb it was granted; zero rows, so only the gate can refuse."""
                out={}
                with pg.admin_connect(pg.DB) as conn:
                    cells=conn.execute("""SELECT r.rolname,n.nspname,c.relname,v.verb,
                        ARRAY(SELECT quote_ident(a.attname) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped AND a.attgenerated=''
                          AND v.verb IN ('INSERT','UPDATE') AND has_column_privilege(r.oid,c.oid,a.attnum,v.verb) ORDER BY a.attnum)
                        FROM pg_roles r CROSS JOIN pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN (VALUES ('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE')) v(verb)
                        WHERE r.rolname=ANY(%s) AND n.nspname IN ('snapshot_v1','owner_password_v1') AND c.relkind='r' AND has_schema_privilege(r.oid,n.oid,'USAGE')
                          AND CASE WHEN v.verb IN ('INSERT','UPDATE') THEN has_any_column_privilege(r.oid,c.oid,v.verb) ELSE has_table_privilege(r.oid,c.oid,v.verb) END
                        ORDER BY 1,2,3,4""",(sorted(pg.ROLES),)).fetchall()
                for role,schema,table,verb,cols in cells:
                    name=schema+"."+table
                    if verb=="TRUNCATE" and not matrix_truncate:continue
                    statement={"INSERT":"INSERT INTO "+name+"("+",".join(cols[:1])+") SELECT NULL WHERE false","UPDATE":"UPDATE "+name+" SET "+(cols or [""])[0]+"=DEFAULT WHERE false",
                      "DELETE":"DELETE FROM "+name+" WHERE false","TRUNCATE":"TRUNCATE "+name+" CASCADE"}[verb]
                    if verb=="INSERT":
                        with pg.admin_connect(pg.DB) as conn:kind=conn.execute("SELECT format_type(atttypid,atttypmod) FROM pg_attribute WHERE attrelid=%s::regclass AND quote_ident(attname)=%s",(name,cols[0])).fetchone()[0]
                        statement=statement.replace("SELECT NULL","SELECT NULL::"+kind)
                    with db(role) as conn:
                        try:conn.execute(statement);out[(role,name,verb)]="allowed"
                        except Exception as exc:out[(role,name,verb)]=str(exc).splitlines()[0]
                        conn.rollback()
                return out
            matrix_truncate=False
            open_cells=write_matrix()
            expect("matrix_open_database_allows_all_granted_writes",{k:v for k,v in open_cells.items() if v!="allowed"},{})
            br,ba,bq,bp,_=setup_job("between-dispatch-and-send");claim_send(br,ba,bq.request_sha256)
            expect("between_dispatched",br.consume_dispatch(bq,bp) is not None,True)
            token=secrets.token_urlsafe(32)
            def owner(fn,*args):
                with db("owner_password_runtime") as conn:return conn.execute("SELECT owner_password_v1."+fn+"("+",".join(["%s"]*len(args))+")",args).fetchone()[0]
            expect("open_owner_attempt_still_works",owner("reserve_attempt"),True)
            expect("open_owner_second_enroll_refused",owner("enroll",b"s"*32,b"v"*32),False)
            expect("open_owner_verifier_still_read",len(owner("read_verifier"))>0,True)
            expect("source_owner_login",owner("issue_session",owner_digest(token)),True)
            expect("source_owner_session_open",owner("resolve_session",owner_digest(token)),True)
        # Claimed before the backup, sent by the source only after it.
        late={}
        for name in ("sent-after-backup-open","sent-after-backup-quarantined") if late_send else ("sent-after-backup",) if fenced else ():
            r,a,rq,pay,_=setup_job(name);claim_send(r,a,rq.request_sha256);late[name]=(r,rq,pay)
    source=state();source_port,target_port=pg.PORT,os.environ["RESTORE_PGPORT"]
    def system():
        with pg.admin_connect() as conn:return conn.execute("SELECT system_identifier FROM pg_control_system()").fetchone()[0]
    first=system()
    def cli(command,port,*args):
        p=subprocess.run(["/usr/lib/postgresql/16/bin/"+command,"-h",pg.HOST,"-p",str(port),"-U",pg.ADMIN_USER,"-d",pg.DB,*args],
            env={**os.environ,"PGPASSWORD":pg.ADMIN_PASSWORD},capture_output=True,text=True,timeout=90)
        if p.returncode:raise AssertionError(command+" "+p.stderr[-600:])
    with tempfile.TemporaryDirectory(prefix="smarton-ds-restore-") as directory:
        archive=directory+"/synthetic.dump"
        cli("pg_dump",source_port,"--format=custom","--file="+archive)
        saved=open(archive,"rb").read()
        if not prior:
            for name,(r,rq,pay) in late.items():
                expect(name+"_source_sent",r.consume_dispatch(rq,pay) is not None and r.reverify_dispatch(rq,pay) is not None,True)
        def app_roles_refused(where):
            for role in sorted(pg.ROLES):
                try:db(role).close()
                except Exception as exc:
                    if "permission denied for database" not in str(exc):raise AssertionError(where+" "+role+" "+str(exc)[:200])
                else:raise AssertionError(where+" connected "+role)
            checks.append(where+"_all_"+str(len(pg.ROLES))+"_roles_refused")
        if fenced:
            expect("between_source_sent",br.reverify_dispatch(bq,bp) is not None,True)
            lingering=db("queue_runtime")
            expect("source_fenced",fence_source(pg.admin_connect,pg.DB),True)
            try:lingering.execute("SELECT 1")
            except Exception:checks.append("source_open_session_ended")
            else:raise AssertionError("source session survived")
            app_roles_refused("source_after_fence")
        pg.PORT=target_port
        expect("separate_cluster",system()!=first,True)
        if fenced:
            seen={};name,pg.DB=pg.DB,"fixture_roles_only";pg.ensure_roles_and_database();pg.DB=name
            def load():
                cli("pg_restore",target_port,"--exit-on-error","--single-transaction",archive)
                app_roles_refused("restored_before_quarantine");seen.update(state())
            operator=RecoveryQuarantine(lambda:pg.connect("recovery_operator",pg.ROLES["recovery_operator"]),expected_database=pg.DB)
            expect("fenced_restore",fenced_restore(pg.admin_connect,pg.DB,"snapshot_owner",load,operator.quarantine),True)
            try:fenced_restore(pg.admin_connect,pg.DB,"snapshot_owner",load,operator.quarantine)
            except FenceError as exc:expect("existing_target_refused",str(exc),"target exists")
            else:raise AssertionError("existing target reused")
        else:
            pg.ensure_roles_and_database()
            cli("pg_restore",target_port,"--exit-on-error","--single-transaction",archive)
    expect("archive_removed",os.path.exists(archive),False)
    restored=seen if fenced else state()
    # PostgreSQL flattens nested ANDs when CHECK text is parsed again, so pg_dump
    # changes the text. Proof of equality: parse the source text on the target and
    # require exactly the restored definition. Everything else must match as it is.
    key=lambda rows:{r[:3]:r[3] for r in rows}
    before,after=key(source["constraints"]),key(restored["constraints"])
    expect("restored_constraint_names_tables_validity",sorted(after),sorted(before))
    regrouped=sorted(k for k in before if before[k]!=after[k])
    expect("only_check_text_regrouped",[k for k in regrouped if not before[k].startswith("CHECK ")],[])
    with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD) as conn:
        for table,name,_ in regrouped:
            conn.execute("ALTER TABLE "+table+" ADD CONSTRAINT zz_probe "+before[(table,name,_)])
            got=conn.execute("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='zz_probe' AND conrelid=%s::regclass",(table,)).fetchone()[0]
            if got!=after[(table,name,_)]:raise AssertionError("constraint changed by restore "+name)
            conn.rollback()
    checks.append("regrouped_checks_reparse_to_restored_definition")
    for k in source:
        if k=="constraints" and regrouped:continue
        if source[k]!=restored[k]:
            a,b=set(source[k]),set(restored[k])
            raise AssertionError("restored_"+k+" only source "+repr(sorted(a-b)[:4])+" only target "+repr(sorted(b-a)[:4]))
        checks.append("restored_"+k)
    if fenced:
        try:db("queue_runtime").close()
        except Exception:checks.append("quarantined_target_still_closed_to_apps")
        else:raise AssertionError("target opened")
        # A failing or hostile step must leave the target closed, data kept.
        def closed_after(name,load_step,quarantine_step,error):
            opened=[]
            def grant_and_connect():
                with pg.admin_connect() as conn:conn.execute('GRANT CONNECT ON DATABASE "'+name+'" TO PUBLIC')
                opened.append(pg.connect("queue_runtime",pg.ROLES["queue_runtime"],db=name))
                opened.append(pg.admin_connect(name))
            try:fenced_restore(pg.admin_connect,name,"snapshot_owner",lambda:load_step(grant_and_connect),lambda:quarantine_step(grant_and_connect))
            except Exception as exc:expect(name+"_error",str(exc),error)
            else:raise AssertionError(name+" accepted")
            with pg.admin_connect() as conn:
                expect(name+"_closed",conn.execute("SELECT datallowconn FROM pg_database WHERE datname=%s",(name,)).fetchone(),(False,))
                expect(name+"_no_connect_no_session",fence_violations(conn,name),([],[]))
            for c in opened:
                try:c.execute("SELECT 1")
                except Exception:continue
                raise AssertionError(name+" session survived")
            checks.append(name+"_"+str(len(opened))+"_sessions_ended")
            try:pg.connect("queue_runtime",pg.ROLES["queue_runtime"],db=name).close()
            except Exception:checks.append(name+"_refuses_connection")
            else:raise AssertionError(name+" reachable")
        def hostile(grant):grant();raise RuntimeError("restore failed")
        def hostile_quarantine(grant):grant();raise RuntimeError("quarantine failed")
        closed_after("fence_restore_raises",hostile,lambda g:True,"restore failed")
        closed_after("fence_restore_grants",lambda g:g(),lambda g:True,"target fence changed by restore")
        closed_after("fence_quarantine_raises",lambda g:None,hostile_quarantine,"quarantine failed")
        closed_after("fence_quarantine_false",lambda g:None,lambda g:False,"quarantine unconfirmed")
        # The real archive and the real quarantine, with one damaged gate each.
        def damaged(name,statement,problem):
            seen_problems=[]
            def load(grant):
                keep,pg.DB=pg.DB,name
                try:
                    with tempfile.NamedTemporaryFile() as copy:
                        copy.write(saved);copy.flush()
                        cli("pg_restore",target_port,"--exit-on-error","--single-transaction",copy.name)
                finally:pg.DB=keep
                with pg.admin_connect(name) as conn:
                    conn.execute(statement);seen_problems.extend(gate_problems(conn))
            real=RecoveryQuarantine(lambda:pg.connect("recovery_operator",pg.ROLES["recovery_operator"],db=name),expected_database=name)
            closed_after(name,load,lambda g:real.quarantine(),"write gate inventory" if problem else None)
            expect(name+"_named",seen_problems,[problem] if problem else [])
        q="snapshot_v1.queue_job";cs="snapshot_v1.customer_session";fn=" EXECUTE FUNCTION snapshot_v1.write_recovery_gate()"
        every="BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON "+q
        for name,statement,problem in (
            ("gate_second_trigger_missing","DROP TRIGGER a_recovery_gate_update ON "+cs,cs),
            ("gate_owner_second_trigger_missing","DROP TRIGGER a_recovery_gate_update ON owner_password_v1.active_session","owner_password_v1.active_session"),
            ("gate_insert_only","DROP TRIGGER a_recovery_gate ON "+q+";CREATE TRIGGER a_recovery_gate BEFORE INSERT ON "+q+" FOR EACH STATEMENT"+fn,q),
            ("gate_when_false","DROP TRIGGER a_recovery_gate ON "+q+";CREATE TRIGGER a_recovery_gate "+every+" FOR EACH STATEMENT WHEN (false)"+fn,q),
            ("gate_disabled","ALTER TABLE "+q+" DISABLE TRIGGER a_recovery_gate",q),
            ("gate_other_body","CREATE OR REPLACE FUNCTION snapshot_v1.write_recovery_gate() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS 'BEGIN RETURN NEW; END'","function write_recovery_gate"),
            ("gate_new_table","CREATE TABLE snapshot_v1.added_later(id int)","snapshot_v1.added_later")):damaged(name,statement,problem)
        with pg.admin_connect(pg.DB) as conn:expect("gate_inventory_exact",gate_problems(conn),[])
        # Test only, never an operator step: open CONNECT to prove the inner gates hold too.
        with pg.admin_connect() as conn:
            conn.execute('GRANT CONNECT ON DATABASE "'+pg.DB+'" TO PUBLIC')
            expect("reopened_connect_is_detected",fence_violations(conn,pg.DB,("recovery_operator",))[0]!=[],True)
        matrix_truncate=True;shut=write_matrix()
        logout={(t,"UPDATE") for t in ("owner_password_v1.active_session","snapshot_v1.customer_session")}
        expect("matrix_same_cells",sorted(k for k in shut if k[2]!="TRUNCATE"),sorted(open_cells))
        expect("matrix_quarantine_refuses_every_write",{k:v for k,v in shut.items() if v!="recovery quarantine" and k[1:] not in logout and k[0]!="recovery_operator"},{})
        expect("matrix_recovery_operator_has_no_table_write",[k for k in shut if k[0]=="recovery_operator"],[])
        with db("snapshot_owner") as conn:
            try:conn.execute("UPDATE owner_password_v1.active_session SET digest=%s,expires_at=clock_timestamp()+interval '5 min' WHERE id",(b"q"*32,))
            except Exception as exc:expect("logout_exception_cannot_log_in",str(exc).splitlines()[0],"recovery quarantine")
            else:raise AssertionError("owner session written")
            conn.rollback()
        expect("owner_attempt_refused",owner("reserve_attempt"),False)
        expect("owner_enroll_refused",owner("enroll",b"s"*32,b"v"*32),False)
        try:owner("read_verifier")
        except Exception as exc:expect("owner_verifier_refused",str(exc).splitlines()[0],"recovery quarantine")
        else:raise AssertionError("verifier returned")
        # Populated logout rows. Only the CI administrator can place them here.
        customer,owner_token=b"c"*32,b"o"*32
        with pg.admin_connect(pg.DB) as conn:
            conn.execute("SET session_replication_role=replica")
            tenant_id,subject=conn.execute("SELECT tenant_id,subject FROM snapshot_v1.membership ORDER BY 1,2 LIMIT 1").fetchone()
            conn.execute("INSERT INTO snapshot_v1.customer_session(token_digest,tenant_id,subject,issued_at,expires_at,mfa) VALUES(%s,%s,%s,clock_timestamp()-interval '1 min',clock_timestamp()+interval '5 min',true)",(customer,tenant_id,subject))
            conn.execute("UPDATE owner_password_v1.active_session SET digest=%s,expires_at=clock_timestamp()+interval '5 min' WHERE id",(owner_token,))
        def direct(statement,args=()):
            with pg.admin_connect(pg.DB) as conn:
                try:return conn.execute(statement,args).rowcount
                except Exception as exc:return str(exc).splitlines()[0]
        row=lambda:tuple(pg_row("SELECT to_jsonb(s)-'revoked_at',s.revoked_at IS NOT NULL FROM snapshot_v1.customer_session s WHERE token_digest=%s",(customer,)))
        def pg_row(statement,args=()):
            with pg.admin_connect(pg.DB) as conn:return conn.execute(statement,args).fetchone()
        before=row()
        for n,change in (("other_column","mfa=mfa,expires_at=expires_at+interval '1 second'"),("revoke_plus_other","revoked_at=clock_timestamp(),expires_at=expires_at+interval '1 second'"),("subject","subject='other'")):
            expect("customer_session_"+n+"_refused",direct("UPDATE snapshot_v1.customer_session SET "+change+" WHERE token_digest=%s",(customer,)),"recovery quarantine")
        expect("customer_session_unchanged",row(),before)
        with db("session_revoker") as conn:
            conn.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant_id,))
            expect("customer_logout_works",conn.execute("SELECT snapshot_v1.revoke_customer_session(%s,%s,%s)",(customer,tenant_id,subject)).fetchone()[0],True)
        expect("customer_logout_changed_only_revoked_at",row(),(before[0],True))
        for n,change in (("reactivation","revoked_at=NULL"),("second_revocation","revoked_at=clock_timestamp()")):
            expect("customer_session_"+n+"_refused",direct("UPDATE snapshot_v1.customer_session SET "+change+" WHERE token_digest=%s",(customer,)),"recovery quarantine")
        expect("owner_session_extension_refused",direct("UPDATE owner_password_v1.active_session SET expires_at=expires_at+interval '1 min' WHERE id"),"recovery quarantine")
        expect("populated_owner_logout_works",owner("revoke_session",owner_token),True)
        expect("owner_row_cleared",pg_row("SELECT id,digest,expires_at FROM owner_password_v1.active_session"),(True,None,None))
        # No login role can switch triggers off; only the migration owner can alter tables.
        can_set,can_alter=[],[]
        for role in sorted(pg.ROLES):
            for statement,able in (("SET session_replication_role=replica",can_set),("ALTER TABLE snapshot_v1.queue_job DISABLE TRIGGER a_recovery_gate",can_alter),("DROP TRIGGER a_recovery_gate ON snapshot_v1.queue_job",can_alter)):
                with db(role) as conn:
                    try:conn.execute(statement);able.append(role)
                    except Exception as exc:
                        if exc.sqlstate!="42501":raise
                    conn.rollback()
        expect("no_role_can_set_replication_role",can_set,[])
        expect("only_migration_owner_alters_triggers",sorted(set(can_alter)),["snapshot_owner"])
        r,rq,pay=late["sent-after-backup"]
        for n,x,q,y in (("sent_after_backup",r,rq,pay),("between_dispatch_and_send",br,bq,bp),("already_sent",lr,lq,lp)):
            expect(n+"_no_dispatch",x.consume_dispatch(q,y),None)
            expect(n+"_no_presend",x.reverify_dispatch(q,y),None)
            expect(n+"_no_key",DeepSeekKeyResolver(x,cipher,enabled=True)(enc.ref,cfg),None)
        with pg.admin_connect(pg.DB) as conn:
            expect("checked_before_approval_expiry",conn.execute("SELECT bool_and(expires_at>clock_timestamp()) FROM snapshot_v1.production_provider_approval WHERE job_id IN ('sent-after-backup','between-dispatch-and-send')").fetchone()[0],True)
        expect("old_owner_token_refused",owner("resolve_session",owner_digest(token)),False)
        expect("owner_login_refused",owner("issue_session",owner_digest(secrets.token_urlsafe(32))),False)
        expect("owner_logout_still_works",owner("revoke_session",owner_digest(token)),True)
        def refused(n,call,good):
            try:result=call()
            except Exception as exc:result=type(exc).__name__+": "+str(exc).splitlines()[0]
            if result==good:raise AssertionError(n)
            outcomes[n]=str(result)
            checks.append(n)
        outcomes={}
        refused("receipt_refused",lambda:receipt(la.key,lq.request_sha256,lp,cfg,"full-restore",150,"deepseek"),None)
        ctx=Context("Lale","Okur",True,True)
        refused("new_job_refused",lambda:queue.submit(ctx,"after-restore"),Submission.COMMITTED)
        refused("new_spend_hold_refused",lambda:budget.reserve(ctx,Request("r-after-restore","operating",production_period,"USD",1),enabled=True).reason,"reserved")
        expect("receipt_reason",outcomes["receipt_refused"],"RaiseException: recovery quarantine")
        # The budget layer hides database text; prove its reason on the table itself.
        with pg.admin_connect(pg.DB) as conn:
            try:conn.execute("INSERT INTO snapshot_v1.reservation SELECT * FROM snapshot_v1.reservation LIMIT 1")
            except Exception as exc:expect("hold_reason",str(exc).splitlines()[0],"recovery quarantine")
            else:raise AssertionError("hold gate missing")
        expect("holds_kept",[hold_state(x) for x in (la,ba)],["HELD","HELD"])
        now=state()
        with pg.admin_connect(pg.DB) as conn:
            conn.execute("SET session_replication_role=replica")
            conn.execute("UPDATE snapshot_v1.production_dispatch SET provider='openai' WHERE job_id='full-restore'")
        expect("tampered_marker_is_detected",state()["rows_with_marker"]!=now["rows_with_marker"],True)
        print(json.dumps({"passed":len(checks),"checks":checks,"providerCalls":0,"fencedRestore":True,"matrixCells":len(shut),"matrixRoles":len({k[0] for k in shut}),"matrixTables":len({k[1] for k in shut}),"outcomes":outcomes,"regroupedChecks":len(regrouped)}))
        return
    expect("restored_no_second_dispatch",lr.consume_dispatch(lq,lp),None)
    expect("restored_no_second_presend",lr.reverify_dispatch(lq,lp),None)
    expect("restored_hold_kept",hold_state(la),"HELD")
    if not prior:
        with pg.admin_connect(pg.DB) as conn:
            try:conn.execute("UPDATE snapshot_v1.production_dispatch SET provider='openai' WHERE job_id='full-restore'")
            except Exception as exc:expect("restored_marker_immutable",exc.sqlstate,"P0001")
            else:raise AssertionError("restored marker mutable")
        if late_send:
            # Known hazard, kept visible: a restored copy cannot know about a later send.
            r,rq,pay=late["sent-after-backup-open"]
            expect("HAZARD_unquarantined_copy_permits_second_send",r.consume_dispatch(rq,pay) is not None and r.reverify_dispatch(rq,pay) is not None,True)
            expect("restored_copy_quarantined",RecoveryQuarantine(factory("recovery_operator"),expected_database=pg.DB).quarantine(),True)
            r,rq,pay=late["sent-after-backup-quarantined"]
            expect("quarantined_copy_denies_dispatch",r.consume_dispatch(rq,pay),None)
            expect("quarantined_copy_denies_presend",r.reverify_dispatch(rq,pay),None)
            with pg.admin_connect(pg.DB) as conn:
                expect("quarantine_checked_before_approval_expiry",conn.execute("SELECT expires_at>clock_timestamp() FROM snapshot_v1.production_provider_approval WHERE job_id='sent-after-backup-quarantined'").fetchone()[0],True)
        time.sleep(max(0,expired_at-time.monotonic()))
        receipt(la.key,lq.request_sha256,lp,cfg,"full-restore",150,"deepseek")
        checks.append("restored_receipt_after_approval_expiry")
        expect("restored_receipt_is_not_settlement",hold_state(la),"HELD")
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("REVOKE ALL ON snapshot_v1.production_usage_receipt FROM production_usage_reviewer")
    expect("removed_grant_is_detected",state()["table_acl"]!=source["table_acl"],True)
    print(json.dumps({"passed":len(checks),"checks":checks,"providerCalls":0,"priorDeepSeek":prior,"restoredCluster":True,"regroupedChecks":len(regrouped)}))
if __name__=="__main__":main("".join(sys.argv[1:]))
