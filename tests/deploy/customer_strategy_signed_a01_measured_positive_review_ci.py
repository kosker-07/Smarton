"""Distinct fixture: actual fresh 95-phase signed START -> approved A01 source,
canonical owner manifest -> prepare -> held -> canonical claim -> independent launch approval/PRESEND; no send/acceptance.
This is not the prior immutable metadata-only run; no rewriting old rows.
"""
from hashlib import sha1,sha256
from pathlib import Path
from dataclasses import asdict
import json,os,secrets,sys,time
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tests/deploy"));sys.path.insert(0,str(ROOT/"tests/postgres"))
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest as session_digest
from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
from internal.contracts.service import Context,Response
from internal.runtime.a01_source_plan import A01SourcePlan
from internal.runtime.a01_public_evidence import PublicSnapshot,WEB,ADS
from internal.runtime.a01_atomic_hold import A01AtomicHold
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.runtime.worker_authority import _reviewed
from internal.skills.role_execution import Authority,ExecutionKey,RoleExecutionCoordinator,REVIEWED_MANIFEST,_json
from internal.skills.role_attempts import _digest
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.openai_transport import _payload
from internal.vault.customer_keys import VaultCipher,VaultAdminRepository,VaultSessionBinding,ProviderMode
from customer_strategy_signed_a01_bridge_review_ci import exact,swap
GATE="customer_strategy_manifest_gate"
ROLES=frozenset(("a01_source_approver","a01_source_importer","a01_plan_reader","a01_source_reader","a01_hold_writer","vault_admin_issuer","vault_writer","owner_spend_approver","role_attempt_runtime","customer_strategy_launch_reviewer","customer_strategy_transport_broker","production_usage_reviewer","a01_promotion_writer","a01_derived_projector","artifact_evidence_writer","artifact_reviewer","artifact_reader","a01_review_source_reader",GATE))
HOST_REVIEW=ROLES|{"session_issuer","browser_session_runtime","queue_reviewer"}
CHECKS=[]
STATE={}
def h(value):return sha256(value if type(value) is bytes else value.encode()).hexdigest()
def check(n,a,w=True):
    if a!=w or n in CHECKS:raise AssertionError(n)
    CHECKS.append(n)
def connect(panel,role):
    p=panel.pem/role
    return psycopg.connect(host="127.0.0.1",port=5432,dbname="smarton",user=role,password=panel.passwords[role],
        sslmode="verify-full",sslrootcert=str(panel.pem/"ca.pem"),sslcert=str(p)+".crt",sslkey=str(p)+".key",connect_timeout=5)
def call(panel,role,statement,args=()):
    with connect(panel,role) as c:
        result=c.execute(statement,args).fetchone()[0];c.commit();return result
def open_roles(panel,cmd):
    check("accept_initial_nineteen_A01_roles_dormant",panel.admin("SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')",(sorted(ROLES),)),[(len(ROLES),)])
    for role in sorted(ROLES):
        p=panel.pem/role
        cmd("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+role,"-keyout",str(p)+".key","-out",str(p)+".csr")
        cmd("openssl","x509","-req","-days","1","-in",str(p)+".csr","-CA",str(panel.pem/"ca.pem"),"-CAkey",str(panel.pem/"ca.key"),"-CAserial",str(panel.pem/"ca.srl"),"-extfile",str(panel.pem/"client.ext"),"-out",str(p)+".crt")
        Path(str(p)+".key").chmod(0o600)
    with panel.pg.admin_connect("smarton") as c:
        for role in sorted(ROLES):
            pw=secrets.token_hex(32);panel.passwords[role]=pw
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role),sql.Literal(pw)))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(role)))
        role="role_attempt_runtime"
        STATE["jit_original"]=dict(v.split("=",1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or []))
        c.execute(sql.SQL("ALTER ROLE {} SET jit=off").format(sql.Identifier(role)))
def retire_roles(panel):
    with panel.pg.admin_connect("smarton") as c:
        role="role_attempt_runtime"
        old=STATE["jit_original"]
        if "jit" in old:c.execute(sql.SQL("ALTER ROLE {} SET jit TO {}").format(sql.Identifier(role),sql.Literal(old["jit"])))
        else:c.execute(sql.SQL("ALTER ROLE {} RESET jit").format(sql.Identifier(role)))
        check("measured_fixture_role_jit_restored",dict(v.split("=",1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or [])),old)
        for role in sorted(ROLES):
            c.execute(sql.SQL("REVOKE CONNECT ON DATABASE smarton FROM {}").format(sql.Identifier(role)))
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(role)))
    check("positive_all_A01_services_retired",panel.admin("SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')",(sorted(ROLES),)),[(len(ROLES),)])
def before_manifest(panel,key,envelope,cmd):
    """Only occurs BEFORE immutable first manifest approval, on actual signed run."""
    open_roles(panel,cmd);STATE["role_activation"]=True
    t,s=panel.tenant,panel.subject;worker="synthetic-A01-worker";reviewer="synthetic-A15-reviewer";scope="synthetic-A01-scope"
    j=h("customer-strategy-stage-1|"+key+"|A01")[:48]
    check("positive_same_signed_root_planned_A01",panel.admin("""SELECT r.request_key,x.job_key,q.state,q.generation
      FROM snapshot_v1.customer_strategy_request r JOIN snapshot_v1.customer_strategy_run u USING(tenant_id,subject,request_key)
      JOIN snapshot_v1.customer_strategy_run_job x USING(tenant_id,subject,request_key)
      JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key)
      WHERE (r.tenant_id,r.subject,r.request_key,x.stage)=(%s,%s,%s,'A01')""",(t,s,key)),[(key,j,"PLANNED",0)])
    check("positive_manifest_not_yet_approved",panel.admin("SELECT count(*) FROM snapshot_v1.customer_strategy_manifest"),[(0,)])
    with panel.pg.connect("snapshot_seed",panel.pg.ROLES["snapshot_seed"]) as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_A01',true),(%s,%s,'artifact_reviewer_A15',true),(%s,%s,'customer_strategy_launch_approver',true),(%s,%s,'customer_strategy_transport_broker',true)",(t,worker,t,reviewer,t,"synthetic-independent-A01-launch",t,"synthetic-independent-A01-broker"))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_evidence',true)",(t,"synthetic-independent-A01-evidence"))
        c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES(%s,'operating',date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,'USD',100)",(t,));c.commit()
    with connect(panel,"owner_spend_approver") as c:
        c.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES(date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,1000,%s)",(h("synthetic server receipt"),));c.commit()
    # Separate synthetic vault session through existing session/browser authority.
    # The actual signed strategy request remains unchanged. No actual provider key.
    def factory(role):return lambda:connect(panel,role)
    authority=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database="smarton")
    token=authority.issue(VerifiedIdentity(t,s,True));d=session_digest(token)
    gen=BrowserGenerations(factory("browser_session_runtime"),expected_database="smarton")
    browser=gen.bootstrap();ptr=gen.begin(browser,0)
    check("positive_canonical_synthetic_vault_session",gen.commit(browser,ptr.generation,d),BrowserPointer(ptr.generation,d))
    with connect(panel,"vault_admin_issuer") as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
        c.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES(%s,%s,clock_timestamp()+interval '1 hour',true)",(t,s));c.commit()
    vault=VaultAdminRepository(factory("vault_writer"),VaultCipher(lambda _:secrets_material,"fixture-v1"),expected_database="smarton",mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    vb=VaultSessionBinding(session_digest(browser),ptr.generation,d)
    check("positive_private_synthetic_vault_rotate",vault.handle(Context(t,s,True),"rotate",{"apiKey":"sk-synthetic-never-sent-a01","monthlyCapMinor":None},vb),Response(200,{"configured":True}))
    check("positive_private_synthetic_vault_cap",vault.handle(Context(t,s,True),"cap",{"monthlyCapMinor":100},vb),Response(200,{"configured":True}))
    cred,generation=panel.admin("SELECT key_ref,generation FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s AND active AND ciphertext IS NOT NULL",(t,))[0]
    stagekey=ExecutionKey(t,s,j,worker,1);captured=int(time.time())-30
    docs=(PublicSnapshot(WEB,"https://www.iana.org/domains/reserved",captured,"public_educational_content","public_web"),
          PublicSnapshot(ADS,"https://adstransparency.google.com/",captured,"public_ad_observed","google_ads_transparency"))
    refs=tuple(ArtifactInput("a01-"+str(i)*32,t,d.kind,d.digest,"PUBLIC_EVIDENCE",None,True) for i,d in enumerate(docs,1))
    job=RoleJob(t,refs,(),worker)
    plan=A01SourcePlan(key=stagekey,job=job,scope_id=scope,scope_generation=1,planned_connections=factory("a01_plan_reader"),running_connections=factory("a01_source_reader"),expected_database="smarton",provider="openai")
    check("positive_no_unapproved_source",plan.ready(),False)
    for ref,doc in zip(refs,docs):
        check("positive_independent_source_approval_"+doc.kind,call(panel,"a01_source_approver","SELECT snapshot_v1.a01_approve_public(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,ref.id,j,worker,1,scope,1,_digest(job),doc.kind,doc.digest,int(time.time())+1800,True)))
        check("positive_immutable_source_import_"+doc.kind,call(panel,"a01_source_importer","SELECT snapshot_v1.a01_import_public(%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,ref.id,doc.kind,doc.source_url,doc.captured_at_utc_epoch,doc.observation,doc.channel)))
    check("positive_two_actual_source_receipts",plan.ready())
    source=panel.admin("""SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at) ORDER BY a.receipt_id)::text,'UTF8')),'hex')
      FROM snapshot_v1.a01_public_approval a JOIN snapshot_v1.a01_public_snapshot v USING(tenant_id,subject,receipt_id)
      WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(%s,%s,%s,1)""",(t,s,j))[0][0]
    model="gpt-approved-test";deadline=panel.admin("SELECT floor(extract(epoch FROM deadline))::bigint FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j))[0][0]
    now=int(time.time());lease=now+55
    a=Authority(stagekey,"A01","marketing-competitor-profiling","w10-v1","29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2","e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853",REVIEWED_MANIFEST,job,"role-artifact-v2",scope,1,"synthetic-A01-hold",1,"operating","USD",10000,model,"gpt-primary","openai","synthetic-A01-idem",deadline,lease,now+59,now+59,1000,1000,"AUTHORIZED_PILOT",True,True,True,True,1,"model_inference","model_inference")
    g=dict(tenant_id=t,subject=s,job_id=j,worker_actor=worker,lease_generation=1,role=a.role,skill=a.skill,version=a.version,skill_sha256=a.skill_sha256,envelope_sha256=a.envelope_sha256,manifest_sha256=a.manifest_sha256,role_job_sha256=_digest(job),authority_sha256=_digest(a),policy_version=a.policy_version,scope_grant_id=scope,scope_generation=1,reservation_id=a.reservation_id,reservation_generation=1,reserved_microusd=a.reserved_microusd,model=model,route=a.route,idempotency_key=a.idempotency_key,deadline=deadline,lease_until=lease,grant_expires_at=a.grant_expires_at,reservation_expires_at=a.reservation_expires_at,max_input_tokens=1000,max_output_tokens=1000,fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
    contract,content=_reviewed()
    _,request=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={"gpt-primary":frozenset({model})},current=lambda _:None,evidence=plan.planned,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True,provider="openai")._prepare(stagekey,a)
    cfg=OpenAIReviewedConfiguration(t,"openai",model,h("fixture-tokenizer"),h("fixture-price"),2000,1000,1000000,1000000,now+3600)
    cfg_body=_json({"domain":"smarton-managed-openai-config-v1-review","configuration":asdict(cfg)}).decode("ascii")
    p={"grant":g,"provider":{"request_sha256":request.request_sha256,"payload_sha256":h(_payload(request)),"evidence_sha256":[e.sha256 for e in request.evidence]}}
    commit=panel.admin("SELECT encode(sha256(convert_to(%s::jsonb::text,'UTF8')),'hex')",(Jsonb(p),))[0][0]
    # Only A01 exact. Other stages remain unbound and do not imply authority.
    envelope["A01"]={"provider":"openai","model":model,"config_sha":cfg.commitment(),"credential_ref":cred,"credential_generation":generation,"source_version_sha":source,"purpose":"strategy-draft:A01","cap_micro":10000,"execution_plan_sha":commit}
    STATE.update(t=t,s=s,j=j,root=key,worker=worker,reviewer=reviewer,source=source,config=cfg.commitment(),cfg_body=cfg_body,plan=plan,execution=p,authority=a,request=request)
def after_manifest(panel,key,envelope,cmd):
    t,s,j=STATE["t"],STATE["s"],STATE["j"];p=STATE["execution"];w=envelope["A01"];reviewer=STATE["reviewer"]
    with panel.pg.connect("snapshot_owner",panel.pg.ROLES["snapshot_owner"]) as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_gate_binding VALUES(%s,%s,%s,%s)",(GATE,t,s,key))
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(t,s,key))
        c.execute("INSERT INTO snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,%s)",(t,STATE["config"],STATE["cfg_body"],reviewer))
        c.execute("INSERT INTO snapshot_v1.managed_openai_a01_review_binding VALUES(%s,%s,%s,%s,'A01',%s,%s,%s,1000,1000,10000)",(t,s,key,j,reviewer,STATE["config"],STATE["source"]));c.commit()
    def prep(job=j,execution=p):
        return call(panel,GATE,"SELECT snapshot_v1.prepare_manifest_a01(%s,%s,%s,%s,%s,%s)",(t,s,key,job,Jsonb(w),Jsonb(execution)))
    check("positive_wrong_job_prepare_refused",prep(key),False)
    check("positive_actual_A01_canonical_preparation",prep(),True)
    check("positive_preparation_exact_manifest_plan",panel.admin("SELECT execution_plan_sha,execution_plan FROM snapshot_v1.customer_strategy_manifest_a01_prepared WHERE (tenant_id,subject,request_key,job_id)=(%s,%s,%s,%s)",(t,s,key,j)),[(w["execution_plan_sha"],p)])
    check("positive_prepare_replay_refused",prep(),False)
    hold=A01AtomicHold(lambda:connect(panel,"a01_hold_writer"),expected_database="smarton").reserve(STATE["plan"],enabled=True)
    check("positive_actual_canonical_A01_hold",hold.reason,"reserved")
    check("positive_exact_HELD_one_minor_zero_settled",panel.admin("""SELECT r.amount,o.state,b.held,b.settled FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o USING(tenant_id,request_key)
      JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key='synthetic-A01-hold'""",(t,)),[(1,"HELD",1,0)])
    check("positive_no_claim_send_or_usage",panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)"),[(0,0,0,0)])
    claim_actual(panel,key,envelope)
    retire_roles(panel)
    print(json.dumps({"actual_signed_A01_independent_acceptance":True,"actual_fixture_tls_calls":1,"actual_A01_accepted":True,"provider_calls":0,"production":False,"passed":len(CHECKS),"failed":0,"checks":CHECKS},sort_keys=True),flush=True)

def claim_actual(panel,key,envelope):
    from internal.runtime.a01_claim import A01Claim
    from internal.runtime.worker import WorkerScope
    from internal.skills.role_attempts import RoleAttemptRepository,AttemptUnavailable
    from internal.skills.role_execution import AttemptBinding,AuditEvent
    a=STATE["authority"];k=a.key;t,s,j=k.tenant,k.subject,k.job_id
    p=STATE["execution"];w=envelope["A01"];request=STATE["request"]
    from threading import Event
    import concurrent.futures
    connected=Event();tracked={}
    def db():
        c=connect(panel,"role_attempt_runtime")
        tracked["pid"]=c.info.backend_pid;connected.set()
        return c
    def derive(tenant=t):
        return call(panel,GATE,"SELECT snapshot_v1.derive_manifest_a01(%s,%s,%s,%s,%s,%s)",(tenant,s,key,j,Jsonb(w),Jsonb(p)))
    def holder(tenant=t):
        return A01Claim(db,scope=WorkerScope(tenant,s,k.worker_actor),job_key=j,scope_grant_id=a.scope_grant_id,credential_ref=w["credential_ref"],configuration_sha256=w["config_sha"],expected_database="smarton")
    def denied(tenant,limit_inflight=False):
        # Actual runtime RPC with native TLS identity. Reject only explicit current-authority denial.
        with db() as c:
            c.execute("SET LOCAL lock_timeout='2s'")
            c.execute("SET LOCAL statement_timeout='4s'")
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(tenant,k.worker_actor))
            try:
                result=c.execute("SELECT snapshot_v1.claim_preapproved_a01(%s,%s,%s,%s,%s,%s,%s)",(tenant,s,j,k.worker_actor,a.scope_grant_id,w["credential_ref"],w["config_sha"])).fetchone()[0]
                c.commit();return result is None
            except psycopg.errors.InsufficientPrivilege as exc:
                c.rollback();return exc.diag.message_primary=="manifest A01 current claim authority changed"
            except (psycopg.errors.LockNotAvailable,psycopg.errors.QueryCanceled) as exc:
                # The canonical SQL guard sets its own timeout; exact owner-limit
                # advisory lock context distinguishes fail-closed from any unrelated timeout.
                context=exc.diag.context or ""
                proven_limit=limit_inflight and "pg_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))" in context and "customer_strategy_run_open" in context
                c.rollback();return proven_limit
    def count_state():
        return panel.admin("""SELECT q.state,q.generation,(SELECT count(*) FROM snapshot_v1.role_attempt),
          (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)
          FROM snapshot_v1.queue_job q WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s)""",(t,s,j))
    check("claim_wrong_tenant_derive_denied",derive(panel.other_tenant),False)
    check("claim_actual_canonical_derive",derive(),True)
    check("claim_derive_replay_denied",derive(),False)
    check("claim_exact_derived_authority",panel.admin("""SELECT g.authority_sha256,g.role_job_sha256,g.lease_until,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref
         FROM snapshot_v1.role_attempt_grant g JOIN snapshot_v1.production_provider_approval p USING(tenant_id,subject,job_id,lease_generation)
         WHERE (g.tenant_id,g.subject,g.job_id)=(%s,%s,%s)""",(t,s,j)),[(_digest(a),_digest(a.role_job),a.lease_until,request.request_sha256,p["provider"]["payload_sha256"],w["config_sha"],w["credential_ref"])])
    check("claim_runtime_pins",panel.admin("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams()"),[(True,True)])
    check("claim_wrong_tenant_denied",denied(panel.other_tenant))
    check("claim_negatives_leave_original_planned",count_state(),[("PLANNED",0,0,0,0)])
    claimant=holder()
    check("claim_canonical_worker_ready",claimant.ready())
    # Original canonical claim, no retry/extra authority. Independent admin
    # reads only wait-event/role categories, not SQL text or customer fields.
    with db() as c:check('measured_fixture_only_runtime_jit_disabled',c.execute('SHOW jit').fetchone(),('off',))
    tick=time.monotonic()
    connected.clear();tracked.clear();seen=set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        pending=pool.submit(claimant.claim)
        if connected.wait(timeout=2):
            pid=tracked.get("pid")
            with panel.pg.admin_connect("smarton") as observer:
                while not pending.done():
                    rows=observer.execute("""SELECT a.wait_event_type,a.wait_event,b.usename,b.state,
                         floor(extract(epoch FROM clock_timestamp()-b.xact_start))::bigint
                         FROM pg_stat_activity a LEFT JOIN LATERAL unnest(pg_blocking_pids(a.pid)) x(pid) ON true
                         LEFT JOIN pg_stat_activity b ON b.pid=x.pid WHERE a.pid=%s""",(pid,)).fetchall()
                    observer.commit()
                    for row in rows:
                        if row[:4] not in seen and row[0] is not None:
                            seen.add(row[:4]);print("SIGNED_CLAIM_WAIT_BLOCKER_REDACTED",row,flush=True)
                    time.sleep(.15)
        try:claim=pending.result()
        except AttemptUnavailable:
            print("SIGNED_CLAIM_UNCONFIRMED_NO_RETRY",count_state(),"remaining_lease_seconds",a.lease_until-int(time.time()),flush=True)
            raise
    print("SIGNED_A01_PHASE_claim",round(time.monotonic()-tick,3),"remaining",a.lease_until-int(time.time()),flush=True)
    check("claim_actual_lease_generation",claim.generation,1)
    check("claim_original_lease_unchanged",panel.admin("SELECT state,generation,lease_owner,floor(extract(epoch FROM lease_until))::bigint FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j)),[("RUNNING",1,k.worker_actor,a.lease_until)])
    repo=RoleAttemptRepository(db,k,lambda _:a.role_job,expected_database="smarton",production_mode=True,provider_mode="openai")
    check("claim_current_exact_authority",repo.current(k),a)
    contract,content=_reviewed()
    policy,loaded=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={"gpt-primary":frozenset({a.model})},current=repo.current,evidence=STATE["plan"].current,claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit,enable_role_artifact_v2=True,provider="openai")._prepare(k,a)
    check("claim_runtime_loader_unchanged_request",loaded.request_sha256,request.request_sha256)
    check("claim_actual_preclaim_audit",repo.audit(AuditEvent("PRECLAIM","AUTHORIZED",request.request_sha256)))
    attempt=repo.claim(AttemptBinding(a,request.request_sha256))
    check("claim_actual_durable_attempt",attempt is not None)
    check("claim_actual_attempt_state",panel.admin("SELECT state,request_sha256,lease_generation FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",(t,s,j)),[("CLAIMED",request.request_sha256,1)])
    def no_cipher():
        with db() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,k.worker_actor))
            return c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,1,%s,%s)",(t,s,j,k.worker_actor,w["credential_ref"],w["config_sha"])).fetchone()[0]
    check("claim_claimed_worker_no_ciphertext",no_cipher(),0)
    # Actual independent launch review of this immutable signed plan. No
    # owner limit or manifest/launch revoke occurs in this fresh positive fixture.
    rr="customer_strategy_launch_reviewer";br="customer_strategy_transport_broker"
    ra="synthetic-independent-A01-launch";ba="synthetic-independent-A01-broker"
    plan_sha=w["execution_plan_sha"];payload=p["provider"]["payload_sha256"]
    check("launch_no_prior_owner_or_launch_revocation",panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_revoked),(SELECT count(*) FROM snapshot_v1.manifest_launch_revoked)"),[(0,0)])
    check("launch_exact_installed_prerequisites",panel.admin("SELECT snapshot_v1.manifest_launch_prerequisites(),snapshot_v1.broker_metadata_prerequisites()"),[(True,True)])
    def approve(plan_hash=plan_sha,request_hash=request.request_sha256,payload_hash=payload,expires=a.lease_until):
        return call(panel,rr,"SELECT snapshot_v1.approve_manifest_launch(%s,%s,%s,to_timestamp(%s))",(plan_hash,request_hash,payload_hash,expires))
    check("launch_unbound_reviewer_refused",approve(),False)
    with panel.pg.connect("snapshot_owner",panel.pg.ROLES["snapshot_owner"]) as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
        c.execute("INSERT INTO snapshot_v1.manifest_launch_binding VALUES(%s,%s,%s,%s,%s,'A01')",(rr,t,s,j,ra))
        c.execute("INSERT INTO snapshot_v1.manifest_broker_binding VALUES(%s,%s,%s,%s,'A01',%s,1)",(br,t,s,j,ba));c.commit()
    check("launch_wrong_plan_refused",approve(plan_hash="0"*64),False)
    check("launch_wrong_payload_refused",approve(payload_hash="1"*64),False)
    check("launch_beyond_original_lease_refused",approve(expires=a.lease_until+1),False)
    tick=time.monotonic()
    check("launch_independent_exact_approval",approve())
    check("launch_replay_refused",approve(),False)
    check("launch_exact_signed_owner_binding",panel.admin("""SELECT request_key,stage,reviewer_actor,plan_sha,request_sha,payload_sha,configuration_sha,credential_ref,credential_generation,floor(extract(epoch FROM expires_at))::bigint
         FROM snapshot_v1.manifest_launch_approval WHERE (tenant_id,subject,job_id)=(%s,%s,%s)""",(t,s,j)),[(key,"A01",ra,plan_sha,request.request_sha256,payload,w["config_sha"],w["credential_ref"],w["credential_generation"],a.lease_until)])
    check("launch_actual_canonical_presend_audit",repo.audit(AuditEvent("PRESEND","AUTHORIZED",request.request_sha256)))
    print("SIGNED_A01_PHASE_launch",round(time.monotonic()-tick,3),"remaining",a.lease_until-int(time.time()),flush=True)
    check("launch_exact_durable_observed_request",panel.admin("SELECT request_sha,payload_sha,attempt_id FROM snapshot_v1.manifest_launch_observed WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",(t,s,j)),[(request.request_sha256,payload,attempt.attempt_id)])
    check("launch_still_original_lease_presend",panel.admin("""SELECT at.state,at.request_sha256,at.lease_generation,q.state,q.lease_owner,floor(extract(epoch FROM q.lease_until))::bigint
        FROM snapshot_v1.role_attempt at JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(at.tenant_id,at.subject,at.job_id)
        WHERE (at.tenant_id,at.subject,at.job_id)=(%s,%s,%s)""",(t,s,j)),[("PRESEND",request.request_sha256,1,"RUNNING",k.worker_actor,a.lease_until)])
    with db() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,k.worker_actor))
        try:permits=c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,j,k.worker_actor,1,request.request_sha256,p["provider"]["payload_sha256"],a.model)).fetchall()
        except psycopg.errors.InsufficientPrivilege as exc:
            check("claim_default_send_fence",exc.diag.message_primary,"manifest A01 send remains disabled");c.rollback()
        else:
            # The installed routed guard may return an empty set instead of raising.
            # Never accept a nonempty permit, even if ciphertext is unavailable.
            check("claim_default_send_fence",permits,[])
    check("claim_default_send_denial_zero_durable_dispatch_usage",count_state(),[("RUNNING",1,1,0,0)])
    check("claim_no_ciphertext_after_send_denial",no_cipher(),0)
    check("launch_no_revocation_or_broker_send",panel.admin("""SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_revoked),(SELECT count(*) FROM snapshot_v1.manifest_launch_revoked),
      (SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),(SELECT count(*) FROM snapshot_v1.manifest_broker_request),(SELECT count(*) FROM snapshot_v1.production_dispatch),
      (SELECT count(*) FROM snapshot_v1.production_usage_receipt)"""),[(0,0,0,0,0,0)])
    from signed_a01_mtls_broker_actual_case import run as wire
    raw,permit,response=wire(panel,a,request,p,w,contract,content,policy,secrets_material,connect,check)
    print(json.dumps({"actual_signed_A01_protected_local_tls":1,"actual_broker_observed":True,"production_dispatch_rows":1,"external_provider_calls":0,"exact_request_and_response_observation":True}),flush=True)
    from signed_a01_mtls_receipt_actual_case import run as receipt
    tick=time.monotonic();independent=receipt(panel,a,request,policy,permit,raw,response,check)
    print("SIGNED_A01_PHASE_independent_receipt",round(time.monotonic()-tick,3),"remaining",a.lease_until-int(time.time()),flush=True)
    print(json.dumps({"actual_signed_A01_independent_receipt":True,"actual_usage_rows":1,"exact_protected_observation_confirmation":True,"external_provider_calls":0}),flush=True)
    from signed_a01_independent_acceptance_case import run as accept
    tick=time.monotonic();accept(panel,a,request,repo,STATE["plan"],attempt,independent,connect,STATE["reviewer"],"synthetic-independent-A01-evidence",check)
    print("SIGNED_A01_PHASE_independent_acceptance",round(time.monotonic()-tick,3),"remaining",a.lease_until-int(time.time()),flush=True)
    check("claim_owner_envelope_unchanged",panel.admin("SELECT envelope FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,key)),[(envelope,)])
    check("claim_held_unchanged_zero_settled",panel.admin("""SELECT r.amount,o.state,b.held,b.settled FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o USING(tenant_id,request_key)
      JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key='synthetic-A01-hold'""",(t,)),[(1,"HELD",1,0)])

def main():
    if (os.environ.get("GITHUB_ACTIONS"),os.environ.get("GITHUB_REPOSITORY"),os.environ.get("SMARTON_SIGNED_A01_MEASURED_POSITIVE_ONLY"))!=("true","kosker-07/Smarton","yes"):
        raise RuntimeError("exact positive fixture only")
    # Consume review switch before strict native consent process preflight.
    os.environ.pop("SMARTON_SIGNED_A01_MEASURED_POSITIVE_ONLY")
    # Preserve exact native fixture and Docker command; classify only failure in this scratch run.
    from ga4_native_exact_startup_probe import native,measured_call
    native.call=measured_call
    import customer_strategy_openai_v4_start_panel_ci as v4
    source=exact("tests/deploy/customer_strategy_openai_v4_start_panel_ci.py","89ed3e3778ca6a6a80e8a9a38cafc8a1a307beda")
    a='            with panel.pg.connect(LIMIT,panel.passwords[LIMIT]) as c:\n                check("v4_actual_policy_manifest_metadata_accepted"'
    source=swap(source,a,'            before_manifest(panel,key,envelope,cmd)\n'+a)
    source=swap(source,"interval '30 minutes',5000,%s","interval '30 minutes',50000,%s")
    a='            status(view,"WORKING","v4_own_tr_started_pending",refresh=True,button_enabled=False)'
    source=swap(source,a,'            after_manifest(panel,key,envelope,cmd)\n'+a)
    source=swap(source,'check("v4_no_prepared_A01_no_late_A02_plan",','check("positive_prepared_A01_no_late_A02_plan",')
    source=swap(source,'[(0,0)])\n        check("v4_no_actual_vault_budget_dispatch_usage_or_attempt_grants"','[(1,0)])\n        check("accept_vault_budget_derived_grants_one_fixture_usage"')
    source=swap(source,'[(0,0,0,0,0,0)])','[(1,1,1,1,1,1)])')
    source=swap(source,'"actual_manifest_metadata_only":True','"actual_manifest_metadata_only":False')
    source=swap(source,'    finally:\n        with panel.pg.admin_connect("smarton") as c:\n            for role in sorted(TEMP):','    finally:\n        if STATE and "positive_all_A01_services_retired" not in CHECKS:retire_roles(panel)\n        with panel.pg.admin_connect("smarton") as c:\n            for role in sorted(TEMP):')
    ns=dict(vars(v4));ns.update(__name__="positive_signed_A01_v4",before_manifest=before_manifest,after_manifest=after_manifest,STATE=STATE,CHECKS=[],retire_roles=retire_roles)
    # Separate cleanup tracking in original fixture namespace.
    ns["positive_retired"]=lambda:"positive_all_A01_services_retired" in CHECKS
    source=source.replace('"positive_all_A01_services_retired" not in CHECKS','not positive_retired()')
    exec(compile(source,v4.__file__,"exec"),ns);v4.run_strategy=ns["run_strategy"]
    old_extend=v4.extend_panel
    def extend_panel(panel):
        panel=old_extend(panel)
        old='for r in sorted(SIX|{"customer_strategy_starter","customer_strategy_dispatcher"}))'
        return swap(panel,old,'for r in sorted(SIX|{"customer_strategy_starter","customer_strategy_dispatcher"}|'+repr(set(HOST_REVIEW))+'))')
    v4.extend_panel=extend_panel
    path="tests/deploy/customer_strategy_openai_a02_dormant_start_panel_ci.py"
    code=exact(path,"586d6d7d3ae0b65f4defc340926829241a4a96db")
    # Pin and then adapt only final count in outer scratch fixture; initial zero proof retained.
    old_pin=v4.pin
    def claim_pin(path,want):
        pinned=old_pin(path,want)
        if path==v4.PRIOR:
            anchor='    # Same unchanged panel/collector code; inspect exact alternate journal'
            pinned=swap(pinned,anchor,'''    swap('check("combined_real_provider_dispatch_remains_zero",self.admin("SELECT count(*) FROM snapshot_v1.production_dispatch"),[(0,)])','check("combined_one_fixture_broker_dispatch",self.admin("SELECT count(*) FROM snapshot_v1.production_dispatch"),[(1,)])')
'''+anchor)
            pinned=swap(pinned,'check("combined_alternate_no_role_attempt_or_production_dispatch",PANEL.admin("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_dispatch)"),[(0,0)])','check("combined_alternate_one_role_attempt_grant_one_fixture_dispatch",PANEL.admin("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_dispatch)"),[(1,1)])')
        return pinned
    v4.pin=claim_pin
    ns={"__name__":"claim_signed_A01_exact_dormant","__file__":str(ROOT/path)}
    exec(compile(code,ns["__file__"],"exec"),ns);ns["main"]()
secrets_material=secrets.token_bytes(32)
if __name__=="__main__":main()
