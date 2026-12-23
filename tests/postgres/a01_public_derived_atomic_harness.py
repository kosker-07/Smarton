"""Actual 035 atomic A01 hold → 030 worker → independent A15 → 031 A02 public projection."""
from pathlib import Path
from datetime import date,datetime,timezone,timedelta
from hashlib import sha256
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
import sys,os,json,time,secrets
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile
from internal.db.ga4_customer_migration import migrate_ga4_customer,verify_ga4_customer
from internal.db.a13_migration import migrate_a13,verify_a13,ROLES as A13_ROLES,VERSION,PLAN
from internal.db.migration_authority import MigrationBlocked
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest as session_digest
from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
from internal.contracts.service import Context,Submission,Response
from internal.queue.postgres import PostgresQueue
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request
from internal.skills.role_execution import Authority,ExecutionKey,RoleExecutionCoordinator,ApprovedEvidence,REVIEWED_MANIFEST,State
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.role_attempts import RoleAttemptRepository,_COLUMNS,_digest
from internal.skills.model_output import Usage
from internal.skills.openai_transport import OpenAIResponsesTransport,_payload
from internal.skills.production_receipt import ProductionUsageReviewer
from internal.vault.customer_keys import VaultCipher,VaultAdminRepository,VaultSessionBinding,ProviderMode,TenantKeyResolver
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob
from internal.runtime.worker_authority import _reviewed,PrivateDraftStore,_json
SKILL="marketing-competitor-profiling"
SKILL_SHA="29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2"
ENVELOPE_SHA="e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853"
from internal.recovery.quarantine import RecoveryQuarantine
from internal.runtime.a01_promotion import A01Promotion
from internal.runtime.a01_worker import build_a01_source_worker
from internal.runtime.a01_public_derived import A01PublicProjector,A02PublicEvidenceReader,A01ReviewSourceReader,verify_public_content,exact_review_pass_digest
from dataclasses import replace
from internal.runtime.a01_claim import A01Claim
from internal.runtime.a01_atomic_hold import A01AtomicHold
from internal.runtime.a01_source_plan import A01SourcePlan
from internal.runtime.a01_public_evidence import PublicSnapshot,WEB,ADS
from internal.runtime.worker import WorkerScope,QueueWorker,Tick

def h(value):return sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()

def main():
    if pg.HOST!='127.0.0.1' or pg.ADMIN_USER!='smarton_ci' or pg.ADMIN_PASSWORD!='a01_derived_atomic_disposable_test_only':
        raise AssertionError('fixture only')
    derived_scenario=os.environ.get('A01_DERIVED_FIXTURE')
    if derived_scenario not in ('source_revoke','derived_revoke','consent_expiry','legacy_accept'):raise AssertionError('scenario')
    scenario='success'
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_a13_'+r for r in CANONICAL})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    def factory(role):return lambda:db(role)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    with admin() as c:expect('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    secrets019={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    with admin() as c:expect('canonical019',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=secrets019)['current'],'019_profile')
    pg.ROLES.update(secrets019)
    secret020='fixture_'+secrets.token_hex(24)
    with admin() as c:expect('canonical020',migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=secret020)['current'],'020_ga4_customer')
    pg.ROLES['ga4_customer_reader']=secret020
    from psycopg import sql
    from internal.db.a13_source_migration import migrate_a13_source,verify_a13_source
    with admin() as c:
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
    passwords={r:'fixture_'+secrets.token_hex(24) for r in A13_ROLES}
    with admin() as c:expect('canonical023',migrate_a13(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=passwords)['current'],VERSION)
    pg.ROLES.update(passwords)
    with admin() as c:expect('canonical024',migrate_a13_source(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)['current'],'024_a13_ga4_source_lineage')
    with db('snapshot_owner') as c:expect('exact024',verify_a13_source(c,expected_database=pg.DB)['current'],'024_a13_ga4_source_lineage')
    roles=('a01_source_approver','a01_source_importer','a01_source_reader','a01_plan_reader','a01_promotion_writer','a01_derived_projector','a01_derived_approver','a01_derived_reader','a01_review_source_reader','a01_hold_writer','gm_evidence_approver','gm_readiness_reader','gm_input_reader','a14_aggregate_approver','a14_aggregate_reader')
    pg.ROLES.update({r:'fixture_'+secrets.token_hex(24) for r in roles})
    with admin() as c:
        ledger=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length=0')
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length_on_error=0')
        c.execute((pg.ROOT/'internal/db/025_gm_evidence_readiness.proposal.sql').read_text(),prepare=False)
        c.execute((pg.ROOT/'internal/db/026_a13_validated_aggregates.proposal.sql').read_text(),prepare=False)
        c.execute((pg.ROOT/'internal/db/027_a01_public_evidence_intake.proposal.sql').read_text(),prepare=False)
        c.execute((pg.ROOT/'internal/db/028_gm_input_binding.proposal.sql').read_text(),prepare=False)
        c.execute((pg.ROOT/'internal/db/029_gm_evidence_hardening.proposal.sql').read_text(),prepare=False)
        c.execute((pg.ROOT/'internal/db/030_a01_source_fenced_worker.proposal.sql').read_text(),prepare=False)
        c.execute('ALTER ROLE a01_derived_projector SET log_parameter_max_length=0')
        c.execute('ALTER ROLE a01_derived_projector SET log_parameter_max_length_on_error=0')
        c.execute((pg.ROOT/'internal/db/031_a01_public_derived_projection.proposal.sql').read_text(),prepare=False)
        c.execute((pg.ROOT/'internal/db/032_gm_scoped_preclaim_proof.proposal.sql').read_text(),prepare=False)
        c.execute((pg.ROOT/'internal/db/035_a01_atomic_hold.proposal.sql').read_text(),prepare=False)
        expect('review_only_027_030_031_035_no_canonical_adoption',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
    from internal.runtime.a13_projection_repository import PrivateA13ProjectionCollector
    with TemporaryDirectory() as folder:
        guard=PrivateA13ProjectionCollector(factory('a13_projection_writer'),expected_database=pg.DB,private_directory=folder,require_source_lineage=True)
        expect('strict_original_024_collector_ready_after_all_proposals',guard.ready(),True)
    worker='fixture-a01';tenant='Lale';subject='Okur';jobid='fixture-a01-draft'
    for t in (tenant,'Çam'):
        with db('snapshot_seed') as c:
            pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES (%s,%s,'artifact_producer_A01',true)",(t,worker))
            c.execute("INSERT INTO snapshot_v1.queue_grant VALUES (%s,'Okur',true,statement_timestamp()+interval '1 hour')",(t,))
    reviewer_id='fixture-a15';tester_id='fixture-evidence';a02worker='fixture-a02'
    with db('snapshot_seed') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES ('Lale','Other','viewer',true),('Lale',%s,'artifact_reviewer_A15',true),('Lale',%s,'artifact_evidence',true),('Lale',%s,'artifact_producer_A02',true)",(reviewer_id,tester_id,a02worker))
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    token=authority.issue(VerifiedIdentity(tenant,subject,True));d=session_digest(token)
    foreign=session_digest(authority.issue(VerifiedIdentity('Çam',subject,True)))
    other=session_digest(authority.issue(VerifiedIdentity(tenant,'Other',True)))
    gen=BrowserGenerations(factory('browser_session_runtime'),expected_database=pg.DB)
    browser=gen.bootstrap();ptr=gen.begin(browser,0)
    assert gen.commit(browser,ptr.generation,d)==BrowserPointer(ptr.generation,d)
    with db('vault_admin_issuer') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES ('Lale','Okur',clock_timestamp()+interval '1 hour',true)")
    vcipher=VaultCipher(lambda _:b'z'*32,'fixture-v1')
    vault=VaultAdminRepository(factory('vault_writer'),vcipher,expected_database=pg.DB,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    vb=VaultSessionBinding(session_digest(browser),ptr.generation,d);ctx=Context(tenant,subject,True,True)
    vctx=Context(tenant,subject,True)
    expect('fixture_encrypted_key',vault.handle(vctx,'rotate',{'apiKey':'sk-synthetic-never-sent-a01','monthlyCapMinor':None},vb),Response(200,{'configured':True}))
    with admin() as c:period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    with db('owner_spend_approver') as c:c.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES (%s,1000,%s)",(period,h('fixture server')))
    expect('fixture_cap',vault.handle(vctx,'cap',{'monthlyCapMinor':100},vb),Response(200,{'configured':True}))
    with admin() as c:vref=c.execute("SELECT key_ref FROM snapshot_v1.customer_api_vault WHERE tenant_id='Lale'").fetchone()[0]
    if period!=date(2026,12,1):
        with db('snapshot_seed') as c:
            pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Lale','operating',%s,'USD',100)",(period,))
    queue=PostgresQueue(factory('queue_runtime'),factory('queue_reviewer'))
    budget=BudgetAuthority(factory('budget_runtime'),factory('budget_receipt_issuer'),factory('budget_reconciler'),expected_database=pg.DB)
    expect('queue_admission',queue.submit(ctx,jobid),Submission.COMMITTED)
    key=ExecutionKey(tenant,subject,jobid,worker,1)
    captured=int(time.time())-30
    inputs=(PublicSnapshot(WEB,'https://www.iana.org/domains/reserved',captured,'public_educational_content','public_web'),
            PublicSnapshot(ADS,'https://adstransparency.google.com/',captured,'public_ad_observed','google_ads_transparency'))
    refs=tuple(ArtifactInput('a01-'+str(i)*32,tenant,doc.kind,doc.digest,'PUBLIC_EVIDENCE',None,True) for i,doc in enumerate(inputs,1))
    job=RoleJob(tenant,refs,(),worker)
    plan=A01SourcePlan(key=key,job=job,scope_id='fixture-grant',scope_generation=1,planned_connections=factory('a01_plan_reader'),running_connections=factory('a01_source_reader'),expected_database=pg.DB)
    expect('plan_without_sources_denied',plan.ready(),False)
    def add_source(ref,doc):
        with db('a01_source_approver') as c:
            expect('exact_source_approval_'+doc.kind,c.execute('SELECT snapshot_v1.a01_approve_public(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(tenant,subject,ref.id,jobid,worker,1,'fixture-grant',1,_digest(job),doc.kind,doc.digest,int(time.time())+600,True)).fetchone(),(True,))
        with db('a01_source_importer') as c:
            expect('exact_source_import_'+doc.kind,c.execute('SELECT snapshot_v1.a01_import_public(%s,%s,%s,%s,%s,%s,%s,%s)',(tenant,subject,ref.id,doc.kind,doc.source_url,doc.captured_at_utc_epoch,doc.observation,doc.channel)).fetchone(),(True,))
    def revoke_source():
        with db('a01_source_approver') as c:
            expect('real_source_revoked',c.execute('SELECT snapshot_v1.a01_revoke_public(%s,%s,%s)',(tenant,subject,refs[0].id)).fetchone(),(True,))
    add_source(refs[0],inputs[0]);expect('single_source_plan_denied',plan.ready(),False)
    add_source(refs[1],inputs[1]);expect('actual_pre_reserve_pair_ready',plan.ready(),True)
    for ref,doc in zip(refs,inputs):expect('exact_planned_bytes_'+doc.kind,plan.planned(key,ref.id).content,doc.normalized())
    expect('running_reader_preclaim_denied',plan.current(key,refs[0].id),None)
    def report(calls):
        print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'actual_QueueWorker_tick':scenario!='revoke_before_reserve','production_shaped_synthetic_provider':True,
          'external_provider_calls':0,'synthetic_provider_callbacks':len(calls),'scenario':derived_scenario,'canonical031_adopted':False,'canonical035_adopted':False,'a01_atomic_hold':True}))
    with admin() as c:
        deadline,lease_until=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM clock_timestamp()))::bigint+45 FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone()
    now=int(time.time())
    a=Authority(key,'A01',SKILL,'w10-v1',SKILL_SHA,ENVELOPE_SHA,REVIEWED_MANIFEST,job,'role-artifact-v2','fixture-grant',1,
     'fixture-hold',1,'operating','USD',10000,'gpt-approved-test','gpt-primary','openai','fixture-idem',deadline,lease_until,now+50,now+50,
     1000,1000,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
    vals=dict(tenant_id=tenant,subject=subject,job_id=jobid,worker_actor=worker,lease_generation=key.lease_generation,
      role=a.role,skill=a.skill,version=a.version,skill_sha256=a.skill_sha256,envelope_sha256=a.envelope_sha256,
      manifest_sha256=a.manifest_sha256,role_job_sha256=_digest(job),authority_sha256=_digest(a),policy_version=a.policy_version,
      scope_grant_id=a.scope_grant_id,scope_generation=a.scope_generation,reservation_id=a.reservation_id,reservation_generation=a.reservation_generation,
      reserved_microusd=a.reserved_microusd,model=a.model,route=a.route,idempotency_key=a.idempotency_key,deadline=deadline,lease_until=lease_until,
      grant_expires_at=a.grant_expires_at,reservation_expires_at=a.reservation_expires_at,max_input_tokens=a.max_input_tokens,max_output_tokens=a.max_output_tokens,
      fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
    with admin() as c:
        expect('no_generic_a01_hold_before_atomic_quote',c.execute("SELECT count(*) FROM snapshot_v1.reservation WHERE tenant_id=%s AND request_key=%s",(tenant,a.reservation_id)).fetchone(),(0,))
    with db('production_grant_issuer') as c:
        pg.bind(c,tenant);c.execute("""INSERT INTO snapshot_v1.a01_hold_approval
         VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (tenant,subject,jobid,worker,1,a.scope_grant_id,a.scope_generation,_digest(job),_digest(a),a.reservation_id,1,period,a.model,h('fixture-config'),vref,a.grant_expires_at,a.reservation_expires_at,a.lease_until))
    def reserve(values=None):
        with db('a01_hold_writer') as c:
            return c.execute('SELECT * FROM snapshot_v1.reserve_a01_operating(%s,%s,%s,%s,%s,%s,%s,%s)',
              values or (tenant,subject,jobid,worker,1,a.scope_grant_id,a.scope_generation,_digest(job))).fetchone()
    expect('wrong_scope_no_hold',reserve((tenant,subject,jobid,worker,1,'wrong',1,_digest(job))),('stopped',None))
    with db('a01_hold_writer') as c:
        expect('hold_executor_only',c.execute("""SELECT has_function_privilege(current_user,'snapshot_v1.reserve_a01_operating(text,text,text,text,bigint,text,bigint,text)','EXECUTE'),
        NOT has_function_privilege(current_user,'snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint)','EXECUTE'),
        NOT has_table_privilege(current_user,'snapshot_v1.budget','UPDATE'),NOT has_table_privilege(current_user,'snapshot_v1.a01_hold_approval','SELECT')""").fetchone(),(True,True,True,True))
    hold_adapter=A01AtomicHold(factory('a01_hold_writer'),expected_database=pg.DB)
    expect('disabled_hold_adapter_denied',hold_adapter.reserve(plan,enabled=False).reason,'stopped')
    def real_adapter_hold(_):
        answer=hold_adapter.reserve(plan,enabled=True);return answer.reason,answer.state
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(real_adapter_hold,range(2)))
    expect('concurrent_atomic_hold_once',sorted(results),[('replay','HELD'),('reserved','HELD')])
    with admin() as c:
        expect('exact_one_hold_and_binding',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key='fixture-hold'),(SELECT count(*) FROM snapshot_v1.a01_hold_binding WHERE reservation_id='fixture-hold')").fetchone(),(1,1))
    with db('production_grant_issuer') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(vals[k] for k in _COLUMNS))
    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True)
    manifest,content=_reviewed()
    def coordinator(**kwargs):
        opts=dict(expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda k:repo.current(k),evidence=plan.current,
                  claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit,enable_role_artifact_v2=True)
        opts.update(kwargs);return RoleExecutionCoordinator(manifest,content,**opts)
    _,request=coordinator(audit=lambda _:True,evidence=plan.planned)._prepare(key,a)
    payload=h(_payload(request));config=h('fixture-config')
    with db('production_provider_approver') as c:
        pg.bind(c,tenant);c.execute("""INSERT INTO snapshot_v1.production_provider_approval
          (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,clock_timestamp()+interval '45 seconds')""",
          (tenant,subject,jobid,key.lease_generation,_digest(a),a.model,request.request_sha256,payload,config,vref))
    expect('preclaim_attempt_authority_denied',repo.current(key),None)
    scope=WorkerScope(tenant,subject,worker)
    def claim_adapter(**kw):
        args=dict(scope=scope,job_key=jobid,scope_grant_id=a.scope_grant_id,credential_ref=vref,configuration_sha256=config,expected_database=pg.DB);args.update(kw)
        return A01Claim(factory('role_attempt_runtime'),**args)
    adapter=claim_adapter()
    expect('restricted_claim_adapter_ready',adapter.ready(),True)
    for name,kw in [('wrong_scope',{'scope_grant_id':'wrong'}),('wrong_config',{'configuration_sha256':h('wrong')}),('wrong_vault_ref',{'credential_ref':'ref-wrong'})]:
        expect('preclaim_'+name,claim_adapter(**kw).claim(),None)
    with admin() as c:
        expect('invalid_claims_leave_planned',c.execute("SELECT state,generation,lease_until FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone(),('PLANNED',0,None))
    resolver=TenantKeyResolver(repo,vcipher,key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    review=ProductionUsageReviewer(factory('production_usage_reviewer'),key,lambda e:Usage(e.input_tokens,e.output_tokens,12),expected_database=pg.DB)
    calls=[]
    reply={'result_schema_version':2,'status':'DRAFT','evidence_ids':[r.id for r in refs],
       'proposed_actions':[{'action':'draft_competitor_profile','artifact_hash':None}],'artifact_hashes':[],'confidence':0.75,'blockers':[],'next_task_proposals':[],
       'artifact':{'kind':'A01_competitor_profile','items':[
         {'classification':'public_content','title':{'tr':'Kamusal içerik','en':'Public content'},'interpretation':{'tr':'Kamuya açık eğitim içeriği gözlemi.','en':'Public educational content observation.'},'evidence_ids':[refs[0].id]},
         {'classification':'observed_ad','title':{'tr':'Reklam gözlemi','en':'Ad observation'},'interpretation':{'tr':'Yalnızca görünen reklam bilgisi.','en':'Only publicly visible advertising information.'},'evidence_ids':[refs[1].id]}],
         'limitations':[{'tr':'Sentetik kayıt; gerçek reklam kararı değildir.','en':'Synthetic fixture; not an advertising decision.'}]}}
    def synthetic_send(body,credential,timeout):
        expect('fixture_key_only',credential,'sk-synthetic-never-sent-a01');calls.append(h(body))
        return json.dumps({'id':'resp_fixture_a01','status':'completed','model':a.model,'output':[{'type':'message','role':'assistant','status':'completed','content':[{'type':'output_text','text':json.dumps(reply)}]}],'usage':{'input_tokens':10,'output_tokens':5}}).encode()
    def consume(request,payload_sha):
        if scenario=='revoke_before_dispatch':revoke_source()
        return repo.consume_dispatch(request,payload_sha)
    def reverify(request,payload_sha):
        if scenario=='revoke_before_reverify':revoke_source()
        return repo.reverify_dispatch(request,payload_sha)
    transport=OpenAIResponsesTransport(consume_permit=consume,reverify_permit=reverify,token_count=lambda *_:100,
       resolve_credential=resolver,verify_usage=review,allowed_models=frozenset({a.model}),enabled=True,send_once=synthetic_send)
    with TemporaryDirectory() as directory:
        store=PrivateDraftStore(directory)
        try:
            promoter=A01Promotion(factory('a01_promotion_writer'),expected_database=pg.DB,private_store=store,authority_current=plan.both_current)
            actual=build_a01_source_worker(queue=queue,scope=scope,plan=plan,repo=repo,
                attempt_connections=factory('role_attempt_runtime'),promotion_connections=factory('a01_promotion_writer'),private_store=store,
                expected_database=pg.DB,credential_ref=vref,configuration_sha256=config,model=a.model,manifest=manifest,content=content,transport=transport)
            expect('actual_worker_ready',actual._ready(),True)
            if scenario=='revoke_before_claim':
                revoke_source()
                expect('claim_after_source_revocation_denied',adapter.claim(),None)
                expect('worker_no_claim_after_revocation',actual.tick(),Tick.HOLD)
                expect('no_provider_after_claim_denied',calls,[])
                with admin() as c:expect('revoked_claim_leaves_planned',c.execute("SELECT state,generation,lease_until FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone(),('PLANNED',0,None))
                report(calls);return
            result=actual.tick()
            if scenario!='success':
                expect('worker_revoked_dispatch_not_promoted',result in (Tick.NOT_PROMOTED,Tick.HOLD),True)
                expect('no_provider_after_revocation',calls,[])
                with admin() as c:
                    expect('no_receipt_after_source_revocation',c.execute("SELECT count(*) FROM snapshot_v1.artifact_receipt").fetchone(),(0,))
                    expect('no_usage_after_source_revocation',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt").fetchone(),(0,))
                    expect('dispatch_consumption_at_most_once',c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone(),(0 if scenario=='revoke_before_dispatch' else 1,))
                report(calls);return
            expect('actual_worker_tick_review_pending',result,Tick.REVIEW_PENDING)
            expect('exact_single_synthetic_provider_callback',calls,[payload])
            with admin() as c:
                row=c.execute("SELECT state,generation,producer,draft_sha256,lease_owner,lease_until FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone()
                expect('worker_durable_queue_review',row[:3],('REVIEW_PENDING',1,worker))
                expect('worker_released_lease',row[4:],(None,None))
                digest=row[3];expect('worker_durable_content_exact',store.contains(key,digest),True)
                expect('worker_durable_exact_receipt',c.execute("SELECT receipt_id,digest,actor_role,provenance FROM snapshot_v1.artifact_receipt WHERE tenant_id=%s AND job_subject=%s AND job_key=%s",(tenant,subject,jobid)).fetchall(),[('draft-'+digest,digest,'A01','AGENT_ARTIFACT')])
                expect('worker_exact_queue_events',c.execute("SELECT state FROM snapshot_v1.queue_event WHERE tenant_id=%s AND subject=%s AND request_key=%s ORDER BY revision",(tenant,subject,jobid)).fetchall(),[('PLANNED',),('RUNNING',),('REVIEW_PENDING',)])
                expect('worker_one_real_db_usage_receipt',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,jobid)).fetchone(),(1,))
                expect('exact_atomic_hold_authority_provider_binding',c.execute("""SELECT h.authority_sha,h.scope_id,h.job_sha,h.model,h.config_sha,h.credential_ref,h.amount,b.reservation_id
                 FROM snapshot_v1.a01_hold_approval h JOIN snapshot_v1.a01_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
                 JOIN snapshot_v1.role_attempt_grant g ON (g.tenant_id,g.subject,g.job_id,g.lease_generation)=(h.tenant_id,h.subject,h.job_id,h.generation)
                 JOIN snapshot_v1.production_provider_approval p ON (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(g.tenant_id,g.subject,g.job_id,g.lease_generation)
                 WHERE h.tenant_id=%s AND h.subject=%s AND h.job_id=%s AND h.authority_sha=g.authority_sha256 AND h.authority_sha=p.authority_sha256
                 AND h.config_sha=p.configuration_sha256 AND h.credential_ref=p.credential_ref AND h.model=p.model AND h.reservation_id=g.reservation_id""",(tenant,subject,jobid)).fetchone(),
                  (_digest(a),a.scope_grant_id,_digest(job),a.model,config,vref,1,a.reservation_id))

            expect('worker_no_repeat_after_terminal',actual.tick(),Tick.HOLD)
            expect('worker_still_exact_one_callback',calls,[payload])
            with admin() as c:
                expect('exact_two_source_lineage_rows',c.execute("SELECT source_receipt_id,source_sha256,source_kind FROM snapshot_v1.a01_output_source ORDER BY source_receipt_id").fetchall(),[(r.id,r.digest,r.kind) for r in refs])
                expect('a01_exact_artifact_kind',c.execute("SELECT kind FROM snapshot_v1.artifact_receipt").fetchone(),('A01_competitor_profile',))
            raw_path=next(Path(directory).glob('*.json'));raw=raw_path.read_bytes();doc=json.loads(raw)
            expect('exact_private_artifact_hash',h(raw),digest)
            expect('meaningful_role_artifact_v2',doc['result_schema_version'],2)
            expect('meaningful_two_observed_classifications',[x['classification'] for x in doc['artifact']['items']],['public_content','observed_ad'])
            expect('no_execution_authorization',doc['execution_authorized'],False)
            expect('draft_requires_review',doc['artifact_state'],'DRAFT_REVIEW_REQUIRED')
            expect('distinct_artifact_evidence_ids',[x['evidence_ids'] for x in doc['artifact']['items']],[[refs[0].id],[refs[1].id]])
            expect('no_repeat_promotion',promoter.promote(key,digest),False)
            # Real independent source reader, proof receipt and A15 review.
            review_sources=A01ReviewSourceReader(factory('a01_review_source_reader'),expected_database=pg.DB)
            projector=A01PublicProjector(factory('a01_derived_projector'),expected_database=pg.DB)
            expect('producer_cannot_review_sources',review_sources.read(key,parent_digest=digest,review_actor=worker),None)
            actual_sources=review_sources.read(key,parent_digest=digest,review_actor=tester_id)
            expect('evidence_worker_reads_two_exact_source_bytes',actual_sources,{r.id:doc.normalized() for r,doc in zip(refs,inputs)})
            independent=verify_public_content(raw,digest,actual_sources)
            expect('project_denies_before_any_review',projector.project(key,raw,independent),None)
            authority_meta=ArtifactAuthority(factory('artifact_writer'),factory('artifact_evidence_writer'),factory('artifact_reviewer'),factory('artifact_reader'),expected_database=pg.DB)
            target_job=ArtifactJob(subject,jobid,1)
            a15=ArtifactActor(tenant,reviewer_id,'A15',True);tester=ArtifactActor(tenant,tester_id,'EVIDENCE',True)
            target=authority_meta.read(a15,target_job,'draft-'+digest,review_target=True)
            expect('a15_actual_immutable_review_target',(target.digest,target.producer_id,target.provenance),(digest,worker,'IMMUTABLE_ARTIFACT'))
            if derived_scenario=='legacy_accept':
                expect('legacy_queue_accept_without_pass',queue.accept(tenant,subject,jobid,reviewer_id,digest),True)
                expect('legacy_accepted_without_proof_denied_projection',projector.project(key,raw,independent),None)
                report(calls);return
            expect('actual_independent_content_test_receipt',authority_meta.record_verified_test(tester,target_job,'test-'+independent.proof_sha256,independent.proof_sha256,target,verified_test=True),'registered')
            proof=authority_meta.read(a15,target_job,'test-'+independent.proof_sha256)
            expect('a15_reads_exact_test_proof',(proof.digest,proof.target_sha256),(independent.proof_sha256,digest))
            a15_sources=review_sources.read(key,parent_digest=digest,review_actor=reviewer_id)
            a15_check=verify_public_content(raw,digest,a15_sources)
            expect('independent_a15_recheck_same_content',a15_check,independent)
            verdict_sha=exact_review_pass_digest(a15_check,reviewer_id)
            expect('actual_separate_a15_content_pass',authority_meta.record_independent_review(a15,target_job,'review-'+verdict_sha,verdict_sha,target,proof,'PASS',independently_verified=True),'registered')
            expect('actual_pass_before_queue_accept_denies_projection',projector.project(key,raw,independent),None)
            expect('actual_queue_accept_after_independent_pass',queue.accept(tenant,subject,jobid,reviewer_id,digest),True)
            derived=projector.project(key,raw,independent)
            expect('distinct_derived_identity',derived is not None and derived[0]!='draft-'+digest and derived[1]!=digest,True)
            expect('idempotent_derived_projection',projector.project(key,raw,independent),derived)
            with admin() as c:
                payload_row=c.execute("SELECT source_artifact_sha256,review_sha256,proof_sha256,content FROM snapshot_v1.a01_public_derived").fetchone()
                expect('exact_original_parent_and_independent_review_hashes',payload_row[:3],(digest,verdict_sha,independent.proof_sha256))
                derived_doc=json.loads(payload_row[3]);expect('distinct_derived_kind',derived_doc['kind'],'A01_public_competitor_profile')
                expect('derived_backlink_to_exact_atomic_origin',c.execute("""SELECT count(*) FROM snapshot_v1.a01_public_derived d
                 JOIN snapshot_v1.a01_output_source x ON (x.tenant_id,x.subject,x.job_id,x.generation,x.artifact_receipt_id)=(d.tenant_id,d.subject,d.source_job,d.source_generation,d.source_artifact_id)
                 JOIN snapshot_v1.a01_hold_binding b ON (b.tenant_id,b.subject,b.job_id,b.generation)=(x.tenant_id,x.subject,x.job_id,x.generation)
                 WHERE d.tenant_id=%s AND d.derived_id=%s AND b.reservation_id=%s""",(tenant,derived[0],a.reservation_id)).fetchone(),(2,))
                expect('projection_never_copies_model_narrative',all(set(x)=={'kind','sourceReceiptId','sourceSha256','sourceUrl','capturedAtUtcEpoch','observation','channel'} for x in derived_doc['sourceObservations']),True)
                expect('exact_derived_digest',h(payload_row[3]),derived[1])
            # Actual A02 reader scope. Other A02 inputs are deliberately not
            # filled or dispatched here; this proves only the public handoff.
            a02job='fixture-a02-consuming-job';a02scope='fixture-a02-source-scope'
            target_key=ExecutionKey(tenant,subject,a02job,a02worker,1)
            expect('a02_predecessor_queue_admitted',queue.submit(ctx,a02job,predecessor=jobid),Submission.COMMITTED)
            derived_ref=ArtifactInput(derived[0],tenant,'A01_public_competitor_profile',derived[1],'AGENT_ARTIFACT','A01',True,producer_id=worker)
            role_plan=RoleJob(tenant,(derived_ref,),(),a02worker);role_plan_sha=_digest(role_plan)
            derived_reader=A02PublicEvidenceReader(factory('a01_derived_reader'),expected_database=pg.DB)
            def read_derived(**kwargs):
                args=dict(derived_id=derived[0],digest=derived[1],scope_id=a02scope,scope_generation=1,job_sha=role_plan_sha);args.update(kwargs)
                return derived_reader.read(args.pop('key',target_key),**args)
            expect('unapproved_derived_reader_denied',read_derived(),None)
            consent_until=int(time.time())+(25 if derived_scenario=='consent_expiry' else 300)
            with db('a01_derived_approver') as c:
                expect('owner_consent_for_exact_a02_job',c.execute('SELECT snapshot_v1.a01_approve_derived(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                    (tenant,subject,derived[0],a02job,a02worker,1,a02scope,1,role_plan_sha,derived[1],consent_until,True)).fetchone(),(True,))
            expect('approved_but_unleased_denied',read_derived(),None)
            expect('a02_fk_only_fixture_hold',budget.reserve(ctx,Request('fixture-a02-hold','operating',period,'USD',1),enabled=True).reason,'reserved')
            expect('a02_actual_queue_lease',queue.claim(tenant,subject,a02job,a02worker,seconds=60).generation,1)
            with admin() as c:ddl,lease=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM lease_until))::bigint FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,a02job)).fetchone()
            vals2=dict(vals,job_id=a02job,worker_actor=a02worker,role='A02',skill='marketing-customer-research',
                skill_sha256='afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0',envelope_sha256='d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c',
                role_job_sha256=role_plan_sha,authority_sha256=h('fixture-a02-no-provider'),scope_grant_id=a02scope,reservation_id='fixture-a02-hold',idempotency_key='fixture-a02-idem',
                deadline=ddl,lease_until=lease,grant_expires_at=lease,reservation_expires_at=lease)
            with db('production_grant_issuer') as c:
                pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(vals2[k] for k in _COLUMNS))
            evidence=read_derived()
            expect('real_a02_derived_ref',evidence[0],derived_ref)
            expect('exact_a02_derived_model_bytes_without_provider',evidence[1].content,payload_row[3])
            expect('wrong_a02_scope_denied',read_derived(scope_id='wrong'),None)
            expect('wrong_a02_role_job_sha_denied',read_derived(job_sha='f'*64),None)
            expect('foreign_tenant_denied',read_derived(key=replace(target_key,tenant='Çam')),None)
            expect('wrong_subject_denied',read_derived(key=replace(target_key,subject='Other')),None)
            if derived_scenario=='source_revoke':
                revoke_source()
                expect('source_revocation_denies_existing_a02_derived',read_derived(),None)
                expect('source_revocation_denies_reprojection',projector.project(key,raw,independent),None)
            elif derived_scenario=='derived_revoke':
                with db('a01_derived_approver') as c:
                    expect('actual_a02_consent_revocation',c.execute('SELECT snapshot_v1.a01_revoke_derived(%s,%s,%s,%s,%s)',(tenant,subject,derived[0],a02job,1)).fetchone(),(True,))
                expect('a02_consent_revocation_denies_existing_derived',read_derived(),None)
            else:
                time.sleep(max(0,consent_until+1-time.time()))
                with admin() as c:expect('a02_lease_still_current_after_consent_expiry',c.execute("SELECT lease_until>clock_timestamp() FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,a02job)).fetchone(),(True,))
                expect('a02_consent_expiry_denies_existing_derived',read_derived(),None)
            for role,statement in (('a01_derived_reader','SELECT * FROM snapshot_v1.a01_public_derived'),
                ('a01_derived_projector','DELETE FROM snapshot_v1.a01_public_derived'),('a01_derived_approver','SELECT * FROM snapshot_v1.a01_output_source')):
                with db(role) as c:
                    try:c.execute(statement)
                    except Exception as exc:expect('derived_role_direct_acl_'+str(len(checks)),exc.sqlstate,'42501');c.rollback()
                    else:raise AssertionError('unexpected derived role privilege')
            with admin() as c:
                expect('immutable_projection_after_denial',c.execute("SELECT digest,content FROM snapshot_v1.a01_public_derived").fetchone(),(derived[1],payload_row[3]))
                expect('a02_fixture_never_adopts_a01_bound_hold',c.execute("SELECT count(*) FROM snapshot_v1.a01_hold_binding WHERE tenant_id=%s AND job_id=%s",(tenant,a02job)).fetchone(),(0,))
                expect('no_a02_model_attempt',c.execute("SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s",(a02job,)).fetchone(),(0,))
                expect('no_a02_dispatch',c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s",(a02job,)).fetchone(),(0,))
            report(calls)
        finally:store.close()
if __name__=='__main__':main()
