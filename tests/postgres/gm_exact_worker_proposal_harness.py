"""024 actual immutable GA4 source binding and post-promotion revocation fence.

Proposal SQL intentionally applied only to fixture; no canonical migration
ledger change, no production provider, real customer data or credentials.
"""
from pathlib import Path
from datetime import date,datetime,timezone,timedelta
from hashlib import sha256
from tempfile import TemporaryDirectory
import sys,os,json,time,secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile
from internal.db.ga4_customer_migration import migrate_ga4_customer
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
SKILL="marketing-attribution"
SKILL_SHA="e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80"
ENVELOPE_SHA="3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da"
from internal.recovery.quarantine import RecoveryQuarantine
from internal.runtime.a13_promotion import A13Promotion
from internal.runtime.a13_claim import A13Claim
from internal.runtime.a13_projection_repository import PrivateA13ProjectionCollector
from internal.runtime.a13_customer_repository import CustomerA13ProjectionReader
from a13_customer_browser import verify_a13_browser
from internal.runtime.worker import WorkerScope,QueueWorker,Tick
from internal.runtime.gm_readiness_repository import GMReadinessRepository
from internal.runtime.gm_input_repository import GMInputRepository
from internal.runtime.profile_repository import ProfileRepository
from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,GA4StrategyReader,_request
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.postgres import PostgresReadBroker

def h(value):return sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()

def main():
    if pg.HOST!='127.0.0.1' or pg.ADMIN_USER!='smarton_ci' or pg.ADMIN_PASSWORD!='gm_input_binding_disposable_test_only':
        raise AssertionError('fixture only')
    scenario='linked'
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
    from internal.db.a13_migration import migrate_a13,ROLES as A13_ROLES,VERSION
    from internal.db.a13_source_migration import migrate_a13_source,verify_a13_source
    with admin() as c:
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
    passwords={r:'fixture_'+secrets.token_hex(24) for r in A13_ROLES}
    with admin() as c:expect('canonical023',migrate_a13(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=passwords)['current'],VERSION)
    pg.ROLES.update(passwords)
    with admin() as c:expect('canonical024',migrate_a13_source(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)['current'],'024_a13_ga4_source_lineage')
    with db('snapshot_owner') as c:expect('exact024',verify_a13_source(c,expected_database=pg.DB)['current'],'024_a13_ga4_source_lineage')
    roles=('a01_derived_approver', 'a01_derived_projector', 'a01_derived_reader', 'a01_hold_writer', 'a01_plan_reader', 'a01_promotion_writer', 'a01_review_source_reader', 'a01_source_approver', 'a01_source_importer', 'a01_source_reader', 'a02_aggregate_approver', 'a02_aggregate_importer', 'a02_hold_writer', 'a02_market_approver', 'a02_market_importer', 'a02_plan_reader', 'a02_promotion_writer', 'a02_source_reader', 'a14_aggregate_approver', 'a14_aggregate_reader', 'a14_history_approver', 'a14_history_importer', 'a14_history_reader', 'a14_hold_writer', 'a14_plan_approver', 'a14_plan_reader', 'a14_promotion_writer', 'a14_worker_reader', 'gm_evidence_approver', 'gm_hold_writer', 'gm_input_reader', 'gm_readiness_reader', 'gm_promotion_writer')
    for r in roles:pg.ROLES[r]='fixture_'+secrets.token_hex(24)
    with admin() as c:
        prior=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length=0')
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length_on_error=0')
        for role in ('a01_derived_projector','a02_aggregate_importer','a02_market_importer','a14_history_importer','gm_promotion_writer'):
            c.execute(sql.SQL('ALTER ROLE {} SET log_parameter_max_length=0').format(sql.Identifier(role)))
            c.execute(sql.SQL('ALTER ROLE {} SET log_parameter_max_length_on_error=0').format(sql.Identifier(role)))

        for name in ('025_gm_evidence_readiness','026_a13_validated_aggregates','027_a01_public_evidence_intake',
                     '028_gm_input_binding','029_gm_evidence_hardening','030_a01_source_fenced_worker','032_gm_scoped_preclaim_proof'):
            c.execute((pg.ROOT/('internal/db/'+name+'.proposal.sql')).read_text(),prepare=False)
        expect('proposal_does_not_adopt_ledger',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),prior)
        expect('canonical_source_helper_not_replaced',c.execute("""SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc
              WHERE oid=to_regprocedure('snapshot_v1.a13_source_lineage_current(text,text,text,text,bigint,text)')""").fetchone(),
              ('8a6e57c0f75d3b0b56769271ba8e330dae8344ea7490ca22efe5e1663bb91531',))
        expect('derived_source_helper_not_public',c.execute("""SELECT NOT has_function_privilege('gm_input_reader',
               'snapshot_v1.a13_derived_source_lineage_current(text,text,text,text,bigint,text)','EXECUTE')""").fetchone(),(True,))
    with TemporaryDirectory() as folder:
        guard=PrivateA13ProjectionCollector(factory('a13_projection_writer'),expected_database=pg.DB,private_directory=folder,require_source_lineage=True)
        expect('actual_strict_024_collector_ready_after_proposals',guard.ready(),True)
    worker='fixture-a13';tenant='Lale';subject='Okur';jobid='fixture-a13-draft'
    for t in (tenant,'Çam'):
        with db('snapshot_seed') as c:
            pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES (%s,%s,'artifact_producer_A13',true)",(t,worker))
            c.execute("INSERT INTO snapshot_v1.queue_grant VALUES (%s,'Okur',true,statement_timestamp()+interval '1 hour')",(t,))
    with db('snapshot_seed') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES ('Lale','Other','viewer',true)")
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
    expect('fixture_encrypted_key',vault.handle(vctx,'rotate',{'apiKey':'sk-synthetic-never-sent-a13','monthlyCapMinor':None},vb),Response(200,{'configured':True}))
    with admin() as c:period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    with db('owner_spend_approver') as c:c.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES (%s,1000,%s)",(period,h('fixture server')))
    expect('fixture_cap',vault.handle(vctx,'cap',{'monthlyCapMinor':100},vb),Response(200,{'configured':True}))
    with admin() as c:vref=c.execute("SELECT key_ref FROM snapshot_v1.customer_api_vault WHERE tenant_id='Lale'").fetchone()[0]
    if period!=date(2026,12,1):
        with db('snapshot_seed') as c:
            pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Lale','operating',%s,'USD',100)",(period,))
    queue=PostgresQueue(factory('queue_runtime'),factory('queue_reviewer'))
    budget=BudgetAuthority(factory('budget_runtime'),factory('budget_receipt_issuer'),factory('budget_reconciler'),expected_database=pg.DB)
    # Actual 015 GA4 source approval and immutable receipt, from a disposable
    # synthetic observation. The evidence consumed by A13 is these exact bytes.
    def bind_ga4(c):
        pg.bind(c,tenant);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(subject,))
    account='acct-a13-fixture'
    with db('connector_seed') as c:
        bind_ga4(c);c.execute("""INSERT INTO snapshot_v1.connector_grant
         (tenant_id,subject,source,account,scope,generation,expires_at)
         VALUES(%s,%s,'ga4_firebase',%s,'property:read:sessions',1,floor(extract(epoch FROM clock_timestamp()))+3600)""",
         (tenant,subject,account))
    ga4_binding=Binding(MarketingBinding(tenant,GOOGLE,account,"111","com.fixture.app",None,"222","333","Android","1:111:android:af1200","UTC","EUR",1,1),subject,"fixture")
    with db('ga4_binding_approver') as c:
        bind_ga4(c);c.execute("""INSERT INTO snapshot_v1.ga4_live_binding
         (tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at)
         VALUES(%s,%s,%s,1,1,'222','333','Android','UTC',%s,clock_timestamp()+interval '1 hour')""",
         (tenant,subject,account,ga4_binding.inventory.fingerprint))
    broker=PostgresReadBroker(factory('connector_reader'),factory('connector_audit'),expected_database=pg.DB)
    ga4_grant=broker._grant(ctx,tenant,subject,GOOGLE,account)
    ga4_writer=PostgresObservationWriter(factory('ga4_observation_writer'),expected_database=pg.DB)
    ga4_now=int(time.time());ga4_day=(datetime.fromtimestamp(ga4_now,timezone.utc).date()-timedelta(days=1)).isoformat()
    obs=Observation(ga4_binding.inventory.fingerprint,1,sha256(_request(ga4_binding,ga4_day)).digest(),sha256(b'fixture-a13-observation').digest(),ga4_day,ga4_now,7)
    expect('actual_ga4_approved_source',ga4_writer.authorize(ctx,ga4_binding,ga4_grant),True)
    ga4_receipt=ga4_writer(ctx,ga4_binding,ga4_grant,obs)
    expect('actual_ga4_receipt_committed',type(ga4_receipt) is bytes and len(ga4_receipt)==32,True)
    ga4_sha=ga4_receipt.hex()
    ga4_expected={'day':ga4_day,'asOf':datetime.fromtimestamp(ga4_now,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'sessions':7,'quality':'observed_not_final','provider':'GA4 Data API','receiptSha':ga4_sha}
    ga4_reader=GA4StrategyReader(factory('ga4_strategy_reader'),expected_database=pg.DB)
    def ga4_current(k,receipt=ga4_sha):
        value=ga4_reader.read(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,account,receipt)
        return type(value) is dict and _json(value)==_json(ga4_expected)
    expect('queue_admission',queue.submit(ctx,jobid),Submission.COMMITTED)
    key=ExecutionKey(tenant,subject,jobid,worker,1)
    expect('preclaim_ga4_lease_denied',ga4_current(key),False)
    expect('synthetic_operating_hold',budget.reserve(ctx,Request('fixture-hold','operating',period,'USD',1),enabled=True).reason,'reserved')
    with admin() as c:
        deadline,lease_until=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM clock_timestamp()))::bigint+40 FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone()
    evidence={}
    refs=[]
    for i,(kind,prov) in enumerate((('authorized_aggregate_marketing_results','AUTHORIZED_AGGREGATE'),('metric_definitions','VERIFIED_JOB_INPUT'),('matching_currency_period','VERIFIED_JOB_INPUT')),1):
        ident='fixture-a13-input-'+str(i);content=_json(ga4_expected) if kind=='authorized_aggregate_marketing_results' else kind.encode();evidence[ident]=content
        refs.append(ArtifactInput(ident,tenant,kind,h(content),prov,None,True))
    job=RoleJob(tenant,tuple(refs),(),worker)
    now=int(time.time())
    a=Authority(key,'A13',SKILL,'w10-v1',SKILL_SHA,ENVELOPE_SHA,REVIEWED_MANIFEST,job,'policy-1','fixture-grant',1,
     'fixture-hold',1,'operating','USD',10000,'gpt-approved-test','gpt-primary','openai','fixture-idem',deadline,lease_until,now+50,now+50,
     1000,1000,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
    vals=dict(tenant_id=tenant,subject=subject,job_id=jobid,worker_actor=worker,lease_generation=key.lease_generation,
      role=a.role,skill=a.skill,version=a.version,skill_sha256=a.skill_sha256,envelope_sha256=a.envelope_sha256,
      manifest_sha256=a.manifest_sha256,role_job_sha256=_digest(job),authority_sha256=_digest(a),policy_version=a.policy_version,
      scope_grant_id=a.scope_grant_id,scope_generation=a.scope_generation,reservation_id=a.reservation_id,reservation_generation=a.reservation_generation,
      reserved_microusd=a.reserved_microusd,model=a.model,route=a.route,idempotency_key=a.idempotency_key,deadline=deadline,lease_until=lease_until,
      grant_expires_at=a.grant_expires_at,reservation_expires_at=a.reservation_expires_at,max_input_tokens=a.max_input_tokens,max_output_tokens=a.max_output_tokens,
      fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
    with db('production_grant_issuer') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(vals[k] for k in _COLUMNS))
    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True)
    manifest,content=_reviewed()
    def ev(_k,i):
        ref=next(x for x in refs if x.id==i);return ApprovedEvidence(tenant,i,ref.digest,evidence[i],True,'openai',a.scope_grant_id)
    def coordinator(**kwargs):
        opts=dict(expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda k:repo.current(k) if ga4_current(k) else None,evidence=ev,
                  claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit)
        opts.update(kwargs);return RoleExecutionCoordinator(manifest,content,**opts)
    _,request=coordinator(audit=lambda _:True)._prepare(key,a)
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
        return A13Claim(factory('role_attempt_runtime'),**args)
    adapter=claim_adapter()
    expect('restricted_claim_adapter_ready',adapter.ready(),True)
    for name,kw in [('wrong_scope',{'scope_grant_id':'wrong'}),('wrong_config',{'configuration_sha256':h('wrong')}),('wrong_vault_ref',{'credential_ref':'ref-wrong'})]:
        expect('preclaim_'+name,claim_adapter(**kw).claim(),None)
    with admin() as c:
        expect('invalid_claims_leave_planned',c.execute("SELECT state,generation,lease_until FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone(),('PLANNED',0,None))
    resolver=TenantKeyResolver(repo,vcipher,key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    review=ProductionUsageReviewer(factory('production_usage_reviewer'),key,lambda e:Usage(e.input_tokens,e.output_tokens,12),expected_database=pg.DB)
    calls=[]
    reply={'result_schema_version':1,'status':'DRAFT','evidence_ids':list(evidence),'proposed_actions':[{'action':'draft_attribution_evidence','artifact_hash':None}],
           'artifact_hashes':[],'confidence':0.75,'blockers':[],'next_task_proposals':[]}
    def synthetic_send(body,credential,timeout):
        expect('fixture_key_only',credential,'sk-synthetic-never-sent-a13');calls.append(h(body))
        return json.dumps({'id':'resp_fixture_a13','status':'completed','model':a.model,'output':[{'type':'message','role':'assistant','status':'completed','content':[{'type':'output_text','text':json.dumps(reply)}]}],'usage':{'input_tokens':10,'output_tokens':5}}).encode()
    transport=OpenAIResponsesTransport(consume_permit=repo.consume_dispatch,reverify_permit=repo.reverify_dispatch,token_count=lambda *_:100,
       resolve_credential=resolver,verify_usage=review,allowed_models=frozenset({a.model}),enabled=True,send_once=synthetic_send)
    with TemporaryDirectory() as directory:
        store=PrivateDraftStore(directory)
        try:
            def finish(claim,bind,completion):
                state=repo.finish(claim,bind,completion)
                if state is State.REVIEW_PENDING and not store.put(key,completion.output_sha256,completion.output_bytes):return None
                return state
            promoter=A13Promotion(factory('a13_promotion_writer'),expected_database=pg.DB,
                private_store=store,authority_current=ga4_current,ga4_account=account,ga4_receipt_sha=ga4_sha)
            def ready():
                return adapter.ready() and promoter.ready() and resolver.ready(vref,config)
            def coordinator_for(claimed_key):
                expect('worker_claimed_expected_key',claimed_key,key)
                expect('worker_exact_current_grant',repo.current(claimed_key),a)
                expect('worker_ga4_current',ga4_current(claimed_key),True)
                with admin() as c:
                    expect('worker_preapproved_lease_exact',c.execute("SELECT state,generation,floor(extract(epoch FROM lease_until))::bigint,lease_owner FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone(),('RUNNING',1,lease_until,worker))
                return coordinator(finish=finish,transport=transport)
            actual=QueueWorker(queue,scope,ready=ready,coordinator_for=coordinator_for,atomic_promote=promoter.promote,
                job_key=jobid,authorized_claim=adapter.claim)
            expect('actual_worker_ready',ready(),True)
            expect('actual_worker_tick_review_pending',actual.tick(),Tick.REVIEW_PENDING)
            expect('exact_single_synthetic_provider_callback',calls,[payload])
            with admin() as c:
                row=c.execute("SELECT state,generation,producer,draft_sha256,lease_owner,lease_until FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone()
                expect('worker_durable_queue_review',row[:3],('REVIEW_PENDING',1,worker))
                expect('worker_released_lease',row[4:],(None,None))
                digest=row[3];expect('worker_durable_content_exact',store.contains(key,digest),True)
                expect('worker_durable_exact_receipt',c.execute("SELECT receipt_id,digest,actor_role,provenance FROM snapshot_v1.artifact_receipt WHERE tenant_id=%s AND job_subject=%s AND job_key=%s",(tenant,subject,jobid)).fetchall(),[('draft-'+digest,digest,'A13','AGENT_ARTIFACT')])
                expect('worker_exact_queue_events',c.execute("SELECT state FROM snapshot_v1.queue_event WHERE tenant_id=%s AND subject=%s AND request_key=%s ORDER BY revision",(tenant,subject,jobid)).fetchall(),[('PLANNED',),('RUNNING',),('REVIEW_PENDING',)])
                expect('worker_one_real_db_usage_receipt',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,jobid)).fetchone(),(1,))
            expect('worker_no_repeat_after_terminal',actual.tick(),Tick.HOLD)
            expect('worker_still_exact_one_callback',calls,[payload])
            # Existing actual A13 worker result receives separate fixture-only
            # test evidence and verdict; no fabricated A01/A02/A14 rows.
            with db('snapshot_seed') as c:
                pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES (%s,'gm-worker','artifact_producer_GM',true),(%s,'gm-evidence','artifact_evidence',true),(%s,'gm-review','artifact_reviewer_A15',true)",(tenant,tenant,tenant))
            arts=ArtifactAuthority(factory('artifact_writer'),factory('artifact_evidence_writer'),factory('artifact_reviewer'),factory('artifact_reader'),expected_database=pg.DB)
            reviewer=ArtifactActor(tenant,'gm-review','A15',True);ev_actor=ArtifactActor(tenant,'gm-evidence','EVIDENCE',True)
            ref=ArtifactJob(subject,jobid,1);target=arts.read(reviewer,ref,'draft-'+digest,review_target=True)
            expect('actual_independent_target_hash',target.digest if target else None,digest)
            evidence_digest=h(json.dumps({'checks':checks,'output':digest},sort_keys=True))
            expect('actual_test_receipt',arts.record_verified_test(ev_actor,ref,'gm-test-proof',evidence_digest,target,verified_test=True),'registered')
            test_ref=arts.read(reviewer,ref,'gm-test-proof')
            expect('actual_independent_review',arts.record_independent_review(reviewer,ref,'gm-review-proof',h('fixture independent verdict'),target,test_ref,'PASS',independently_verified=True),'registered')
            expect('actual_source_accepted',queue.accept(tenant,subject,jobid,'gm-review',digest),True)
            # Three *historical synthetic* source attempts. Queue admission/claim/
            # finish, artifact registers and independent review use actual service
            # boundaries. Historical dispatch/usage/attempt SQL rows are deliberately
            # seeded by disposable admin, not produced through real role engines.
            synthetic_sources=[]
            source_rules=(
                ('A01','marketing-competitor-profiling','29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2','e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853','A01_competitor_profile'),
                ('A02','marketing-customer-research','afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0','d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c','A02_market_matrix'),
                ('A14','marketing-analytics','2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7','ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169','A14_performance_report'))
            def clone_history(c,table,changes):
                # copy only exact original A13 fixture row, typed through original
                # schema. No relaxation of constraints, roles, triggers or RLS.
                from psycopg import sql
                c.execute(sql.SQL("INSERT INTO snapshot_v1.{t} SELECT (jsonb_populate_record(NULL::snapshot_v1.{t},to_jsonb(x)||%s::jsonb)).* FROM snapshot_v1.{t} x WHERE x.tenant_id=%s AND x.subject=%s AND x.job_id=%s").format(t=sql.Identifier(table)),
                    (json.dumps(changes),tenant,subject,jobid))
            for role,skill,skill_hash,envelope_hash,kind in source_rules:
                sj='fixture-history-'+role.lower();sa='fixture-worker-'+role.lower();hold='fixture-history-hold-'+role.lower()
                raw=_json({'fixture_only':True,'role':role,'kind':kind,'claim':'synthetic evidence, not customer observation'})
                sd=h(raw);rid='draft-'+sd;req=h(sj+':request');payload_hash=h(sj+':payload');configuration=h(sj+':config');authority_hash=h(sj+':authority');reply_hash=h(sj+':reply')
                with db('snapshot_seed') as c:
                    pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES (%s,%s,%s,true)",(tenant,sa,'artifact_producer_'+role))
                expect('source_admission_'+role,queue.submit(ctx,sj),Submission.COMMITTED)
                lease=queue.claim(tenant,subject,sj,sa,seconds=60)
                expect('source_lease_'+role,lease is not None,True)
                with admin() as c:
                    c.execute("INSERT INTO snapshot_v1.reservation(tenant_id,request_key,kind,period_start,currency,amount) SELECT tenant_id,%s,kind,period_start,currency,amount FROM snapshot_v1.reservation WHERE tenant_id=%s AND request_key='fixture-hold'",(hold,tenant))
                    c.execute("INSERT INTO snapshot_v1.outbox(tenant_id,request_key,state) VALUES(%s,%s,'HELD')",(tenant,hold))
                    clone_history(c,'role_attempt_grant',dict(job_id=sj,worker_actor=sa,role=role,skill=skill,skill_sha256=skill_hash,envelope_sha256=envelope_hash,role_job_sha256=h(sj+':job'),authority_sha256=authority_hash,scope_grant_id=sj+'-scope',reservation_id=hold,idempotency_key=sj+'-idem'))
                    clone_history(c,'production_provider_approval',dict(job_id=sj,authority_sha256=authority_hash,request_sha256=req,payload_sha256=payload_hash,configuration_sha256=configuration))
                    clone_history(c,'role_attempt',dict(job_id=sj,worker_actor=sa,reservation_id=hold,idempotency_key=sj+'-idem',attempt_id=h(sj)[:32],request_sha256=req,authority_sha256=authority_hash,output_sha256=sd,raw_reply_sha256=reply_hash))
                    clone_history(c,'production_dispatch',dict(job_id=sj,request_sha256=req,payload_sha256=payload_hash,configuration_sha256=configuration))
                    clone_history(c,'role_attempt_audit',dict(job_id=sj,worker_actor=sa,request_sha256=req,output_sha256=sd))
                    # Actual usage trigger requires the dedicated reviewer session.
                    amounts=c.execute("SELECT input_tokens,output_tokens,cost_microusd FROM snapshot_v1.production_usage_receipt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,jobid)).fetchone()
                    ceilings=c.execute("SELECT approved_input_tokens,max_output_tokens,least(quoted_ceiling_microusd,owner_cap_microusd,reserved_microusd) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s AND job_id=%s AND request_sha256=%s AND payload_sha256=%s AND configuration_sha256=%s",(tenant,subject,sj,req,payload_hash,configuration)).fetchone()
                    expect('exact_synthetic_usage_within_ceiling_'+role,amounts is not None and ceilings is not None and all(a<=b for a,b in zip(amounts,ceilings)),True)
                # Commit prerequisites before independent reviewer transaction.
                # SET ROLE would not change session_user.
                with db('production_usage_reviewer') as c:
                    pg.bind(c,tenant)
                    expect('actual_scoped_usage_reviewer_insert_'+role,c.execute("""INSERT INTO snapshot_v1.production_usage_receipt
                        (tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd)
                        VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(tenant,subject,sj,req,payload_hash,configuration,h(sj+':response-id'),h(sj+':response'),reply_hash,*amounts)).rowcount,1)
                source_key=ExecutionKey(tenant,subject,sj,sa,1)
                expect('private_exact_bytes_'+role,store.put(source_key,sd,raw),True)
                source_actor=ArtifactActor(tenant,sa,role,True);sref=ArtifactJob(subject,sj,1)
                expect('actual_source_finish_'+role,queue.finish(tenant,subject,sj,sa,1,sd),True)
                expect('actual_draft_receipt_'+role,arts.record_draft(source_actor,sref,rid,kind,sd),'registered')
                source_target=arts.read(reviewer,sref,rid,review_target=True)
                expect('exact_independent_read_'+role,source_target.digest if source_target else None,sd)
                proofid=sj+'-proof';verdictid=sj+'-verdict'
                expect('source_test_receipt_'+role,arts.record_verified_test(ev_actor,sref,proofid,h(sj+':test-evidence'),source_target,verified_test=True),'registered')
                test=arts.read(reviewer,sref,proofid)
                expect('source_verdict_'+role,arts.record_independent_review(reviewer,sref,verdictid,h(sj+':verdict'),source_target,test,'PASS',independently_verified=True),'registered')
                expect('source_accept_'+role,queue.accept(tenant,subject,sj,'gm-review',sd),True)
                synthetic_sources.append((kind,sj,1,rid,sd))
            with admin() as c:
                # Historical synthetic role rows have already been inserted; never use them as final product lineage proof.
                for name in ('031_a01_public_derived_projection','033_a02_typed_source_intake','034_a14_historical_evidence',
                             '035_a01_atomic_hold','037_a02_source_fenced_worker','038_a14_exact_source_worker',
                             '039_gm_atomic_hold','041_a02_atomic_hold','043_shared_role_authority_union',
                             '044_gm_exact_worker'):
                    c.execute((pg.ROOT/('internal/db/'+name+'.proposal.sql')).read_text(),prepare=False)
                c.execute((pg.ROOT/'internal/db/044_gm_shared_union.integration.sql').read_text(),prepare=False)
                expect('039_no_canonical_ledger_change',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),prior)
            gm_job='fixture-gm-draft'
            expect('actual_gm_queue_admission',queue.submit(ctx,gm_job),Submission.COMMITTED)
            repo=GMReadinessRepository(factory('gm_readiness_reader'),expected_database=pg.DB)
            keys=('versioned_brand_facts','approved_goals_caps','A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report')
            missing={k:'MISSING' for k in keys}
            def expected(vals):return Response(200,{'kind':'GM_EVIDENCE_READINESS','inputs':vals,'allEvidenceReady':False,'generationAuthorized':False})
            with db('gm_readiness_reader') as c:
                direct=c.execute("SELECT * FROM snapshot_v1.read_gm_evidence_readiness(%s)",(d,)).fetchone()
                print(json.dumps({'fixture_direct_readiness':direct,'fixture_expected':(200,expected(missing).body)}))
                expect('actual_direct_missing_bundle',direct,(200,expected(missing).body))
                acl=c.execute("""SELECT has_schema_privilege(current_user,'snapshot_v1','USAGE'),NOT has_schema_privilege(current_user,'snapshot_v1','CREATE'),
                  NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
                    AND p.oid<>to_regprocedure('snapshot_v1.read_gm_evidence_readiness(bytea)')::oid AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                  NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f')
                    AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""").fetchone()
                expect('actual_readiness_exact_acl',acl,(True,True,True,True))
            actual_missing=repo.latest(d)
            if actual_missing!=expected(missing):print(json.dumps({'fixture_readiness_status':actual_missing.status,'body':actual_missing.body}))
            expect('actual_missing_bundle',actual_missing,expected(missing))
            profile=ProfileRepository(factory('profile_reader'),writer=factory('profile_writer'),approver=factory('profile_approver'),expected_database=pg.DB)
            until=int(time.time())+3600
            values={}
            for kind,payload_value in (('brand',{'name':'Fixture Brand'}),('goal',{'registrations':100})):
                aid=secrets.token_bytes(32);source='fixture-gm-'+kind
                expect('actual_profile_approval_'+kind,profile.approve_import(d,aid,kind,source,payload_value,until,300),True)
                result=profile.import_profile(d,aid,kind,source,payload_value,until)
                expect('actual_profile_import_'+kind,result.status,200)
                values[kind]=(result.body['version'],result.body['payload_sha256'])
            def bind_gm(c):
                pg.bind(c,tenant);c.execute("SELECT set_config('smarton.gm_subject',%s,true)",(subject,))
            with db('gm_evidence_approver') as c:
                bind_gm(c)
                c.execute("""INSERT INTO snapshot_v1.gm_evidence_bundle(tenant_id,subject,job_id,worker_actor,scope_grant_id,brand_version,brand_sha256,goal_version,goal_sha256,period_start,owner_cap_minor,server_receipt_sha256,customer_cap_minor,expires_at,model_input_authorized)
                  VALUES(%s,%s,%s,'gm-worker','fixture-gm-grant',%s,%s,%s,%s,%s,10000,%s,100,clock_timestamp()+interval '600 seconds',true)""",
                  (tenant,subject,gm_job,*values['brand'],*values['goal'],period,h('fixture server')))
                c.execute("""INSERT INTO snapshot_v1.gm_evidence_handoff(tenant_id,subject,job_id,kind,source_job,source_generation,receipt_id,output_sha256)
                  VALUES(%s,%s,%s,'A13_attribution_evidence',%s,1,%s,%s)""",(tenant,subject,gm_job,jobid,'draft-'+digest,digest))
            with db('gm_evidence_approver') as c:
                bind_gm(c)
                expect('partial_seal_denied',c.execute("SELECT snapshot_v1.seal_gm_evidence(%s,%s,%s,%s)",(tenant,subject,gm_job,h('not-sealed'))).fetchone(),(False,))
            with admin() as c:
                expect('old_unversioned_resolver_removed',c.execute("SELECT to_regprocedure('snapshot_v1.resolve_gm_inputs(text,text,text,text,text)') IS NULL").fetchone(),(True,))
                expect('no_partial_seal_row',c.execute("SELECT count(*) FROM snapshot_v1.gm_evidence_seal").fetchone(),(0,))
            partial={**missing,'versioned_brand_facts':'READY','approved_goals_caps':'READY','A13_attribution_evidence':'READY'}
            expect('actual_three_ready_three_missing',repo.latest(d),expected(partial))
            binding=GMInputRepository(factory('gm_input_reader'),expected_database=pg.DB);gm_key=ExecutionKey(tenant,subject,gm_job,'gm-worker',1)
            expect('actual_partial_input_binding_returns_nothing',binding.resolve(gm_key,'fixture-gm-grant'),())
            expect('partial_preclaim_no_proof',binding.proof(gm_key,'fixture-gm-grant','PLANNED'),None)
            with db('gm_input_reader') as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.gm_worker',%s,true)",(tenant,'gm-worker'))
                expect('actual_partial_definer_no_raw_rows',c.execute("SELECT * FROM snapshot_v1.resolve_gm_inputs(%s,%s,%s,%s,%s,%s)",(tenant,subject,gm_job,'gm-worker','fixture-gm-grant',1)).fetchall(),[])
                expect('actual_invalid_generation_no_raw',c.execute("SELECT * FROM snapshot_v1.resolve_gm_inputs(%s,%s,%s,%s,%s,%s)",(tenant,subject,gm_job,'gm-worker','fixture-gm-grant',0)).fetchall(),[])
                expect('actual_wrong_scope_no_raw',c.execute("SELECT * FROM snapshot_v1.resolve_gm_inputs(%s,%s,%s,%s,%s,%s)",(tenant,subject,gm_job,'gm-worker','wrong',1)).fetchall(),[])
            expect('actual_other_tenant_no_raw',binding.resolve(ExecutionKey('Çam',subject,gm_job,'gm-worker',1),'fixture-gm-grant'),())
            expect('foreign_current_no_bundle',repo.latest(foreign),expected(missing))
            expect('foreign_same_tenant_no_queue_grant',repo.latest(other).status,403)
            expect('invalid_session',repo.latest(b'x'*32).status,401)
            # Complete synthetic fixture and require explicit seal.
            with db('gm_evidence_approver') as c:
                bind_gm(c)
                for kind,sj,gen,rid,sd in synthetic_sources:
                    c.execute("""INSERT INTO snapshot_v1.gm_evidence_handoff(tenant_id,subject,job_id,kind,source_job,source_generation,receipt_id,output_sha256)
                        VALUES(%s,%s,%s,%s,%s,%s,%s,%s)""",(tenant,subject,gm_job,kind,sj,gen,rid,sd))
                expect('wrong_full_seal_denies',c.execute("SELECT snapshot_v1.seal_gm_evidence(%s,%s,%s,%s)",(tenant,subject,gm_job,h('wrong'))).fetchone(),(False,))
            with admin() as c:
                seal=c.execute("""SELECT encode(sha256(convert_to(jsonb_build_array('gm-seal-v1',b.tenant_id,b.subject,b.job_id,b.worker_actor,b.scope_grant_id,b.brand_version,b.brand_sha256,
                    b.goal_version,b.goal_sha256,to_char(b.period_start,'YYYY-MM-DD'),b.owner_cap_minor,b.server_receipt_sha256,b.customer_cap_minor,
                    extract(epoch FROM b.expires_at),(SELECT jsonb_agg(jsonb_build_array(x.kind,x.source_job,x.source_generation,x.receipt_id,x.output_sha256) ORDER BY x.kind)
                    FROM snapshot_v1.gm_evidence_handoff x WHERE x.tenant_id=b.tenant_id AND x.subject=b.subject AND x.job_id=b.job_id))::text,'UTF8')),'hex')
                    FROM snapshot_v1.gm_evidence_bundle b WHERE b.tenant_id=%s AND b.subject=%s AND b.job_id=%s""",(tenant,subject,gm_job)).fetchone()[0]
            with db('gm_evidence_approver') as c:
                bind_gm(c)
                expect('actual_complete_seal',c.execute("SELECT snapshot_v1.seal_gm_evidence(%s,%s,%s,%s)",(tenant,subject,gm_job,seal)).fetchone(),(True,))
            expect('full_ready_not_generation_permission',repo.latest(d),Response(200,{'kind':'GM_EVIDENCE_READINESS','inputs':{k:'READY' for k in keys},'allEvidenceReady':True,'generationAuthorized':False}))
            expect('sealed_preclaim_no_raw',binding.resolve(gm_key,'fixture-gm-grant'),())
            from internal.runtime.gm_preclaim import read_preclaim_proof,reverify_running_proof
            planned=read_preclaim_proof(gm_key,'fixture-gm-grant',binding,clock=time.time)
            expect('sealed_preclaim_metadata_proof',planned is not None,True)
            expect('preclaim_exact_seal',planned.seal_sha256,seal)
            expect('planned_proof_wrong_generation',binding.proof(ExecutionKey(tenant,subject,gm_job,'gm-worker',2),'fixture-gm-grant','PLANNED'),None)
            expect('planned_wrong_worker',binding.proof(ExecutionKey(tenant,subject,gm_job,'other-worker',1),'fixture-gm-grant','PLANNED'),None)
            expect('planned_wrong_scope',binding.proof(gm_key,'wrong','PLANNED'),None)
            expect('planned_wrong_tenant',binding.proof(ExecutionKey('Çam',subject,gm_job,'gm-worker',1),'fixture-gm-grant','PLANNED'),None)
            expect('running_proof_denied_before_claim',binding.proof(gm_key,'fixture-gm-grant','RUNNING'),None)
            with db('gm_input_reader') as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.gm_worker',%s,true)",(tenant,'gm-worker'))
                proof_row=c.execute("SELECT * FROM snapshot_v1.gm_scoped_input_proof(%s,%s,%s,%s,%s,%s,%s)",(tenant,subject,gm_job,'gm-worker','fixture-gm-grant',1,'PLANNED')).fetchone()
                expect('planned_exact_three_metadata_only',proof_row[:2],(planned.seal_sha256,planned.source_tuple_sha256))
                expect('planned_shape_no_payload',len(proof_row),3)
            from internal.runtime.gm_atomic_hold import GMHoldIntent,GMAtomicHold
            from dataclasses import replace
            hold_adapter=GMAtomicHold(factory('gm_hold_writer'),expected_database=pg.DB)
            # Independently project exact future RoleJob from fixture DB metadata.
            with admin() as c:
                descriptors=c.execute("""SELECT 'versioned_brand_facts','brand-v'||b.brand_version||'-'||b.brand_sha256,b.brand_sha256,NULL::text,NULL::text
                 FROM snapshot_v1.gm_evidence_bundle b WHERE b.tenant_id=%s AND b.subject=%s AND b.job_id=%s
                 UNION ALL SELECT 'approved_goals_caps','goals-v'||b.goal_version||'-'||encode(sha256(convert_to(jsonb_build_object('goals',p.payload,'currency','USD','owner_cap_minor',b.owner_cap_minor,'customer_cap_minor',b.customer_cap_minor,'measured_server_charge_minor',o.server_charge_minor,'period_start',to_char(b.period_start,'YYYY-MM-DD'),'goal_version',b.goal_version)::text,'UTF8')),'hex'),
                  encode(sha256(convert_to(jsonb_build_object('goals',p.payload,'currency','USD','owner_cap_minor',b.owner_cap_minor,'customer_cap_minor',b.customer_cap_minor,'measured_server_charge_minor',o.server_charge_minor,'period_start',to_char(b.period_start,'YYYY-MM-DD'),'goal_version',b.goal_version)::text,'UTF8')),'hex'),NULL::text,NULL::text
                 FROM snapshot_v1.gm_evidence_bundle b JOIN profile_v1.profile p ON p.tenant_id=b.tenant_id AND p.kind='goal' AND p.version=b.goal_version JOIN snapshot_v1.owner_monthly_spend_policy o ON o.period_start=b.period_start
                 WHERE b.tenant_id=%s AND b.subject=%s AND b.job_id=%s
                 UNION ALL SELECT h.kind,h.receipt_id,h.output_sha256,r.actor_role,r.actor_id::text FROM snapshot_v1.gm_evidence_handoff h JOIN snapshot_v1.artifact_receipt r ON r.tenant_id=h.tenant_id AND r.receipt_id=h.receipt_id WHERE h.tenant_id=%s AND h.subject=%s AND h.job_id=%s""",
                 (tenant,subject,gm_job,tenant,subject,gm_job,tenant,subject,gm_job)).fetchall()
            gm_job_typed=RoleJob(tenant,tuple(ArtifactInput(i,tenant,k,digest,'VERSIONED_FACTS' if k=='versioned_brand_facts' else 'OWNER_POLICY' if k=='approved_goals_caps' else 'AGENT_ARTIFACT',role,True,producer_id=actor) for k,i,digest,role,actor in sorted(descriptors)),(),'gm-worker')
            gm_job_hash=_digest(gm_job_typed);gm_config=h('fixture-gm-model-config')
            expires=int(time.time())+55
            with admin() as c:
                gm_deadline=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,gm_job)).fetchone()[0]
                brand_raw,goal_raw=c.execute("""SELECT convert_to(br.payload::text,'UTF8'),convert_to(jsonb_build_object('goals',go.payload,'currency','USD','owner_cap_minor',b.owner_cap_minor,'customer_cap_minor',b.customer_cap_minor,'measured_server_charge_minor',o.server_charge_minor,'period_start',to_char(b.period_start,'YYYY-MM-DD'),'goal_version',b.goal_version)::text,'UTF8')
                  FROM snapshot_v1.gm_evidence_bundle b JOIN profile_v1.profile br ON br.tenant_id=b.tenant_id AND br.kind='brand' AND br.version=b.brand_version
                  JOIN profile_v1.profile go ON go.tenant_id=b.tenant_id AND go.kind='goal' AND go.version=b.goal_version
                  JOIN snapshot_v1.owner_monthly_spend_policy o ON o.period_start=b.period_start WHERE b.tenant_id=%s AND b.subject=%s AND b.job_id=%s""",(tenant,subject,gm_job)).fetchone()
                historical_sources=c.execute("SELECT h.kind,h.source_job,h.source_generation,h.output_sha256,r.actor_id FROM snapshot_v1.gm_evidence_handoff h JOIN snapshot_v1.artifact_receipt r ON r.tenant_id=h.tenant_id AND r.receipt_id=h.receipt_id WHERE h.tenant_id=%s AND h.subject=%s AND h.job_id=%s",(tenant,subject,gm_job)).fetchall()
            expected_raw={'versioned_brand_facts':bytes(brand_raw),'approved_goals_caps':bytes(goal_raw)}
            def private_read(k,d):return (store.path/store._name(k,d)).read_bytes() if store.contains(k,d) else None
            for kind,sj,gen,digest,actor in historical_sources:expected_raw[kind]=private_read(ExecutionKey(tenant,subject,sj,actor,gen),digest)
            gm_authority=Authority(gm_key,'GM','marketing-marketing-plan','w10-v1','ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30','50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca',REVIEWED_MANIFEST,gm_job_typed,'gm-strategy-v2','fixture-gm-grant',1,
                'fixture-gm-bound-hold',1,'operating','USD',10000,'gpt-approved-test','gpt-primary','openai','fixture-gm-idem',gm_deadline,expires,expires,expires,1000,1000,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
            gm_authority_hash=_digest(gm_authority)
            gm_repo=RoleAttemptRepository(factory('role_attempt_runtime'),gm_key,lambda _:gm_job_typed,expected_database=pg.DB,production_mode=True)
            def expected_ev(k,i):
                ref=next(x for x in gm_job_typed.inputs if x.id==i)
                return ApprovedEvidence(tenant,i,ref.digest,expected_raw[ref.kind],True,'openai','fixture-gm-grant')
            pre_coordinator=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
                model_routes={'gpt-primary':frozenset({gm_authority.model})},current=lambda _:gm_authority,evidence=expected_ev,claim=gm_repo.claim,finish=gm_repo.finish,transport=lambda _:None,audit=lambda _:True,enable_gm_strategy_v2=True)
            _,gm_request=pre_coordinator._prepare(gm_key,gm_authority)
            gm_payload=h(_payload(gm_request))
            hold_intent=GMHoldIntent(gm_key,'fixture-gm-grant',1,gm_job_hash,seal,planned.source_tuple_sha256,gm_authority_hash)
            expect('GM_no_preapproval_no_hold',hold_adapter.reserve(hold_intent,enabled=True).reason,'stopped')
            with db('production_grant_issuer') as c:
                pg.bind(c,tenant)
                c.execute("""INSERT INTO snapshot_v1.gm_hold_approval
                 (tenant_id,subject,job_id,worker_actor,generation,scope_id,scope_generation,seal_sha,source_tuple_sha,job_sha,authority_sha,reservation_id,amount,period_start,model,config_sha,credential_ref,grant_expiry,reservation_expiry,lease_until,provider_owner_ceiling_microusd)
                 VALUES(%s,%s,%s,'gm-worker',1,'fixture-gm-grant',1,%s,%s,%s,%s,'fixture-gm-bound-hold',1,%s,'gpt-approved-test',%s,%s,%s,%s,%s,10000)""",
                  (tenant,subject,gm_job,seal,planned.source_tuple_sha256,gm_job_hash,gm_authority_hash,period,gm_config,vref,expires,expires,expires))
            expect('GM_changed_seal_no_hold',hold_adapter.reserve(replace(hold_intent,seal_sha=h('changed')),enabled=True).reason,'stopped')
            expect('GM_changed_role_job_no_hold',hold_adapter.reserve(replace(hold_intent,job_sha=h('changed')),enabled=True).reason,'stopped')
            expect('GM_changed_source_tuple_no_hold',hold_adapter.reserve(replace(hold_intent,source_tuple_sha=h('changed')),enabled=True).reason,'stopped')
            expect('GM_no_enable_no_hold',hold_adapter.reserve(hold_intent,enabled=False).reason,'stopped')
            expect('fixture_generic_unbound_hold',budget.reserve(ctx,Request('fixture-gm-generic-hold','operating',period,'USD',1),enabled=True).reason,'reserved')
            generic_vals=dict(vals,job_id=gm_job,worker_actor='gm-worker',role='GM',skill='marketing-marketing-plan',skill_sha256='ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30',
                envelope_sha256='50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca',role_job_sha256=gm_job_hash,authority_sha256=gm_authority_hash,policy_version='gm-strategy-v2',
                scope_grant_id='fixture-gm-grant',reservation_id='fixture-gm-generic-hold',idempotency_key='fixture-gm-idem',grant_expires_at=expires,reservation_expires_at=expires,lease_until=expires)
            with db('production_grant_issuer') as c:
                pg.bind(c,tenant)
                try:c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(generic_vals[k] for k in _COLUMNS))
                except Exception as exc:expect('generic_hold_cannot_back_GM_grant',exc.sqlstate,'42501');c.rollback()
                else:raise AssertionError('unbound GM grant accepted')
            with admin() as c:
                before=c.execute("SELECT held FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(tenant,period)).fetchone()[0]
            # Hold-winning transaction locks source approval until commit. A
            # competing revoker waits then rolls back in this controlled fixture
            # so the subsequent six-positive RUNNING test remains meaningful.
            from threading import Event
            hold_started=Event()
            def hold_race_revoke():
                with db('production_provider_revoker') as c:
                    pg.bind(c,tenant);c.execute("SET LOCAL lock_timeout='10s'")
                    c.execute("SET LOCAL application_name='gm-hold-contender-revoker'")
                    hold_started.set()
                    changed=c.execute("UPDATE snapshot_v1.production_provider_approval SET active=false WHERE tenant_id=%s AND subject=%s AND job_id='fixture-history-a02' AND lease_generation=1",(tenant,subject)).rowcount
                    c.rollback()
                    return changed
            with ThreadPoolExecutor(max_workers=1) as ex:
                with db('gm_hold_writer') as c:
                    expect('GM_atomic_hold_reserved',c.execute("SELECT * FROM snapshot_v1.reserve_gm_operating(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",hold_intent._args()).fetchone(),('reserved','HELD'))
                    future=ex.submit(hold_race_revoke)
                    expect('GM_hold_race_revoker_started',hold_started.wait(3),True)
                    end=time.monotonic()+4;blocked=False
                    while time.monotonic()<end:
                        with admin() as monitor:
                            blocked=monitor.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name='gm-hold-contender-revoker' AND wait_event_type='Lock')").fetchone()[0]
                        if blocked:break
                        time.sleep(.05)
                    expect('GM_hold_locks_source_until_commit',blocked,True)
                    expect('GM_hold_race_not_completed',future.done(),False)
                expect('GM_hold_race_rollback_after_commit',future.result(timeout=5),1)
            expect('GM_atomic_hold_replay',hold_adapter.reserve(hold_intent,enabled=True).reason,'replay')
            with admin() as c:
                expect('one_actual_GM_hold_increment',c.execute("SELECT held FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(tenant,period)).fetchone()[0],before+1)
                expect('one_exact_binding',c.execute("SELECT reservation_id FROM snapshot_v1.gm_hold_binding WHERE tenant_id=%s AND job_id=%s",(tenant,gm_job)).fetchall(),[('fixture-gm-bound-hold',)])
            actual_vals=dict(generic_vals,reservation_id='fixture-gm-bound-hold',deadline=gm_deadline,authority_sha256=gm_authority_hash)
            with db('production_grant_issuer') as c:
                pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(actual_vals[k] for k in _COLUMNS))
            with db('production_provider_approver') as c:
                pg.bind(c,tenant)
                c.execute("""INSERT INTO snapshot_v1.production_provider_approval
                  (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
                  VALUES(%s,%s,%s,1,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,to_timestamp(%s))""",
                  (tenant,subject,gm_job,gm_authority_hash,gm_authority.model,gm_request.request_sha256,gm_payload,gm_config,vref,expires))
            from internal.runtime.gm_claim import GMClaim
            gm_scope=WorkerScope(tenant,subject,'gm-worker')
            gm_claim=GMClaim(factory('role_attempt_runtime'),scope=gm_scope,job_key=gm_job,scope_grant_id='fixture-gm-grant',credential_ref=vref,configuration_sha256=gm_config,expected_database=pg.DB)
            expect('GM_exact_claim_ready',gm_claim.ready() and gm_claim.vault_ready(),True)
            wrong=GMClaim(factory('role_attempt_runtime'),scope=gm_scope,job_key=gm_job,scope_grant_id='wrong-scope',credential_ref=vref,configuration_sha256=gm_config,expected_database=pg.DB)
            expect('GM_wrong_scope_no_claim',wrong.claim(),None)
            from internal.runtime.gm_worker import build_gm_worker
            from internal.runtime.gm_input_bundle import bind_gm_sources
            from internal.runtime.gm_promotion import GMPromotion
            gm_calls=[]
            resolver_gm=TenantKeyResolver(gm_repo,vcipher,gm_key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
            gm_review=ProductionUsageReviewer(factory('production_usage_reviewer'),gm_key,lambda e:Usage(e.input_tokens,e.output_tokens,12),expected_database=pg.DB)
            ids=sorted(x.id for x in gm_job_typed.inputs)
            def loc(tr,en):return {'tr':tr,'en':en}
            reply_v2={'result_schema_version':2,'status':'DRAFT','evidence_ids':ids,'proposed_actions':[{'action':'draft_strategy','artifact_hash':None}],
                'artifact_hashes':[],'confidence':0.75,'blockers':[],'next_task_proposals':[],
                'strategy':{'objective':loc('Organik görünürlüğü değerlendirmek','Evaluate organic visibility'),
                  'recommendations':[{'title':loc('Ölçüm kalitesini incele','Review measurement quality'),
                    'rationale':loc('Ölçüm boşluklarını doğrula','Confirm measurement gaps'),'channel':'analytics','proposed_work':'improve_measurement','metric':'sessions','horizon':'next_7_days','priority':'high','evidence_ids':ids}],
                  'limitations':[loc('Harcama onayı yoktur','No spending approval')]}}
            def send_gm(body,credential,timeout):
                expect('GM_fixture_only_credential',credential,'sk-synthetic-never-sent-a13')
                actual=bind_gm_sources(gm_key,'fixture-gm-grant',binding.resolve,private_read,clock=time.time)
                expect('GM_callback_has_exact_six_private_inputs',actual is not None and _digest(actual.role_job)==gm_job_hash,True)
                gm_calls.append(h(body))
                return json.dumps({'id':'resp_fixture_gm','status':'completed','model':gm_authority.model,'output':[{'type':'message','role':'assistant','status':'completed','content':[{'type':'output_text','text':json.dumps(reply_v2)}]}],'usage':{'input_tokens':10,'output_tokens':5}}).encode()
            transport_gm=OpenAIResponsesTransport(consume_permit=gm_repo.consume_dispatch,reverify_permit=gm_repo.reverify_dispatch,token_count=lambda *_:100,
                resolve_credential=resolver_gm,verify_usage=gm_review,allowed_models=frozenset({gm_authority.model}),enabled=True,send_once=send_gm)
            gm_worker=build_gm_worker(queue=queue,scope=gm_scope,preclaim=planned,inputs=binding,private_resolver=private_read,
                repo=gm_repo,attempt_connections=factory('role_attempt_runtime'),promotion_connections=factory('gm_promotion_writer'),private_store=store,
                expected_database=pg.DB,credential_ref=vref,configuration_sha256=gm_config,model=gm_authority.model,manifest=manifest,content=content,transport=transport_gm,
                approved_job_sha=gm_job_hash,approved_authority_sha=gm_authority_hash)
            expect('GM_actual_worker_tick',gm_worker.tick(),Tick.REVIEW_PENDING)
            expect('GM_only_one_synthetic_provider_callback',gm_calls,[gm_payload])
            with admin() as c:
                gm_digest=c.execute("SELECT output_sha256 FROM snapshot_v1.role_attempt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,gm_job)).fetchone()[0]
            draft=json.loads(private_read(gm_key,gm_digest))
            expect('GM_reviewed_draft_no_execution',draft['execution_authorized'],False)
            expect('GM_actual_TR_EN_objective',draft['strategy']['objective'],reply_v2['strategy']['objective'])
            with admin() as c:
                expect('GM_durable_review_pending',c.execute("SELECT state,draft_sha256 FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,gm_job)).fetchone(),('REVIEW_PENDING',gm_digest))
                expect('GM_exact_six_backlinks',c.execute("SELECT source_kind,source_id,source_sha256 FROM snapshot_v1.gm_output_source WHERE tenant_id=%s AND subject=%s AND job_id=%s ORDER BY source_kind COLLATE \"C\"",(tenant,subject,gm_job)).fetchall(),[(x.kind,x.id,x.digest) for x in gm_job_typed.inputs])
                expect('GM_one_dispatch',c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,gm_job)).fetchone(),(1,))
            expect('GM_never_second_callback',gm_worker.tick(),Tick.HOLD)
            expect('GM_still_one_synthetic_callback',gm_calls,[gm_payload])
        finally:store.close()
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'synthetic_GM_provider_callbacks':1,'external_provider_calls':0,'canonical044_adopted':False}))
if __name__=='__main__':main()
