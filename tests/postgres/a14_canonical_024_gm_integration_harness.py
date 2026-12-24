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
from internal.runtime.a14_aggregate_repository import A14AggregateRepository
from internal.runtime.gm_readiness_repository import GMReadinessRepository
from internal.runtime.gm_input_repository import GMInputRepository
from internal.runtime.profile_repository import ProfileRepository
from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,GA4StrategyReader,_request
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.postgres import PostgresReadBroker

def h(value):return sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()

def main():
    if pg.HOST!='127.0.0.1' or pg.ADMIN_USER!='smarton_ci' or pg.ADMIN_PASSWORD!='a14_gm_integrated_disposable_test_only':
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
    roles=('gm_evidence_approver','gm_readiness_reader','gm_input_reader','a14_aggregate_approver','a14_aggregate_reader',
           'a01_source_approver','a01_source_importer','a01_source_reader','a01_plan_reader','a01_promotion_writer')
    for r in roles:pg.ROLES[r]='fixture_'+secrets.token_hex(24)
    with admin() as c:
        prior=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length=0')
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length_on_error=0')
        for name in ('025_gm_evidence_readiness','026_a13_validated_aggregates','027_a01_public_evidence_intake','030_a01_source_fenced_worker'):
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
                pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES (%s,'a14-worker','artifact_producer_A14',true),(%s,'gm-worker','artifact_producer_GM',true),(%s,'gm-evidence','artifact_evidence',true),(%s,'gm-review','artifact_reviewer_A15',true)",(tenant,tenant,tenant,tenant))
            ajob='fixture-a14-draft'
            expect('actual_a14_queue_admission',queue.submit(ctx,ajob,predecessor=jobid),Submission.COMMITTED)
            until=datetime.now(timezone.utc).replace(microsecond=0)+timedelta(minutes=4)
            args=(tenant,subject,ajob,'a14-worker',jobid,1,until)
            def approve(values=args):
                with db('a14_aggregate_approver') as c:
                    return c.execute('SELECT snapshot_v1.a14_aggregate_approve(%s,%s,%s,%s,%s,%s,%s)',values).fetchone()[0]
            def read(values=args[:4]):
                with db('a14_aggregate_reader') as c:
                    return c.execute('SELECT * FROM snapshot_v1.a14_aggregate_read(%s,%s,%s,%s)',values).fetchall()
            expect('before_independent_acceptance_denied',approve(),None)
            expect('before_handoff_denied',read(),[])
            arts=ArtifactAuthority(factory('artifact_writer'),factory('artifact_evidence_writer'),factory('artifact_reviewer'),factory('artifact_reader'),expected_database=pg.DB)
            reviewer=ArtifactActor(tenant,'gm-review','A15',True);ev_actor=ArtifactActor(tenant,'gm-evidence','EVIDENCE',True)
            ref=ArtifactJob(subject,jobid,1);target=arts.read(reviewer,ref,'draft-'+digest,review_target=True)
            expect('actual_independent_target_hash',target.digest if target else None,digest)
            evidence_digest=h(json.dumps({'checks':checks,'output':digest},sort_keys=True))
            expect('actual_test_receipt',arts.record_verified_test(ev_actor,ref,'gm-test-proof',evidence_digest,target,verified_test=True),'registered')
            test_ref=arts.read(reviewer,ref,'gm-test-proof')
            expect('actual_independent_review',arts.record_independent_review(reviewer,ref,'gm-review-proof',h('fixture independent verdict'),target,test_ref,'PASS',independently_verified=True),'registered')
            expect('actual_source_accepted',queue.accept(tenant,subject,jobid,'gm-review',digest),True)
            expect('foreign_source_denied',approve((tenant,subject,ajob,'a14-worker','other-source',1,until)),None)
            expect('other_worker_denied',approve((tenant,subject,ajob,worker,jobid,1,until)),None)
            dh=approve()
            expect('actual_derived_distinct_digest',bool(dh and dh!=digest and len(dh)==64),True)
            expect('exact_recollection_idempotent',approve(),dh)
            expect('changed_expiry_not_reauthorized',approve(args[:-1]+(until+timedelta(seconds=1),)),None)
            derived_repo=A14AggregateRepository(factory('a14_aggregate_reader'),expected_database=pg.DB)
            expect('actual_restricted_reader_ready',derived_repo.ready(),True)
            actual_receipt=derived_repo.read(*args[:4])
            expect('actual_repository_digest',actual_receipt.digest if actual_receipt else None,dh)
            rows=read()
            expect('exact_single_derived_content',len(rows),1)
            content=bytes(rows[0][1]); obj=json.loads(content)
            expect('exact_content_hash',sha256(content).hexdigest(),dh)
            expect('exact_observed_metric',obj['metric'],'sessions')
            expect('exact_actual_ga4_value',obj['total'],7)
            expect('actual_property_local_day',obj['propertyLocalDate'],str(ga4_day))
            expect('actual_observation_timestamp',obj['observedAtEpoch'],ga4_now)
            expect('actual_source_artifact_not_alias',obj['sourceArtifactSHA256'],digest)
            expect('actual_independent_test_hash',obj['verifiedTestSHA256'],evidence_digest)
            expect('actual_a15_verdict_hash',obj['independentVerdictSHA256'],h('fixture independent verdict'))
            expect('exact_kind_and_fields',set(obj),{'schemaVersion','kind','metric','total','propertyLocalDate','observedAtEpoch','sourceReceiptSHA256','sourceArtifactSHA256','independentVerdictSHA256','verifiedTestSHA256'})
            expect('exact_derived_kind',obj['kind'],'A13_validated_aggregates')
            expect('wrong_worker_read_denied',read((tenant,subject,ajob,worker)),[])
            expect('foreign_subject_read_denied',read((tenant,'other',ajob,'a14-worker')),[])
            expect('foreign_tenant_read_denied',read(('Çam',subject,ajob,'a14-worker')),[])
            expect('wrong_target_read_denied',read((tenant,subject,jobid,'a14-worker')),[])
            # Apply 028 after an actual committed, positive 026 handoff.
            # The complete persisted receipt and all old role ACLs survive.
            with admin() as c:
                c.execute((pg.ROOT/'internal/db/028_gm_input_binding.proposal.sql').read_text(),prepare=False)
                c.execute((pg.ROOT/'internal/db/029_gm_evidence_hardening.proposal.sql').read_text(),prepare=False)
                c.execute((pg.ROOT/'internal/db/032_gm_scoped_preclaim_proof.proposal.sql').read_text(),prepare=False)
                expect('integrated_ledger_remains_exact024',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),prior)
                expect('integrated_no_direct_lineage_execute',c.execute("""SELECT bool_and(NOT has_function_privilege(role_name,'snapshot_v1.a13_source_lineage_current(text,text,text,text,bigint,text)','EXECUTE')) FROM unnest(ARRAY['a13_projection_writer','a13_customer_reader','gm_readiness_reader','a14_aggregate_approver','a14_aggregate_reader','gm_input_reader']) AS rr(role_name)""").fetchone(),(True,))
            with TemporaryDirectory() as projection_folder:
                strict_collector=PrivateA13ProjectionCollector(factory('a13_projection_writer'),expected_database=pg.DB,private_directory=projection_folder,require_source_lineage=True)
                expect('actual_original_collector_ready_after_all_proposals',strict_collector.ready(),True)
            expect('integrated_existing_derived_reader_ready',derived_repo.ready(),True)
            expect('integrated_old_exact_bytes_preserved',derived_repo.read(*args[:4]),actual_receipt)
            expect('integrated_old_approval_idempotent',approve(),dh)
            expect('integrated_wrong_target_still_denied',read((tenant,subject,jobid,'a14-worker')),[])
            expect('integrated_foreign_tenant_still_denied',read(('Çam',subject,ajob,'a14-worker')),[])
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
            partial={**missing,'versioned_brand_facts':'READY','approved_goals_caps':'READY','A13_attribution_evidence':'READY'}
            expect('actual_three_ready_three_missing',repo.latest(d),expected(partial))
            binding=GMInputRepository(factory('gm_input_reader'),expected_database=pg.DB);gm_key=ExecutionKey(tenant,subject,gm_job,'gm-worker',1)
            expect('actual_partial_input_binding_returns_nothing',binding.resolve(gm_key,'fixture-gm-grant'),())
            with db('gm_input_reader') as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.gm_worker',%s,true)",(tenant,'gm-worker'))
                expect('actual_partial_definer_no_raw_rows',c.execute("SELECT * FROM snapshot_v1.resolve_gm_inputs(%s,%s,%s,%s,%s,%s)",(tenant,subject,gm_job,'gm-worker','fixture-gm-grant',1)).fetchall(),[])
                expect('actual_wrong_scope_no_raw',c.execute("SELECT * FROM snapshot_v1.resolve_gm_inputs(%s,%s,%s,%s,%s,%s)",(tenant,subject,gm_job,'gm-worker','wrong',1)).fetchall(),[])
            expect('actual_other_tenant_no_raw',binding.resolve(ExecutionKey('Çam',subject,gm_job,'gm-worker',1),'fixture-gm-grant'),())
            expect('foreign_current_no_bundle',repo.latest(foreign),expected(missing))
            expect('foreign_same_tenant_no_queue_grant',repo.latest(other).status,403)
            expect('invalid_session',repo.latest(b'x'*32).status,401)
            with db('connector_revoker') as c:
                bind_ga4(c);c.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE tenant_id=%s AND subject=%s AND account=%s AND generation=1",(tenant,subject,account))
            expect('actual_ga4_revocation_expires_derived_input',repo.latest(d),expected({**partial,'A13_attribution_evidence':'EXPIRED'}))
            aid=secrets.token_bytes(32)
            expect('profile_brand_revoke_approval',profile.approve_revoke(d,aid,'brand',values['brand'][0],300),True)
            expect('profile_brand_revoke',profile.revoke_profile(d,aid,'brand',values['brand'][0]).status,200)
            expect('actual_brand_revocation_expires_input',repo.latest(d),expected({**partial,'versioned_brand_facts':'EXPIRED','A13_attribution_evidence':'EXPIRED'}))
            with db('gm_evidence_approver') as c:
                bind_gm(c);expect('actual_bundle_revoked',c.execute("UPDATE snapshot_v1.gm_evidence_bundle SET active=false WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,gm_job)).rowcount,1)
            expect('revoked_bundle_all_expired',repo.latest(d),expected({k:'EXPIRED' for k in keys}))
            expect('actual_revoked_source_read_denied',read(),[])
            expect('actual_repository_revocation_denied',derived_repo.read(*args[:4]),None)
            expect('actual_revoked_recollection_denied',approve(),None)
            for role,query in [('gm_input_reader','SELECT * FROM snapshot_v1.a13_validated_aggregate'),('gm_input_reader','SELECT * FROM snapshot_v1.gm_evidence_bundle'),('gm_input_reader','SELECT * FROM profile_v1.profile'),('gm_input_reader','SELECT * FROM snapshot_v1.customer_api_vault'),('a14_aggregate_reader','SELECT * FROM snapshot_v1.gm_evidence_bundle'),('a14_aggregate_reader','SELECT * FROM snapshot_v1.a13_validated_aggregate'),('a14_aggregate_reader','SELECT * FROM snapshot_v1.a14_aggregate_handoff'),('a14_aggregate_approver','SELECT * FROM snapshot_v1.ga4_live_observation'),('a14_aggregate_reader','SELECT * FROM snapshot_v1.customer_api_vault'),('a14_aggregate_reader','SELECT snapshot_v1.a14_aggregate_approve(NULL,NULL,NULL,NULL,NULL,NULL,NULL)')]:
                with db(role) as c:
                    try:c.execute(query)
                    except Exception as exc:expect('aggregate_acl_'+str(len(checks)),exc.sqlstate,'42501');c.rollback()
                    else:raise AssertionError('unexpected direct privilege')
            with admin() as c:
                expect('immutable_single_derived_receipt',c.execute("SELECT count(*) FROM snapshot_v1.a13_validated_aggregate").fetchone(),(1,))
                expect('one_original_a13_draft_receipt',c.execute("SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE tenant_id=%s AND job_key=%s AND provenance='AGENT_ARTIFACT'",(tenant,jobid)).fetchone(),(1,))
                expect('gm_no_attempt_no_spend',c.execute("SELECT count(*) FROM snapshot_v1.role_attempt WHERE tenant_id=%s AND job_id=%s",(tenant,gm_job)).fetchone(),(0,))
                expect('a14_no_attempt_no_spend',c.execute("SELECT count(*) FROM snapshot_v1.role_attempt WHERE tenant_id=%s AND job_id=%s",(tenant,ajob)).fetchone(),(0,))
                expect('only_original_a13_reservation',c.execute("SELECT count(*) FROM snapshot_v1.reservation WHERE tenant_id=%s AND kind='operating'",(tenant,)).fetchone(),(1,))
                expect('only_original_a13_usage',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE tenant_id=%s",(tenant,)).fetchone(),(1,))
            expect('no_second_model_callback',calls,[payload])
        finally:store.close()
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'actual_a13_derived_aggregate':True,'external_provider_calls':0,'canonical026_adopted':False,'canonical028_adopted':False,'integrated_positive_a14_partial_gm':True}))
if __name__=='__main__':main()
