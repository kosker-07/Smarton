"""038 exact A14 worker over actual independently accepted disposable A13 + history.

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
from internal.runtime.a14_source_plan import A14SourcePlan,AGGREGATE
from internal.runtime.a14_historical_evidence import normalized,CAMPAIGNS,EXPERIMENTS
from internal.runtime.a14_atomic_hold import A14AtomicHold
from internal.runtime.a14_claim import A14Claim
from internal.runtime.a14_promotion import A14Promotion
from internal.runtime.a14_worker import build_a14_source_worker
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'runtime'))
from test_a14_historical_evidence import sample
from internal.runtime.profile_repository import ProfileRepository
from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,GA4StrategyReader,_request
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.postgres import PostgresReadBroker

def h(value):return sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()

def main():
    if pg.HOST!='127.0.0.1' or pg.ADMIN_USER!='smarton_ci' or pg.ADMIN_PASSWORD!='shared_role_union_disposable_test_only':
        raise AssertionError('fixture only')
    scenario='linked'
    a14_flow=os.getenv('A14_WORKER_FIXTURE','success')
    if a14_flow not in ('success','revoke_before_reserve','ga4_before_claim','revoke_before_dispatch','ga4_before_reverify','generic_hold_conflict'):raise AssertionError('fixture scenario')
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
    roles=('a01_derived_approver', 'a01_derived_projector', 'a01_derived_reader', 'a01_hold_writer', 'a01_plan_reader', 'a01_promotion_writer', 'a01_review_source_reader', 'a01_source_approver', 'a01_source_importer', 'a01_source_reader', 'a02_aggregate_approver', 'a02_aggregate_importer', 'a02_hold_writer', 'a02_market_approver', 'a02_market_importer', 'a02_plan_reader', 'a02_promotion_writer', 'a02_source_reader', 'a14_aggregate_approver', 'a14_aggregate_reader', 'a14_history_approver', 'a14_history_importer', 'a14_history_reader', 'a14_hold_writer', 'a14_plan_approver', 'a14_plan_reader', 'a14_promotion_writer', 'a14_worker_reader', 'gm_evidence_approver', 'gm_hold_writer', 'gm_input_reader', 'gm_readiness_reader')
    pg.ROLES.update({r:'fixture_'+secrets.token_hex(24) for r in roles})
    with admin() as c:
        ledger=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length=0')
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length_on_error=0')
        for role in ('a01_derived_projector','a02_aggregate_importer','a02_market_importer','a14_history_importer'):
            c.execute(sql.SQL('ALTER ROLE {} SET log_parameter_max_length=0').format(sql.Identifier(role)))
            c.execute(sql.SQL('ALTER ROLE {} SET log_parameter_max_length_on_error=0').format(sql.Identifier(role)))
        for name in ('025_gm_evidence_readiness','026_a13_validated_aggregates','027_a01_public_evidence_intake',
          '028_gm_input_binding','029_gm_evidence_hardening','030_a01_source_fenced_worker',
          '031_a01_public_derived_projection','032_gm_scoped_preclaim_proof','033_a02_typed_source_intake','034_a14_historical_evidence',
          '035_a01_atomic_hold','037_a02_source_fenced_worker','038_a14_exact_source_worker','039_gm_atomic_hold','041_a02_atomic_hold'):
            c.execute((pg.ROOT/('internal/db/'+name+'.proposal.sql')).read_text(),prepare=False)
        pins=json.loads((pg.ROOT/'tests/postgres/role_union_043_pins.json').read_text())
        def check_pins(label,values):
            for sig,digest in values.items():
                expect(label+sig,c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone(),(digest,))
        check_pins('pre_union_',pins['before'])
        c.execute((pg.ROOT/'internal/db/043_shared_role_authority_union.proposal.sql').read_text(),prepare=False)
        check_pins('post_union_',pins['after'])
        expect('canonical_helper_independent_pin',pins['after']['snapshot_v1.a13_source_lineage_current(text,text,text,text,bigint,text)'],'8a6e57c0f75d3b0b56769271ba8e330dae8344ea7490ca22efe5e1663bb91531')
        # Restricted holders can execute only their exact entrypoints, not shared budget_apply nor raw tables.
        holders={'a01_hold_writer':'reserve_a01_operating(text,text,text,text,bigint,text,bigint,text)',
          'a02_hold_writer':'reserve_a02_operating(text,text,text,text,bigint,text,bigint,text)',
          'a14_hold_writer':'reserve_a14_operating(text,text,text,text,bigint,text,bigint,text)',
          'gm_hold_writer':'reserve_gm_operating(text,text,text,text,bigint,text,bigint,text,text,text,text)'}
        for role,sig in holders.items():
            expect('restricted_holder_'+role,c.execute("""SELECT has_function_privilege(%s,to_regprocedure(%s),'EXECUTE'),
                 NOT has_function_privilege(%s,'snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint)','EXECUTE'),
                 NOT EXISTS(SELECT 1 FROM pg_class x JOIN pg_namespace n ON n.oid=x.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND x.relkind IN ('r','p','v','m','f')
                   AND (has_any_column_privilege(%s,x.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,x.oid,'DELETE,TRUNCATE,TRIGGER'))),
                 NOT EXISTS(SELECT 1 FROM pg_proc x JOIN pg_namespace n ON n.oid=x.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND x.oid<>to_regprocedure(%s) AND has_function_privilege(%s,x.oid,'EXECUTE'))""",
                 (role,'snapshot_v1.'+sig,role,role,role,'snapshot_v1.'+sig,role)).fetchone(),(True,True,True,True))
        expect('owner_only_union_internal',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.attempt_current_row(text,text,text,text,bigint)','EXECUTE')").fetchone(),(True,))
        expect('all_role_bound_hold_triggers',c.execute("SELECT count(*) FROM pg_trigger WHERE tgrelid='snapshot_v1.role_attempt_grant'::regclass AND tgname IN ('a01_require_bound_hold','a02_require_bound_hold','a14_require_bound_hold','gm_require_bound_hold') AND tgenabled='O'").fetchone(),(4,))
        expect('all_role_bound_provider_triggers',c.execute("SELECT count(*) FROM pg_trigger WHERE tgrelid='snapshot_v1.production_provider_approval'::regclass AND tgname IN ('a01_require_bound_provider','a02_require_bound_provider','a14_require_bound_provider','gm_require_bound_provider') AND tgenabled='O'").fetchone(),(4,))
        expect('review_only_027_030_035_no_canonical_adoption',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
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
                pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES (%s,'a14-worker','artifact_producer_A14',true),(%s,'gm-evidence','artifact_evidence',true),(%s,'gm-review','artifact_reviewer_A15',true)",(tenant,tenant,tenant))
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
            # Actual A13 accepted above, distinct derived immutable receipt; now
            # use separately authorized A14 historical source pair. No seeded
            # A13/A14 history or fake model/provider authorization.
            exercise_a14(a14_flow,tenant,subject,ajob,worker,dh,content,queue,budget,ctx,period,vcipher,vref,
                factory,db,admin,expect,checks,bind_ga4,account)
        finally:store.close()

def exercise_a14(flow,tenant,subject,jobid,aggregate_actor,aggregate_digest,aggregate_content,queue,budget,ctx,period,vcipher,vref,
                factory,db,admin,expect,checks,bind_ga4,account):
    worker='a14-worker';key=ExecutionKey(tenant,subject,jobid,worker,1)
    skill='marketing-analytics';skill_sha='2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7';envelope='ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169'
    campaign,experiment=sample(datetime.now(timezone.utc).date())
    cb=normalized(CAMPAIGNS,[campaign]);eb=normalized(EXPERIMENTS,[experiment])
    c_ref=ArtifactInput('a14-'+'1'*32,tenant,CAMPAIGNS,h(cb),'VERIFIED_JOB_INPUT',None,True)
    e_ref=ArtifactInput('a14-'+'2'*32,tenant,EXPERIMENTS,h(eb),'VERIFIED_JOB_INPUT',None,True)
    g_ref=ArtifactInput('a13-aggregate-'+aggregate_digest,tenant,AGGREGATE,aggregate_digest,'AGENT_ARTIFACT','A13',True,producer_id=aggregate_actor)
    refs=(g_ref,c_ref,e_ref);job=RoleJob(tenant,refs,(),worker);sc='fixture-a14-grant';sg=1
    plan=A14SourcePlan(key=key,job=job,scope_id=sc,scope_generation=sg,planned_connections=factory('a14_plan_reader'),running_connections=factory('a14_worker_reader'),expected_database=pg.DB)
    expect('no_complete_plan_without_history',plan.ready(),False)
    for ref,raw in ((c_ref,cb),(e_ref,eb)):
        with db('a14_history_approver') as c:
            expect('history_approval_'+ref.kind,c.execute('SELECT snapshot_v1.a14_approve_history(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                (tenant,subject,ref.id,jobid,worker,1,sc,sg,_digest(job),ref.kind,ref.digest,int(time.time())+600,True)).fetchone(),(True,))
        with db('a14_history_importer') as c:
            expect('history_import_'+ref.kind,c.execute('SELECT snapshot_v1.a14_import_history(%s,%s,%s,%s,%s)',(tenant,subject,ref.id,ref.kind,raw)).fetchone(),(True,))
    expect('no_plan_without_exact_seal',plan.ready(),False)
    def seal(sha=aggregate_digest):
        with db('a14_plan_approver') as c:
            return c.execute('SELECT snapshot_v1.a14_seal_sources(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                (*plan._args(),sha,aggregate_actor,c_ref.id,c_ref.digest,e_ref.id,e_ref.digest)).fetchone()[0]
    expect('wrong_aggregate_seal_denied',seal('f'*64),False)
    expect('exact_three_source_seal',seal(),True)
    expect('no_duplicate_seal',seal(),False)
    expect('all_three_planned_current',plan.ready(),True)
    for ref,raw in ((g_ref,aggregate_content),(c_ref,cb),(e_ref,eb)):
        expect('planned_exact_'+ref.kind,plan.planned(key,ref.id).content,raw)
        expect('running_before_lease_denied_'+ref.kind,plan.current(key,ref.id),None)
    def history_revoke():
        with db('a14_history_approver') as c:
            expect('a14_history_revoked',c.execute('SELECT snapshot_v1.a14_revoke_history(%s,%s,%s)',(tenant,subject,c_ref.id)).fetchone(),(True,))
    def ga4_revoke():
        with db('connector_revoker') as c:
            bind_ga4(c);c.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE tenant_id=%s AND subject=%s AND account=%s AND generation=1",(tenant,subject,account))
    def report(calls):
        print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'actual_a13_derived_aggregate':True,
          'external_provider_calls':0,'synthetic_a13_callbacks':1,'synthetic_a14_callbacks':len(calls),'scenario':flow,'canonical038_adopted':False}))
    with admin() as c:
        deadline,lease_until=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM clock_timestamp()))::bigint+45 FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone()
    now=int(time.time());config=h('fixture-a14-config')
    a=Authority(key,'A14',skill,'w10-v1',skill_sha,envelope,REVIEWED_MANIFEST,job,'role-artifact-v2',sc,sg,
      'fixture-a14-hold',1,'operating','USD',10000,'gpt-approved-test','gpt-primary','openai','fixture-a14-idem',deadline,lease_until,now+50,now+50,
      1000,1000,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
    vals=dict(tenant_id=tenant,subject=subject,job_id=jobid,worker_actor=worker,lease_generation=1,
      role=a.role,skill=a.skill,version=a.version,skill_sha256=a.skill_sha256,envelope_sha256=a.envelope_sha256,
      manifest_sha256=a.manifest_sha256,role_job_sha256=_digest(job),authority_sha256=_digest(a),policy_version=a.policy_version,
      scope_grant_id=a.scope_grant_id,scope_generation=a.scope_generation,reservation_id=a.reservation_id,reservation_generation=a.reservation_generation,
      reserved_microusd=a.reserved_microusd,model=a.model,route=a.route,idempotency_key=a.idempotency_key,deadline=deadline,lease_until=lease_until,
      grant_expires_at=a.grant_expires_at,reservation_expires_at=a.reservation_expires_at,max_input_tokens=a.max_input_tokens,max_output_tokens=a.max_output_tokens,
      fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
    def insert_grant():
        with db('production_grant_issuer') as c:
            pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(vals[k] for k in _COLUMNS))
    with db('production_grant_issuer') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.a14_hold_approval VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (tenant,subject,jobid,worker,1,sc,sg,_digest(job),_digest(a),a.reservation_id,1,period,a.model,config,vref,a.grant_expires_at,a.reservation_expires_at,a.lease_until))
    hold=A14AtomicHold(factory('a14_hold_writer'),expected_database=pg.DB)
    expect('disabled_a14_hold_stopped',hold.reserve(plan,enabled=False).reason,'stopped')
    def assert_a14_early_stop():
        # Persisted independent observation: no claim, authority or dispatch
        # accepted, even if a conflicting generic reservation already exists.
        with admin() as c:
            args=(tenant,subject,jobid)
            expect('a14_early_queue_still_planned_unleased',c.execute(
                "SELECT state,generation,lease_owner,lease_until,producer,draft_sha256 FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",args).fetchone(),
                ('PLANNED',0,None,None,None,None))
            expect('a14_early_only_planned_event',c.execute(
                "SELECT state FROM snapshot_v1.queue_event WHERE tenant_id=%s AND subject=%s AND request_key=%s ORDER BY revision",args).fetchall(),[('PLANNED',)])
            for table in ('a14_hold_binding','role_attempt_grant','role_attempt','production_provider_approval','production_dispatch','production_usage_receipt'):
                expect('a14_early_no_'+table,c.execute(
                    f"SELECT count(*) FROM snapshot_v1.{table} WHERE tenant_id=%s AND subject=%s AND job_id=%s",args).fetchone(),(0,))
            expect('a14_early_no_artifact',c.execute(
                "SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE tenant_id=%s AND job_subject=%s AND job_key=%s",args).fetchone(),(0,))
    def reservation_snapshot():
        with admin() as c:
            return c.execute(
                "SELECT to_jsonb(r),to_jsonb(o) FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o USING(tenant_id,request_key) WHERE r.tenant_id=%s AND r.request_key=%s",
                (tenant,a.reservation_id)).fetchone()
    if flow=='revoke_before_reserve':
        history_revoke();expect('actual_revoked_history_blocks_bound_hold',hold.reserve(plan,enabled=True).reason,'stopped')
        with admin() as c:expect('no_a14_hold_no_attempt',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s)",(a.reservation_id,jobid)).fetchone(),(0,0))
        assert_a14_early_stop()
        expect('revoked_path_no_reservation_outbox',reservation_snapshot(),None)
        report([]);return
    if flow=='generic_hold_conflict':
        expect('generic_unbound_reservation_fixture',budget.reserve(ctx,Request(a.reservation_id,'operating',period,'USD',1),enabled=True).reason,'reserved')
        generic_before=reservation_snapshot()
        expect('generic_hold_receipt_persisted',generic_before is not None,True)
        expect('generic_hold_original_amount',generic_before[0]['amount'],1)
        expect('generic_hold_cannot_be_adopted_a14',hold.reserve(plan,enabled=True).reason,'conflict')
        try:insert_grant()
        except Exception as exc:expect('unbound_a14_grant_denied',exc.sqlstate,'42501')
        else:raise AssertionError('generic hold bypass')
        assert_a14_early_stop()
        expect('generic_hold_receipt_outbox_unchanged',reservation_snapshot(),generic_before)
        report([]);return
    def reserve(_):
        ans=hold.reserve(plan,enabled=True);return ans.reason,ans.state
    with ThreadPoolExecutor(max_workers=2) as pool:outcomes=list(pool.map(reserve,range(2)))
    expect('actual_bound_a14_hold_once',sorted(outcomes),[('replay','HELD'),('reserved','HELD')])
    insert_grant()
    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True)
    manifest,content=_reviewed()
    def coordinator(**kwargs):
        spec=dict(expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda k:repo.current(k),evidence=plan.current,claim=repo.claim,
            finish=repo.finish,transport=lambda _:None,audit=repo.audit,enable_role_artifact_v2=True)
        spec.update(kwargs);return RoleExecutionCoordinator(manifest,content,**spec)
    _,request=coordinator(audit=lambda _:True,evidence=plan.planned)._prepare(key,a)
    payload=h(_payload(request))
    with db('production_provider_approver') as c:
        pg.bind(c,tenant);c.execute("""INSERT INTO snapshot_v1.production_provider_approval
          (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,clock_timestamp()+interval '45 seconds')""",
          (tenant,subject,jobid,1,_digest(a),a.model,request.request_sha256,payload,config,vref))
    expect('a14_preclaim_attempt_denied',repo.current(key),None)
    scope=WorkerScope(tenant,subject,worker)
    adapter=A14Claim(factory('role_attempt_runtime'),scope=scope,job_key=jobid,scope_grant_id=sc,credential_ref=vref,configuration_sha256=config,expected_database=pg.DB)
    expect('a14_actual_claim_ready',adapter.ready(),True)
    resolver=TenantKeyResolver(repo,vcipher,key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    review=ProductionUsageReviewer(factory('production_usage_reviewer'),key,lambda e:Usage(e.input_tokens,e.output_tokens,12),expected_database=pg.DB)
    calls=[]
    reply={'result_schema_version':2,'status':'DRAFT','evidence_ids':[r.id for r in refs],'proposed_actions':[{'action':'draft_performance_report','artifact_hash':None}],
      'artifact_hashes':[g_ref.digest],'confidence':0.75,'blockers':[],'next_task_proposals':[],
      'artifact':{'kind':'A14_performance_report','items':[
      {'classification':'observed_metric','title':{'tr':'Oturum ölçümü','en':'Session measurement'},'interpretation':{'tr':'Sentetik toplu oturum kaydı.','en':'Synthetic aggregate session record.'},'evidence_ids':[g_ref.id]},
      {'classification':'matched_period_interpretation','title':{'tr':'Geçmiş makbuz','en':'Historical receipt'},'interpretation':{'tr':'Onaylı geçmiş dönem kanıtı.','en':'Approved historical period evidence.'},'evidence_ids':[c_ref.id]},
      {'classification':'experiment_hypothesis','title':{'tr':'Kayıtlı deney','en':'Registered experiment'},'interpretation':{'tr':'Henüz deney sonucu değil.','en':'Not an experiment result.'},'evidence_ids':[e_ref.id]}],
      'limitations':[{'tr':'Sentetik test; yayın veya harcama yetkisi yok.','en':'Synthetic test; no publishing or spending authority.'}]}}
    def synthetic_send(body,credential,timeout):
        expect('a14_fixture_key_only',credential,'sk-synthetic-never-sent-a13');calls.append(h(body))
        return json.dumps({'id':'resp_fixture_a14','status':'completed','model':a.model,'output':[{'type':'message','role':'assistant','status':'completed','content':[{'type':'output_text','text':json.dumps(reply)}]}],'usage':{'input_tokens':10,'output_tokens':5}}).encode()
    def consume(req,payload_sha):
        if flow=='revoke_before_dispatch':history_revoke()
        return repo.consume_dispatch(req,payload_sha)
    def reverify(req,payload_sha):
        if flow=='ga4_before_reverify':ga4_revoke()
        return repo.reverify_dispatch(req,payload_sha)
    transport=OpenAIResponsesTransport(consume_permit=consume,reverify_permit=reverify,token_count=lambda *_:100,resolve_credential=resolver,
      verify_usage=review,allowed_models=frozenset({a.model}),enabled=True,send_once=synthetic_send)
    with TemporaryDirectory() as directory:
        store=PrivateDraftStore(directory)
        try:
            promoter=A14Promotion(factory('a14_promotion_writer'),expected_database=pg.DB,private_store=store,authority_current=plan.all_current)
            actual=build_a14_source_worker(queue=queue,scope=scope,plan=plan,repo=repo,attempt_connections=factory('role_attempt_runtime'),
              promotion_connections=factory('a14_promotion_writer'),private_store=store,expected_database=pg.DB,credential_ref=vref,configuration_sha256=config,model=a.model,
              manifest=manifest,content=content,transport=transport)
            expect('actual_a14_worker_ready',actual._ready(),True)
            if flow=='ga4_before_claim':
                ga4_revoke();expect('actual_ga4_revoke_denies_a14_claim',adapter.claim(),None)
                expect('actual_a14_worker_holds',actual.tick(),Tick.HOLD)
                expect('no_a14_callback',calls,[]);report(calls);return
            result=actual.tick()
            if flow!='success':
                expect('revoked_a14_dispatch_not_promoted',result in (Tick.NOT_PROMOTED,Tick.HOLD),True)
                expect('no_a14_callback_after_revocation',calls,[])
                with admin() as c:
                    expect('no_a14_artifact_after_revocation',c.execute("SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE job_key=%s",(jobid,)).fetchone(),(0,))
                    expect('no_a14_usage_after_revocation',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s",(jobid,)).fetchone(),(0,))
                    expect('a14_dispatch_at_most_once',c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s",(jobid,)).fetchone(),(0 if flow=='revoke_before_dispatch' else 1,))
                report(calls);return
            expect('actual_a14_review_pending',result,Tick.REVIEW_PENDING)
            expect('one_a14_synthetic_callback',calls,[payload])
            with admin() as c:
                row=c.execute("SELECT state,generation,producer,draft_sha256,lease_owner,lease_until FROM snapshot_v1.queue_job WHERE request_key=%s",(jobid,)).fetchone()
                expect('actual_a14_durable_state',row[:3],('REVIEW_PENDING',1,worker));digest=row[3]
                expect('actual_a14_lease_released',row[4:],(None,None))
                expect('actual_a14_private_artifact',store.contains(key,digest),True)
                expect('a14_exact_review_pending_receipt',c.execute("SELECT receipt_id,kind,digest,actor_role,provenance FROM snapshot_v1.artifact_receipt WHERE job_key=%s",(jobid,)).fetchall(),[('draft-'+digest,'A14_performance_report',digest,'A14','AGENT_ARTIFACT')])
                expect('a14_one_real_usage_receipt',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s",(jobid,)).fetchone(),(1,))
                lineage=c.execute("SELECT source_receipt_id,source_sha256,source_kind,source_producer FROM snapshot_v1.a14_output_source WHERE job_id=%s ORDER BY source_kind",(jobid,)).fetchall()
                expect('three_immutable_exact_source_backlinks',lineage,sorted([(r.id,r.digest,r.kind,r.producer_id) for r in refs],key=lambda r:r[2]))
            raw=next(Path(directory).glob('*.json')).read_bytes();doc=json.loads(raw)
            expect('a14_actual_private_hash',h(raw),digest)
            expect('a14_meaningful_bilingual_v2',doc['result_schema_version'],2)
            expect('a14_exact_classifications',[x['classification'] for x in doc['artifact']['items']],['observed_metric','matched_period_interpretation','experiment_hypothesis'])
            expect('a14_draft_not_authorization',(doc['artifact_state'],doc['execution_authorized']),('DRAFT_REVIEW_REQUIRED',False))
            expect('a14_no_duplicate_tick',actual.tick(),Tick.HOLD)
            expect('a14_no_duplicate_promotion',promoter.promote(key,digest),False)
            history_revoke()
            with admin() as c:expect('a14_immutable_lineage_after_revoke',c.execute("SELECT count(*) FROM snapshot_v1.a14_output_source WHERE job_id=%s",(jobid,)).fetchone(),(3,))
            report(calls)
        finally:store.close()
if __name__=='__main__':main()
