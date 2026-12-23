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
from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,GA4StrategyReader,_request
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.postgres import PostgresReadBroker

def h(value):return sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()

def main():
    if pg.HOST!='127.0.0.1' or pg.ADMIN_USER!='smarton_ci' or pg.ADMIN_PASSWORD!='a13_source_lineage_disposable_test_only':
        raise AssertionError('fixture only')
    scenario=os.environ.get('A13_SOURCE_LINEAGE_FIXTURE')
    if scenario not in ('linked','legacy'):raise AssertionError('fixture scenario')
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
    # Explicit test-only schema proposal. Neither 021, 022 nor 023 canonical activation.
    from psycopg import sql
    roles=('a13_promotion_writer','a13_projection_writer','a13_customer_reader')
    for role in roles:pg.ROLES[role]='fixture_'+secrets.token_hex(24)
    with admin() as c:
        prior=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute("ALTER ROLE a13_projection_writer SET log_parameter_max_length=0")
        c.execute("ALTER ROLE a13_projection_writer SET log_parameter_max_length_on_error=0")
    raw=(pg.ROOT/'internal/db/022_a13_atomic_promotion.proposal.sql').read_text()
    with admin() as c:
        c.execute((pg.ROOT/'internal/db/021_a13_draft_projection.proposal.sql').read_text(),prepare=False)
        c.execute(raw,prepare=False)
        c.execute((pg.ROOT/'internal/db/023_a13_preapproved_claim.proposal.sql').read_text(),prepare=False)
        if scenario=='linked':c.execute((pg.ROOT/'internal/db/024_a13_ga4_source_lineage.proposal.sql').read_text(),prepare=False)
        expect('proposal_does_not_adopt_ledger',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),prior)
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
            # The exact worker above already made the durable queue+receipt
            # transition atomically. No queue.finish/record_draft workaround.
            reader=CustomerA13ProjectionReader(factory('a13_customer_reader'),expected_database=pg.DB)
            collector=PrivateA13ProjectionCollector(factory('a13_projection_writer'),expected_database=pg.DB,private_directory=directory)
            expect('actual_reader_ready',reader.ready(),True)
            expect('before_collection_no_customer_visibility',reader.latest(d).status,404)
            expected={'kind':'A13_ANALYSIS_DRAFT','source':'OPENAI_GPT','actionCodes':['draft_attribution_evidence'],'modelConfidence':0.75,'evidenceCount':3,'reviewState':'REVIEW_PENDING','finalStrategy':False}
            def count_projection():
                with admin() as c:return c.execute("SELECT count(*) FROM snapshot_v1.a13_draft_projection").fetchone()[0]
            if scenario=='legacy':
                # Demonstrate old, real pre-024 worker and private collection
                # had a visible draft. No backfill may guess its source.
                expect('legacy_real_projection_before_upgrade',collector.collect(key),True)
                expect('legacy_real_read_before_upgrade',reader.latest(d),Response(200,expected))
                with admin() as c:
                    c.execute((pg.ROOT/'internal/db/024_a13_ga4_source_lineage.proposal.sql').read_text(),prepare=False)
                    expect('legacy_no_guessed_link',c.execute("SELECT count(*) FROM snapshot_v1.a13_ga4_lineage").fetchone(),(0,))
                    expect('legacy_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),prior)
                expect('legacy_reader_now_denied',reader.latest(d),Response(404,{}))
                expect('legacy_recollection_now_denied',collector.collect(key),False)
                expect('legacy_existing_projection_not_destroyed',count_projection(),1)
            else:
                with admin() as c:
                    expect('atomic_link_exact',c.execute("""SELECT tenant_id,subject,job_id,lease_generation,worker_actor,output_sha256,artifact_receipt_id,
                      account,source_receipt_sha256,grant_generation,binding_generation,binding_sha256 FROM snapshot_v1.a13_ga4_lineage""").fetchall(),
                      [(tenant,subject,jobid,1,worker,digest,'draft-'+digest,account,ga4_receipt,1,1,ga4_binding.inventory.fingerprint)])
                # A real in-flight revocation locks the exact grant. Writer
                # waits then sees the committed denial, not a stale observation.
                def wait_lock(future):
                    limit=time.monotonic()+2
                    while time.monotonic()<limit:
                        with admin() as c:
                            if c.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='a13_projection_writer' AND wait_event_type='Lock')").fetchone()[0]:return True
                        if future.done():return False
                        time.sleep(.025)
                    return False
                def revoke_grant(c):
                    bind_ga4(c);return c.execute("""UPDATE snapshot_v1.connector_grant SET active=false
                     WHERE tenant_id=%s AND subject=%s AND account=%s AND generation=1""",(tenant,subject,account)).rowcount
                def restore_grant():
                    # Disposable administrator reset only for independent
                    # cases on the same immutable artifact, not product API.
                    with admin() as c:c.execute("""UPDATE snapshot_v1.connector_grant SET active=true
                     WHERE tenant_id=%s AND subject=%s AND account=%s AND generation=1""",(tenant,subject,account))
                with ThreadPoolExecutor(1) as pool:
                    with db('connector_revoker') as c:
                        expect('actual_grant_revoke_pending',revoke_grant(c),1)
                        pending=pool.submit(collector.collect,key)
                        expect('collector_waits_on_real_revocation',wait_lock(pending),True)
                    expect('collector_denies_committed_revoke',pending.result(timeout=8),False)
                expect('denial_no_projection',count_projection(),0)
                restore_grant()
                with db('ga4_binding_approver') as c:
                    bind_ga4(c);expect('actual_binding_revocation',c.execute("""UPDATE snapshot_v1.ga4_live_binding SET active=false
                       WHERE tenant_id=%s AND subject=%s AND account=%s AND grant_generation=1 AND binding_generation=1""",(tenant,subject,account)).rowcount,1)
                expect('binding_revoke_before_collect_denied',collector.collect(key),False)
                with admin() as c:
                    c.execute("""UPDATE snapshot_v1.ga4_live_binding SET active=true
                     WHERE tenant_id=%s AND subject=%s AND account=%s AND grant_generation=1 AND binding_generation=1""",(tenant,subject,account))
                def replacement_grant():
                    with db('connector_seed') as c:
                        bind_ga4(c);c.execute("""INSERT INTO snapshot_v1.connector_grant
                         (tenant_id,subject,source,account,scope,generation,expires_at)
                         VALUES(%s,%s,'ga4_firebase',%s,'property:read:sessions',2,floor(extract(epoch FROM clock_timestamp()))+3600)""",(tenant,subject,account))
                replacement_grant()
                expect('replacement_grant_before_collect_denied',collector.collect(key),False)
                expect('replacement_grant_no_projection',count_projection(),0)
                with admin() as c:
                    c.execute("DELETE FROM snapshot_v1.connector_grant WHERE tenant_id=%s AND subject=%s AND account=%s AND generation=2",(tenant,subject,account))
                b2=replace(ga4_binding,inventory=replace(ga4_binding.inventory,generation=2,stream_id='444'))
                def replacement_binding():
                    with db('ga4_binding_approver') as c:
                        bind_ga4(c);c.execute("""INSERT INTO snapshot_v1.ga4_live_binding
                         (tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at)
                         VALUES(%s,%s,%s,1,2,'222','444','Android','UTC',%s,clock_timestamp()+interval '1 hour')""",
                         (tenant,subject,account,b2.inventory.fingerprint))
                replacement_binding()
                expect('replacement_binding_before_collect_denied',collector.collect(key),False)
                expect('replacement_binding_no_projection',count_projection(),0)
                with admin() as c:
                    c.execute("DELETE FROM snapshot_v1.ga4_live_binding WHERE tenant_id=%s AND subject=%s AND account=%s AND grant_generation=1 AND binding_generation=2",(tenant,subject,account))
                expect('exact_link_active_collection',collector.collect(key),True)
                expect('exact_link_active_idempotent',collector.collect(key),True)
                expect('exact_link_customer_read',reader.latest(d),Response(200,expected))
                for token_hash in (foreign,other):
                    expect('actual_other_identity_no_analysis_'+str(len(checks)),reader.latest(token_hash),Response(404,{}))
                verify_a13_browser(factory=factory,database=pg.DB,authority=authority,generations=gen,reader=reader,expected=expected,expect=expect)
                with db('connector_revoker') as c:expect('actual_grant_revoke_after_collection',revoke_grant(c),1)
                expect('customer_read_after_revoke_denied',reader.latest(d),Response(404,{}))
                expect('recollection_after_revoke_denied',collector.collect(key),False)
                restore_grant()
                expect('fixture_reset_only_read_restored',reader.latest(d).status,200)
                replacement_binding()
                expect('customer_read_after_replacement_denied',reader.latest(d),Response(404,{}))
                expect('recollection_after_replacement_denied',collector.collect(key),False)
                expect('projection_remains_immutable_but_hidden',count_projection(),1)
            # Restricted role cannot bypass scope by directly calling helper,
            # selecting/inserting/updating link, or forging GUCs.
            for role,statement in (
               ('a13_customer_reader','SELECT * FROM snapshot_v1.a13_ga4_lineage'),
               ('a13_projection_writer','SELECT * FROM snapshot_v1.a13_ga4_lineage'),
               ('a13_promotion_writer','DELETE FROM snapshot_v1.a13_ga4_lineage'),
               ('a13_customer_reader','SELECT snapshot_v1.a13_source_lineage_current(NULL,NULL,NULL,NULL,NULL,NULL)'),
               ('a13_projection_writer','SELECT snapshot_v1.a13_source_lineage_current(NULL,NULL,NULL,NULL,NULL,NULL)')):
                with db(role) as c:
                    try:c.execute(statement)
                    except Exception as exc:expect('source_lineage_direct_acl_'+str(len(checks)),exc.sqlstate,'42501');c.rollback()
                    else:raise AssertionError('unexpected direct source authority')
            expect('still_one_synthetic_provider',calls,[payload])
            with admin() as c:
                expect('still_one_attempt',c.execute("SELECT count(*) FROM snapshot_v1.role_attempt").fetchone(),(1,))
                expect('still_one_usage_receipt',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt").fetchone(),(1,))
                expect('still_one_queue_job',c.execute("SELECT count(*) FROM snapshot_v1.queue_job").fetchone(),(1,))
        finally:store.close()
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'actual_QueueWorker_tick':True,'production_shaped_synthetic_provider':True,'external_provider_calls':0,'canonical021_adopted':False,'actual_https':scenario=='linked','actual_chromium':scenario=='linked','source_lineage_scenario':scenario,'canonical024_adopted':False,'canonical022_adopted':False,'canonical023_adopted':False}))
if __name__=='__main__':main()
