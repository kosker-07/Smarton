"""Strict disposable PG16 production-shaped synthetic A13 atomic promotion test.

Proposal SQL intentionally applied only to fixture; no canonical migration
ledger change, no production provider, real customer data or credentials.
"""
from pathlib import Path
from datetime import date,datetime,timezone,timedelta
from hashlib import sha256
from tempfile import TemporaryDirectory
import sys,os,json,time,secrets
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
from internal.runtime.worker import WorkerScope
from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,GA4StrategyReader,_request
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.postgres import PostgresReadBroker

def h(value):return sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()

def main():
    if pg.HOST!='127.0.0.1' or pg.ADMIN_USER!='smarton_ci' or pg.ADMIN_PASSWORD!='a13_promotion_disposable_test_only':
        raise AssertionError('fixture only')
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
    # Explicit test-only schema proposal. Neither 021 nor 022 canonical activation.
    from psycopg import sql
    roles=('a13_promotion_writer',)
    for role in roles:pg.ROLES[role]='fixture_'+secrets.token_hex(24)
    with admin() as c:
        prior=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
    raw=(pg.ROOT/'internal/db/022_a13_atomic_promotion.proposal.sql').read_text()
    with admin() as c:
        c.execute(raw,prepare=False)
        c.execute((pg.ROOT/'internal/db/023_a13_preapproved_claim.proposal.sql').read_text(),prepare=False)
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
    lease=adapter.claim()
    expect('actual_preapproved_lease_generation',lease.generation if lease else None,1)
    with admin() as c:
        expect('actual_preapproved_pinned_lease',c.execute("SELECT state,generation,floor(extract(epoch FROM lease_until))::bigint,lease_owner FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone(),('RUNNING',1,lease_until,worker))
        expect('one_claim_event',c.execute("SELECT count(*) FROM snapshot_v1.queue_event WHERE tenant_id=%s AND subject=%s AND request_key=%s AND state='RUNNING'",(tenant,subject,jobid)).fetchone(),(1,))
    expect('duplicate_claim_denied',adapter.claim(),None)
    expect('actual_ga4_lease_projection',ga4_current(key),True)
    expect('production_shaped_authority',repo.current(key),a)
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
            result=coordinator(finish=finish,transport=transport).execute(key)
            expect('actual_attempt_pending_review',result.state,State.REVIEW_PENDING)
            expect('synthetic_transport_once',calls,[payload])
            expect('actual_private_draft_present',store.contains(key,result.output_sha256),True)
            def no_other_role():raise AssertionError('unexpected artifact role')
            artifacts=ArtifactAuthority(factory('artifact_writer'),no_other_role,no_other_role,no_other_role,expected_database=pg.DB)
            actor=ArtifactActor(tenant,worker,'A13',True);artifact_job=ArtifactJob(subject,jobid,key.lease_generation)
            expect('original_receipt_before_finish_denied',artifacts.record_draft(actor,artifact_job,'draft-'+result.output_sha256,'A13_attribution_evidence',result.output_sha256),'denied')
            # Inspect transaction-visible queue, event, receipt and audit only as
            # disposable administrator. Business role has no such rights.
            def snapshot():
                with admin() as c:
                    row=c.execute("""SELECT state,revision,generation,producer,draft_sha256,lease_owner,lease_until
                        FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s""",
                        (tenant,subject,jobid)).fetchone()
                    events=c.execute("""SELECT revision,state FROM snapshot_v1.queue_event
                     WHERE tenant_id=%s AND subject=%s AND request_key=%s ORDER BY revision""",(tenant,subject,jobid)).fetchall()
                    receipts=c.execute("""SELECT receipt_id,kind,digest,actor_id,actor_role,provenance FROM snapshot_v1.artifact_receipt
                     WHERE tenant_id=%s AND job_subject=%s AND job_key=%s AND generation=%s ORDER BY receipt_id""",
                     (tenant,subject,jobid,key.lease_generation)).fetchall()
                    audit=c.execute("""SELECT operation,decision,count(*) FROM snapshot_v1.artifact_audit
                     WHERE tenant_id=%s AND job_digest=sha256(convert_to(%s,'UTF8')) GROUP BY operation,decision ORDER BY operation,decision""",
                     (tenant,jobid)).fetchall()
                    return row,events,receipts,audit
            sql_promote="SELECT snapshot_v1.promote_a13_draft(%s,%s,%s,%s,%s,%s,%s,%s)"
            valid=(tenant,subject,jobid,worker,key.lease_generation,result.output_sha256,account,ga4_sha)
            def bind(c,t=tenant,w=worker):
                pg.bind(c,t)
                c.execute("SELECT set_config('smarton.attempt_worker',%s,true)",(w,))
            def promotion(args=valid,*,bound=True,binding_t=tenant,binding_w=worker,rollback=False):
                with db('a13_promotion_writer') as c:
                    if bound:bind(c,binding_t,binding_w)
                    actual=c.execute(sql_promote,args).fetchone()
                    if rollback:c.rollback()
                    return actual
            baseline=snapshot()
            expect('queue_initial_running',baseline[0][0],'RUNNING')
            expect('no_artifact_initial',baseline[2],[])
            for name,args,options in (
                ('wrong_digest',valid[:5]+(h('wrong draft digest'),)+valid[6:],{}),
                ('unknown_generation',valid[:4]+(0,)+valid[5:],{}),
                ('foreign_subject',(tenant,'Other',*valid[2:]),{}),
                ('foreign_tenant',('Çam',*valid[1:]),{'binding_t':'Çam'}),
                ('wrong_worker',(*valid[:3],'unknown-worker',*valid[4:]),{'binding_w':'unknown-worker'}),
                ('wrong_bound_worker',valid,{'binding_w':'different-worker'}),
                ('wrong_ga4_receipt',valid[:7]+(h('wrong source receipt'),),{}),
                ('wrong_ga4_account',valid[:6]+('foreign-account',valid[7]),{}),
                ('unbound',valid,{'bound':False}),
            ):
                expect(name,promotion(args,**options),(False,))
                # Denials must not alter queue/event/receipt. A denial audit, if
                # deliberately implemented, is allowed and remains non-content.
                expect(name+'_no_partial_mutation',snapshot()[:3],baseline[:3])
            # Actual dedicated revoker, restored by fixture-only admin after
            # denial to let the same immutable attempt exercise success.
            with db('production_provider_revoker') as c:
                pg.bind(c,tenant)
                expect('actual_provider_revocation',c.execute("""UPDATE snapshot_v1.production_provider_approval
                 SET active=false WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s""",
                 valid[:3]+(valid[4],)).rowcount,1)
            expect('revoked_provider_denied',promotion(),(False,))
            expect('revoked_no_partial_mutation',snapshot()[:3],baseline[:3])
            with admin() as c:
                c.execute("""UPDATE snapshot_v1.production_provider_approval SET active=true
                 WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s""",valid[:3]+(valid[4],))
            # Real scoped GA4 revocation must deny both the production callback
            # and direct SQL; disposable admin reset solely for the succeeding
            # positive fixture with the same exact immutable observation.
            with db('connector_revoker') as c:
                bind_ga4(c)
                expect('actual_ga4_grant_revoked',c.execute("""UPDATE snapshot_v1.connector_grant SET active=false
                  WHERE tenant_id=%s AND subject=%s AND account=%s AND generation=1""",(tenant,subject,account)).rowcount,1)
            expect('revoked_ga4_callback_denied',ga4_current(key),False)
            expect('revoked_ga4_sql_denied',promotion(),(False,))
            expect('revoked_ga4_no_partial_mutation',snapshot()[:3],baseline[:3])
            with admin() as c:
                c.execute("""UPDATE snapshot_v1.connector_grant SET active=true
                 WHERE tenant_id=%s AND subject=%s AND account=%s AND generation=1""",(tenant,subject,account))
            expect('ga4_fixture_grant_restored',ga4_current(key),True)
            # Administrator-only injection of a conflicting one-draft receipt.
            # This deliberately invalid intermediate fixture is never possible
            # through public/normal artifact roles. The conflict must not leave
            # a queue transition or accepted event behind.
            with admin() as c:
                c.execute("""INSERT INTO snapshot_v1.artifact_receipt
                 (tenant_id,receipt_id,job_subject,job_key,generation,kind,digest,provenance,actor_id,actor_role)
                 VALUES (%s,'fixture-conflicting-draft',%s,%s,%s,'A13_attribution_evidence',%s,'AGENT_ARTIFACT',%s,'A13')""",
                 (tenant,subject,jobid,key.lease_generation,h('conflicting receipt'),worker))
            conflict=snapshot()
            expect('fixture_conflict_exists',len(conflict[2]),1)
            expect('receipt_conflict_denied',promotion(),(False,))
            expect('conflict_no_partial_mutation',snapshot()[:3],conflict[:3])
            with admin() as c:
                c.execute("DELETE FROM snapshot_v1.artifact_receipt WHERE tenant_id=%s AND receipt_id='fixture-conflicting-draft'",(tenant,))
            expect('fixture_conflict_removed',snapshot()[:3],baseline[:3])
            with db('a13_promotion_writer') as c:
                bind(c)
                expect('promotion_reversible_inside_transaction',c.execute(sql_promote,valid).fetchone(),(True,))
                expect('uncommitted_promotion_invisible_to_second_transaction',snapshot()[:3],baseline[:3])
                c.rollback()
            expect('rollback_removes_all_accepted_writes',snapshot()[:3],baseline[:3])
            # Independently prove no direct row ACL and unsupported session roles
            # cannot call the definer even with forged GUCs.
            for role,query,args in (
                ('a13_promotion_writer','SELECT * FROM snapshot_v1.queue_job',()),
                ('a13_promotion_writer',"UPDATE snapshot_v1.queue_job SET state='FAILED'",()),
                ('a13_promotion_writer','SELECT * FROM snapshot_v1.artifact_receipt',()),
                ('a13_promotion_writer','DELETE FROM snapshot_v1.artifact_receipt',()),
                ('a13_promotion_writer','SELECT * FROM snapshot_v1.role_attempt',()),
                ('a13_promotion_writer','SELECT * FROM snapshot_v1.production_usage_receipt',()),
                ('queue_runtime',sql_promote,valid),
                ('artifact_writer',sql_promote,valid),
                ('role_attempt_runtime',sql_promote,valid),
            ):
                with db(role) as c:
                    bind(c)
                    try:c.execute(query,args)
                    except Exception as exc:expect('direct_acl_'+str(len(checks)),exc.sqlstate,'42501');c.rollback()
                    else:raise AssertionError('unexpected privilege')
            adapter=A13Promotion(factory('a13_promotion_writer'),expected_database=pg.DB,
                private_store=store,authority_current=ga4_current,ga4_account=account,ga4_receipt_sha=ga4_sha)
            expect('completed_attempt_no_more_dispatch',repo.current(key),None)
            expect('post_attempt_ga4_still_current',ga4_current(key),True)
            expect('actual_restricted_adapter_ready',adapter.ready(),True)
            expect('wrong_digest_private_file_fence',adapter.promote(key,h('unknown private file')),False)
            expect('actual_atomic_commit_via_adapter',adapter.promote(key,result.output_sha256),True)
            after=snapshot()
            expect('queue_review_pending_exact',after[0],('REVIEW_PENDING',baseline[0][1]+1,key.lease_generation,worker,result.output_sha256,None,None))
            expect('exact_one_new_queue_event',after[1],baseline[1]+[(baseline[0][1]+1,'REVIEW_PENDING')])
            expect('exact_one_receipt',after[2],[('draft-'+result.output_sha256,'A13_attribution_evidence',result.output_sha256,worker,'A13','AGENT_ARTIFACT')])
            expect('exact_one_registered_audit',sum(count for op,decision,count in after[3] if op=='draft' and decision=='registered'),1)
            expect('no_repeated_promotion',promotion(),(False,))
            expect('duplicate_no_partial_mutation',snapshot()[:3],after[:3])
            expect('quarantine',RecoveryQuarantine(factory('recovery_operator'),expected_database=pg.DB).quarantine(),True)
            expect('quarantine_denies_promotion',promotion(),(False,))
            expect('quarantine_no_new_write',snapshot()[:3],after[:3])
        finally:store.close()
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'actual_private_file':True,'production_shaped_synthetic_provider':True,'external_provider_calls':0,'canonical022_adopted':False,'canonical023_adopted':False}))
if __name__=='__main__':main()
