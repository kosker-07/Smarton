"""Strict disposable PG16 production-shaped synthetic A13 projection test.

Proposal SQL intentionally applied only to fixture; no canonical migration
ledger change, no production provider, real customer data or credentials.
"""
from pathlib import Path
from datetime import date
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
from internal.runtime.worker_authority import _reviewed,PrivateDraftStore
from internal.runtime.a13_draft_projection import SKILL,SKILL_SHA,ENVELOPE_SHA
from internal.runtime.a13_projection_repository import PrivateA13ProjectionCollector,CustomerA13ProjectionReader
from internal.recovery.quarantine import RecoveryQuarantine
from a13_customer_browser import verify_a13_browser

def h(value):return sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()

def main():
    if pg.HOST!='127.0.0.1' or pg.ADMIN_USER!='smarton_ci' or pg.ADMIN_PASSWORD!='a13_projection_disposable_test_only':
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
    # Explicit test-only schema proposal. Not canonical 021 migration activation.
    from psycopg import sql
    roles=('a13_projection_writer','a13_customer_reader')
    for role in roles:pg.ROLES[role]='fixture_'+secrets.token_hex(24)
    with admin() as c:
        prior=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute("ALTER ROLE a13_projection_writer SET log_parameter_max_length=0")
        c.execute("ALTER ROLE a13_projection_writer SET log_parameter_max_length_on_error=0")
    raw=(pg.ROOT/'internal/db/021_a13_draft_projection.proposal.sql').read_text()
    assert raw.count('\nBEGIN;\n')==1 and raw.endswith('COMMIT;\n')
    with admin() as c:
        c.execute(raw.replace('\nBEGIN;\n','\n',1).removesuffix('COMMIT;\n'),prepare=False)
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
    expect('queue_admission',queue.submit(ctx,jobid),Submission.COMMITTED)
    lease=queue.claim(tenant,subject,jobid,worker,seconds=60);assert lease is not None
    key=ExecutionKey(tenant,subject,jobid,worker,lease.generation)
    expect('synthetic_operating_hold',budget.reserve(ctx,Request('fixture-hold','operating',period,'USD',1),enabled=True).reason,'reserved')
    with admin() as c:
        deadline,lease_until=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM lease_until))::bigint FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,jobid)).fetchone()
    evidence={}
    refs=[]
    for i,(kind,prov) in enumerate((('authorized_aggregate_marketing_results','AUTHORIZED_AGGREGATE'),('metric_definitions','VERIFIED_JOB_INPUT'),('matching_currency_period','VERIFIED_JOB_INPUT')),1):
        ident='fixture-a13-input-'+str(i);content=kind.encode();evidence[ident]=content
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
        opts=dict(expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=repo.current,evidence=ev,
                  claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit)
        opts.update(kwargs);return RoleExecutionCoordinator(manifest,content,**opts)
    _,request=coordinator(audit=lambda _:True)._prepare(key,a)
    payload=h(_payload(request));config=h('fixture-config')
    with db('production_provider_approver') as c:
        pg.bind(c,tenant);c.execute("""INSERT INTO snapshot_v1.production_provider_approval
          (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,clock_timestamp()+interval '45 seconds')""",
          (tenant,subject,jobid,key.lease_generation,_digest(a),a.model,request.request_sha256,payload,config,vref))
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
    reader=CustomerA13ProjectionReader(factory('a13_customer_reader'),expected_database=pg.DB)
    expect('actual_restricted_reader_ready',reader.ready(),True)
    expect('no_draft_before_worker',(reader.latest(d).status,reader.latest(d).body),(404,{}))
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
            collector=PrivateA13ProjectionCollector(factory('a13_projection_writer'),expected_database=pg.DB,private_directory=directory)
            expect('digest_without_artifact_and_queue_denied',collector.collect(key),False)
            def no_other_role():raise AssertionError('unexpected artifact role')
            artifacts=ArtifactAuthority(factory('artifact_writer'),no_other_role,no_other_role,no_other_role,expected_database=pg.DB)
            actor=ArtifactActor(tenant,worker,'A13',True);artifact_job=ArtifactJob(subject,jobid,key.lease_generation)
            def record():return artifacts.record_draft(actor,artifact_job,'draft-'+result.output_sha256,'A13_attribution_evidence',result.output_sha256)
            # Reproduce exact production worker ordering blocker: 009 requires
            # queue producer/digest, which 004 cannot set until finish.
            expect('actual_current_worker_receipt_before_finish_denied',record(),'denied')
            expect('artifact_before_queue_finish_denied',collector.collect(key),False)
            # Disposable downstream fixture only. NOT a worker lifecycle fix.
            expect('actual_fixture_queue_finish',queue.finish(tenant,subject,jobid,worker,key.lease_generation,result.output_sha256),True)
            expect('queue_finished_but_no_artifact_denied',collector.collect(key),False)
            expect('actual_fixture_artifact_receipt_after_finish',record(),'registered')
            expect('actual_private_file_projection_collected',collector.collect(key),True)
            expect('actual_projection_idempotent',collector.collect(key),True)
            expected={'kind':'A13_ANALYSIS_DRAFT','source':'OPENAI_GPT','actionCodes':['draft_attribution_evidence'],'modelConfidence':0.75,'evidenceCount':3,'reviewState':'REVIEW_PENDING','finalStrategy':False}
            expect('actual_customer_read',(reader.latest(d).status,reader.latest(d).body),(200,expected))
            verify_a13_browser(factory=factory,database=pg.DB,authority=authority,generations=gen,reader=reader,expected=expected,expect=expect)
            expect('no_cross_tenant_draft',(reader.latest(foreign).status,reader.latest(foreign).body),(404,{}))
            expect('no_cross_subject_draft',(reader.latest(other).status,reader.latest(other).body),(404,{}))
            with db('a13_projection_writer') as c:
                expect('wrong_raw_digest_denied',c.execute("SELECT snapshot_v1.publish_a13_projection(%s,%s,%s,%s,%s,%s)",(tenant,subject,jobid,worker,key.lease_generation,b'{}')).fetchone(),(False,))
            for role,query,args in (
              ('a13_customer_reader','SELECT * FROM snapshot_v1.a13_draft_projection',()),
              ('a13_customer_reader','SELECT * FROM snapshot_v1.role_attempt',()),
              ('a13_customer_reader','SELECT * FROM snapshot_v1.a13_projection_binding(%s,%s,%s,%s,%s)',(tenant,subject,jobid,worker,key.lease_generation)),
              ('a13_projection_writer','SELECT * FROM snapshot_v1.a13_draft_projection',()),
              ('a13_projection_writer','UPDATE snapshot_v1.a13_draft_projection SET model_confidence=1',())):
                with db(role) as c:
                    try:c.execute(query,args)
                    except Exception as exc:expect('direct_acl_'+str(len(checks)),exc.sqlstate,'42501');c.rollback()
                    else:raise AssertionError('unexpected privilege')
            with admin() as c:
                expect('only_one_projected_row',c.execute("SELECT count(*) FROM snapshot_v1.a13_draft_projection").fetchone(),(1,))
                expect('no_raw_storage_columns',c.execute("SELECT count(*) FROM information_schema.columns WHERE table_schema='snapshot_v1' AND table_name='a13_draft_projection' AND column_name IN ('raw','raw_reply','output_bytes','payload','evidence_ids')").fetchone(),(0,))
            expect('newer_job_admission',queue.submit(ctx,'fixture-newer'),Submission.COMMITTED)
            expect('no_previous_draft_fallback',reader.latest(d).status,404)
            expect('revoked_session',authority.revoke_digest(d),True)
            expect('revoked_session_denied',reader.latest(d).status,401)
            expect('quarantine',RecoveryQuarantine(factory('recovery_operator'),expected_database=pg.DB).quarantine(),True)
            expect('recovery_denies_reader',reader.latest(foreign).status,401)
        finally:store.close()
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'actual_private_file':True,'production_shaped_synthetic_provider':True,'external_provider_calls':0,'canonical021_adopted':False,'actual_https':True,'actual_chromium':True}))
if __name__=='__main__':main()
