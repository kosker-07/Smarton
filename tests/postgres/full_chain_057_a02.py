"""Actual A01 reviewed predecessor and A02 source-fenced atomic hold. All fixture only."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from pathlib import Path
from datetime import date,datetime,timezone,timedelta
from hashlib import sha256
from tempfile import TemporaryDirectory
import sys,os,json,time,secrets
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.runtime.a02_a14_review import ReviewSources,verify_content,pass_digest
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
from role_worker_supervisor_055 import start_review
from role_container_supervisor_057 import start_container_worker,isolated_review
from internal.runtime.a01_public_derived import A01PublicProjector,A02PublicEvidenceReader,A01ReviewSourceReader,verify_public_content,exact_review_pass_digest
from dataclasses import replace
from internal.runtime.a01_claim import A01Claim
from internal.runtime.a01_source_plan import A01SourcePlan
from internal.runtime.a02_typed_evidence import AdultAggregate,MarketPriorities,MARKET,AGGREGATE
from internal.runtime.a02_source_plan import A02SourcePlan
from internal.runtime.a02_claim import A02Claim
from internal.runtime.a02_worker import build_a02_source_worker
from internal.runtime.a01_public_evidence import PublicSnapshot,WEB,ADS
from internal.runtime.worker import WorkerScope,QueueWorker,Tick

def h(value):return sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()

def produce_a01_a02(*,schema_setup=None):
    if pg.HOST!='127.0.0.1' or pg.ADMIN_USER!='smarton_ci' or pg.ADMIN_PASSWORD!='shared_role_union_disposable_test_only':
        raise AssertionError('fixture only')
    derived_scenario='success'
    review_scenario='success'
    if derived_scenario not in ('success','revoke_before_reserve','revoke_before_claim','revoke_before_dispatch','revoke_before_reverify','original_source_revoke','revoke_wins_race','generic_hold_conflict','hold_wins_race'):raise AssertionError('scenario')
    scenario='success'
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_057_'+secrets.token_hex(24) for r in CANONICAL})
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
    if schema_setup is None:
        roles=('a01_derived_approver', 'a01_derived_projector', 'a01_derived_reader', 'a01_hold_writer', 'a01_plan_reader', 'a01_promotion_writer', 'a01_review_source_reader', 'a01_source_approver', 'a01_source_importer', 'a01_source_reader', 'a02_aggregate_approver', 'a02_aggregate_importer', 'a02_hold_writer', 'a02_market_approver', 'a02_market_importer', 'a02_plan_reader', 'a02_promotion_writer', 'a02_source_reader', 'a14_aggregate_approver', 'a14_aggregate_reader', 'a14_history_approver', 'a14_history_importer', 'a14_history_reader', 'a14_hold_writer', 'a14_plan_approver', 'a14_plan_reader', 'a14_promotion_writer', 'a14_worker_reader', 'gm_evidence_approver', 'gm_hold_writer', 'gm_input_reader', 'gm_readiness_reader','a02a14_review_reader','gm_promotion_writer')
        pg.ROLES.update({r:'fixture_'+secrets.token_hex(24) for r in roles})
        with admin() as c:
            ledger=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
            for role in roles:
                c.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
                c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
            c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length=0')
            c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length_on_error=0')
            for role in ('a01_derived_projector','a02_aggregate_importer','a02_market_importer','a14_history_importer','gm_promotion_writer'):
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
            for proposal in ('042_a02_review_sources','042_a14_review_sources','042_a02_a14_review_lineage'):
                c.execute((pg.ROOT/('internal/db/'+proposal+'.proposal.sql')).read_text(),prepare=False)
            # Recheck unchanged shared authority after loading independent source review.
            check_pins('after_review_',pins['after'])
            expect('review_only_027_030_035_no_canonical_adoption',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
    else:
        if os.getenv("SMARTON_065_FULL_CHAIN_DISPOSABLE_ONLY")!="yes":raise AssertionError("065 fixture only")
        ledger=schema_setup(admin,expect)
        with admin() as c:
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
            expect("065_exact_fixture_ledger_unchanged_after_acl_checks",c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall(),ledger)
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
    def report(calls,calls2=()):
        print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'actual_QueueWorker_tick':scenario!='revoke_before_reserve','production_shaped_synthetic_provider':True,
          'external_provider_calls':0,'synthetic_provider_callbacks':len(calls)+len(calls2),'a01_synthetic_callbacks':len(calls),'a02_synthetic_callbacks':len(calls2),'scenario':derived_scenario,'canonical041_adopted':False}))
    if scenario=='revoke_before_reserve':
        revoke_source();expect('source_revoke_denies_reserve_precondition',plan.ready(),False)
        with admin() as c:expect('no_hold_no_attempt',c.execute("SELECT count(*) FROM snapshot_v1.reservation WHERE request_key='fixture-hold'").fetchone(),(0,))
        report([]);return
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
    from internal.runtime.a01_atomic_hold import A01AtomicHold
    from internal.runtime.a02_atomic_hold import A02AtomicHold
    with db('production_grant_issuer') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.a01_hold_approval VALUES("+",".join(["%s"]*18)+")",
           (tenant,subject,jobid,worker,1,a.scope_grant_id,a.scope_generation,_digest(job),_digest(a),a.reservation_id,1,period,a.model,h('fixture-config'),vref,a.grant_expires_at,a.reservation_expires_at,a.lease_until))
    expect('existing_a01_bound_hold_preserved',A01AtomicHold(factory('a01_hold_writer'),expected_database=pg.DB).reserve(plan,enabled=True).reason,'reserved')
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
            actual=start_container_worker('A01',scope=scope,plan=plan,store=store,model=a.model,
                credential_ref=vref,configuration_sha256=config,reply=reply,response_id='resp_fixture_a01',expected_payload=payload,calls=calls,expect=expect)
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
            review_sources,evidence_meta,_=start_review('A01','EVIDENCE',expect)
            review_sources_a15,authority_meta,review_queue=start_review('A01','INDEPENDENT',expect)
            projector=A01PublicProjector(factory('a01_derived_projector'),expected_database=pg.DB)
            expect('producer_cannot_review_sources',review_sources.read(key,parent_digest=digest,review_actor=worker),None)
            actual_sources=review_sources.read(key,parent_digest=digest,review_actor=tester_id)
            expect('evidence_worker_reads_two_exact_source_bytes',actual_sources,{r.id:doc.normalized() for r,doc in zip(refs,inputs)})
            independent=verify_public_content(raw,digest,actual_sources)
            expect('project_denies_before_any_review',projector.project(key,raw,independent),None)
            target_job=ArtifactJob(subject,jobid,1)
            a15=ArtifactActor(tenant,reviewer_id,'A15',True);tester=ArtifactActor(tenant,tester_id,'EVIDENCE',True)
            target=authority_meta.read(a15,target_job,'draft-'+digest,review_target=True)
            expect('a15_actual_immutable_review_target',(target.digest,target.producer_id,target.provenance),(digest,worker,'IMMUTABLE_ARTIFACT'))
            if derived_scenario=='legacy_accept':
                expect('legacy_queue_accept_without_pass',review_queue.accept(tenant,subject,jobid,reviewer_id,digest),True)
                expect('legacy_accepted_without_proof_denied_projection',projector.project(key,raw,independent),None)
                report(calls);return
            expect('actual_independent_content_test_receipt',isolated_review('A01','evidence',key=key,actor=tester_id,parent=digest,raw=raw,proof_sha=independent.proof_sha256,expect=expect,target=target),'registered')
            proof=authority_meta.read(a15,target_job,'test-'+independent.proof_sha256)
            expect('a15_reads_exact_test_proof',(proof.digest,proof.target_sha256),(independent.proof_sha256,digest))
            a15_sources=review_sources_a15.read(key,parent_digest=digest,review_actor=reviewer_id)
            a15_check=verify_public_content(raw,digest,a15_sources)
            expect('independent_a15_recheck_same_content',a15_check,independent)
            verdict_sha=exact_review_pass_digest(a15_check,reviewer_id)
            expect('actual_separate_a15_content_pass',isolated_review('A01','review',key=key,actor=reviewer_id,parent=digest,raw=raw,proof_sha=independent.proof_sha256,expect=expect,verdict=verdict_sha),'registered')
            expect('actual_pass_before_queue_accept_denies_projection',projector.project(key,raw,independent),None)
            expect('actual_queue_accept_after_independent_pass',isolated_review('A01','accept',key=key,actor=reviewer_id,parent=digest,raw=raw,proof_sha=independent.proof_sha256,expect=expect,verdict=verdict_sha),True)
            derived=projector.project(key,raw,independent)
            expect('distinct_derived_identity',derived is not None and derived[0]!='draft-'+digest and derived[1]!=digest,True)
            expect('idempotent_derived_projection',projector.project(key,raw,independent),derived)
            with admin() as c:
                payload_row=c.execute("SELECT source_artifact_sha256,review_sha256,proof_sha256,content FROM snapshot_v1.a01_public_derived").fetchone()
                expect('exact_original_parent_and_independent_review_hashes',payload_row[:3],(digest,verdict_sha,independent.proof_sha256))
                derived_doc=json.loads(payload_row[3]);expect('distinct_derived_kind',derived_doc['kind'],'A01_public_competitor_profile')
                expect('projection_never_copies_model_narrative',all(set(x)=={'kind','sourceReceiptId','sourceSha256','sourceUrl','capturedAtUtcEpoch','observation','channel'} for x in derived_doc['sourceObservations']),True)
                expect('exact_derived_digest',h(payload_row[3]),derived[1])
            # Real A02 production-shaped worker, using approved predecessor
            # handoff + the two independently approved 033 inputs. All source
            # data and both provider callbacks are synthetic fixture-only.
            a02job='fixture-a02-consuming-job';a02scope='fixture-a02-source-scope'
            target_key=ExecutionKey(tenant,subject,a02job,a02worker,1)
            expect('a02_predecessor_queue_admitted',queue.submit(ctx,a02job,predecessor=jobid),Submission.COMMITTED)
            now=int(time.time());week=345600+(now-345600)//604800*604800-604800
            agg=AdultAggregate(week,100,'learning_support',30,False)
            pri=MarketPriorities(now-60,'TR','EU','adult_awareness','organic_search','high')
            typed=(ArtifactInput('a02-'+'1'*32,tenant,MARKET,pri.digest,'OWNER_POLICY',None,True),
                   ArtifactInput('a02-'+'2'*32,tenant,AGGREGATE,agg.digest,'AUTHORIZED_AGGREGATE',None,True))
            derived_ref=ArtifactInput(derived[0],tenant,'A01_public_competitor_profile',derived[1],'AGENT_ARTIFACT','A01',True,producer_id=worker)
            refs2=(*typed,derived_ref);role_plan=RoleJob(tenant,refs2,(),a02worker);role_plan_sha=_digest(role_plan)
            plan2=A02SourcePlan(key=target_key,job=role_plan,scope_id=a02scope,scope_generation=1,
              planned_connections=factory('a02_plan_reader'),typed_connections=factory('a02_source_reader'),derived_connections=factory('a01_derived_reader'),expected_database=pg.DB)
            expect('a02_partial_preclaim_denied',plan2.ready(),False)
            expect('a02_partial_planned_disclosure_denied',plan2.planned_set(target_key),None)
            with db('a02_market_approver') as c:
                expect('a02_exact_market_approval',c.execute('SELECT snapshot_v1.a02_approve_source(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                   (tenant,subject,typed[0].id,a02job,a02worker,1,a02scope,1,role_plan_sha,MARKET,pri.digest,int(time.time())+600,True)).fetchone(),(True,))
            with db('a02_market_importer') as c:
                expect('a02_exact_market_import',c.execute('SELECT snapshot_v1.a02_import_market(%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                  (tenant,subject,typed[0].id,pri.effective_at_utc_epoch,pri.primary_market,pri.secondary_market,pri.objective,pri.channel,pri.priority)).fetchone(),(True,))
            expect('a02_one_source_plan_denied',plan2.ready(),False)
            with db('a02_aggregate_approver') as c:
                expect('a02_exact_aggregate_approval',c.execute('SELECT snapshot_v1.a02_approve_source(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                   (tenant,subject,typed[1].id,a02job,a02worker,1,a02scope,1,role_plan_sha,AGGREGATE,agg.digest,int(time.time())+600,True)).fetchone(),(True,))
            with db('a02_aggregate_importer') as c:
                expect('a02_exact_aggregate_import',c.execute('SELECT snapshot_v1.a02_import_aggregate(%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                  (tenant,subject,typed[1].id,agg.period_start_utc_epoch,agg.adult_sample_count,agg.need_category,agg.need_count,agg.suppressed,True)).fetchone(),(True,))
            expect('a02_two_sources_no_derived_consent_denied',plan2.ready(),False)
            with db('a01_derived_approver') as c:
                expect('a02_exact_derived_consent',c.execute('SELECT snapshot_v1.a01_approve_derived(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                    (tenant,subject,derived[0],a02job,a02worker,1,a02scope,1,role_plan_sha,derived[1],int(time.time())+300,True)).fetchone(),(True,))
            expect('a02_all_three_exact_preclaim',plan2.ready(),True)
            planned=plan2.planned_set(target_key)
            expect('a02_all_exact_planned_bytes',{k:v.content for k,v in planned.items()},
                   {typed[0].id:pri.normalized(),typed[1].id:agg.normalized(),derived_ref.id:payload_row[3]})
            expect('a02_planned_unleased_running_denied',plan2.current(target_key,typed[0].id),None)
            expect('a02_wrong_job_no_planned_material',plan2.planned_set(replace(target_key,job_id='wrong')),None)
            def revoke_a02_source(which):
                if which=='aggregate':
                    with db('a02_aggregate_approver') as c:
                        expect('a02_aggregate_revoked',c.execute('SELECT snapshot_v1.a02_revoke_source(%s,%s,%s)',(tenant,subject,typed[1].id)).fetchone(),(True,))
                elif which=='market':
                    with db('a02_market_approver') as c:
                        expect('a02_market_revoked',c.execute('SELECT snapshot_v1.a02_revoke_source(%s,%s,%s)',(tenant,subject,typed[0].id)).fetchone(),(True,))
                elif which=='derived':
                    with db('a01_derived_approver') as c:
                        expect('a02_derived_consent_revoked',c.execute('SELECT snapshot_v1.a01_revoke_derived(%s,%s,%s,%s,%s)',(tenant,subject,derived[0],a02job,1)).fetchone(),(True,))
                elif which=='original':
                    revoke_source()
                else:raise AssertionError('scenario')
            with admin() as c:
                ddl,lease=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM clock_timestamp()))::bigint+45 FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,a02job)).fetchone()
            now=int(time.time())
            a2=Authority(target_key,'A02','marketing-customer-research','w10-v1','afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0','d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c',REVIEWED_MANIFEST,role_plan,'role-artifact-v2',a02scope,1,
              'fixture-a02-hold',1,'operating','USD',10000,'gpt-approved-test','gpt-primary','openai','fixture-a02-idem',ddl,lease,now+50,now+50,
              1000,1000,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
            vals2=dict(vals,job_id=a02job,worker_actor=a02worker,role=a2.role,skill=a2.skill,skill_sha256=a2.skill_sha256,envelope_sha256=a2.envelope_sha256,
                role_job_sha256=role_plan_sha,authority_sha256=_digest(a2),scope_grant_id=a02scope,reservation_id=a2.reservation_id,idempotency_key=a2.idempotency_key,
                deadline=ddl,lease_until=lease,grant_expires_at=a2.grant_expires_at,reservation_expires_at=a2.reservation_expires_at)
            config2=h('fixture-a02-config')
            hold=A02AtomicHold(factory('a02_hold_writer'),expected_database=pg.DB)
            with db('production_grant_issuer') as c:
                pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.a02_hold_approval VALUES("+",".join(["%s"]*18)+")",
                    (tenant,subject,a02job,a02worker,1,a02scope,1,role_plan_sha,_digest(a2),a2.reservation_id,1,period,a2.model,config2,vref,a2.grant_expires_at,a2.reservation_expires_at,a2.lease_until))
            def reserve2(_=None):
                result=hold.reserve(plan2,enabled=True);return result.reason,result.state
            expect('disabled_a02_hold_denied',hold.reserve(plan2,enabled=False).reason,'stopped')
            with db('a02_hold_writer') as c:
                expect('a02_wrapper_only_no_generic_budget',c.execute("SELECT NOT has_function_privilege(current_user,'snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint)','EXECUTE'),NOT has_table_privilege(current_user,'snapshot_v1.budget','UPDATE'),NOT has_table_privilege(current_user,'snapshot_v1.a02_hold_approval','SELECT')").fetchone(),(True,True,True))
            if derived_scenario=='revoke_before_reserve':
                revoke_a02_source('aggregate')
                expect('a02_revoked_plan_denied',plan2.ready(),False)
                expect('a02_revoked_atomic_hold_denied',reserve2(),('stopped',None))
                with admin() as c:expect('a02_no_hold_no_binding',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key='fixture-a02-hold'),(SELECT count(*) FROM snapshot_v1.a02_hold_binding)").fetchone(),(0,0))
                report(calls,[]);return
            if derived_scenario=='revoke_wins_race':
                with ThreadPoolExecutor(max_workers=1) as pool:
                    started=Event()
                    with db('a02_aggregate_approver') as c:
                        expect('a02_uncommitted_aggregate_revoke',c.execute('SELECT snapshot_v1.a02_revoke_source(%s,%s,%s)',(tenant,subject,typed[1].id)).fetchone(),(True,))
                        def waiting():
                            started.set();return reserve2()
                        future=pool.submit(waiting)
                        expect('a02_race_started',started.wait(2),True)
                        time.sleep(.2);expect('a02_source_lock_blocks_hold',future.done(),False)
                    expect('a02_revoke_wins_no_hold',future.result(timeout=5),('stopped',None))
                with admin() as c:expect('a02_race_no_hold_no_binding',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key='fixture-a02-hold'),(SELECT count(*) FROM snapshot_v1.a02_hold_binding)").fetchone(),(0,0))
                report(calls,[]);return
            if derived_scenario=='generic_hold_conflict':
                expect('a02_unrelated_generic_hold',budget.reserve(ctx,Request('fixture-a02-hold','operating',period,'USD',1),enabled=True).reason,'reserved')
                expect('a02_generic_hold_not_adoptable',reserve2(),('conflict',None))
                with db('production_grant_issuer') as c:
                    pg.bind(c,tenant)
                    try:c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(vals2[k] for k in _COLUMNS))
                    except Exception as exc:expect('a02_unbound_grant_rejected',exc.sqlstate,'42501');c.rollback()
                    else:raise AssertionError('generic hold bypass')
                report(calls,[]);return
            if derived_scenario=='hold_wins_race':
                with ThreadPoolExecutor(max_workers=1) as pool:
                    started=Event()
                    with db('a02_hold_writer') as c:
                        expect('a02_uncommitted_atomic_hold',c.execute('SELECT * FROM snapshot_v1.reserve_a02_operating(%s,%s,%s,%s,%s,%s,%s,%s)',plan2._args()).fetchone(),('reserved','HELD'))
                        def revoke_after():
                            started.set()
                            with db('a02_aggregate_approver') as r:
                                return r.execute('SELECT snapshot_v1.a02_revoke_source(%s,%s,%s)',(tenant,subject,typed[1].id)).fetchone()
                        future=pool.submit(revoke_after)
                        expect('a02_revoke_thread_started',started.wait(2),True)
                        time.sleep(.2);expect('a02_hold_lock_blocks_revoke',future.done(),False)
                    expect('a02_revoke_after_hold_commit',future.result(timeout=5),(True,))
                expect('a02_hold_winner_later_plan_denied',plan2.ready(),False)
                expect('a02_hold_winner_no_replay_after_revoke',reserve2(),('stopped',None))
                with admin() as c:expect('a02_authorized_hold_retained_no_dispatch',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key='fixture-a02-hold'),(SELECT count(*) FROM snapshot_v1.a02_hold_binding),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)",(a02job,)).fetchone(),(1,1,0))
                report(calls,[]);return
            with ThreadPoolExecutor(max_workers=2) as pool:
                expect('a02_concurrent_hold_exact_once',sorted(pool.map(reserve2,range(2))),[('replay','HELD'),('reserved','HELD')])
            with admin() as c:expect('a02_one_hold_one_binding',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key='fixture-a02-hold'),(SELECT count(*) FROM snapshot_v1.a02_hold_binding)").fetchone(),(1,1))
            with db('production_grant_issuer') as c:
                pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(vals2[k] for k in _COLUMNS))
            repo2=RoleAttemptRepository(factory('role_attempt_runtime'),target_key,lambda _:role_plan,expected_database=pg.DB,production_mode=True)
            _,request2=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a2.model})},
                  current=lambda _:None,evidence=plan2.planned,claim=repo2.claim,finish=repo2.finish,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True)._prepare(target_key,a2)
            payload2=h(_payload(request2));config2=h('fixture-a02-config')
            with db('production_provider_approver') as c:
                pg.bind(c,tenant);c.execute("""INSERT INTO snapshot_v1.production_provider_approval
                   (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
                   VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,clock_timestamp()+interval '45 seconds')""",
                   (tenant,subject,a02job,1,_digest(a2),a2.model,request2.request_sha256,payload2,config2,vref))
            expect('a02_preclaim_attempt_denied',repo2.current(target_key),None)
            scope2=WorkerScope(tenant,subject,a02worker)
            def claim2(**kw):
                opts=dict(scope=scope2,job_key=a02job,scope_grant_id=a02scope,credential_ref=vref,configuration_sha256=config2,expected_database=pg.DB);opts.update(kw)
                return A02Claim(factory('role_attempt_runtime'),**opts)
            claim=claim2()
            expect('a02_restricted_claim_ready',claim.ready(),True)
            expect('a02_wrong_scope_claim_denied',claim2(scope_grant_id='wrong').claim(),None)
            expect('a02_wrong_config_claim_denied',claim2(configuration_sha256=h('wrong')).claim(),None)
            expect('a02_wrong_key_claim_denied',claim2(credential_ref='ref-wrong').claim(),None)
            calls2=[]
            reply2={'result_schema_version':2,'status':'DRAFT','evidence_ids':[r.id for r in refs2],
               'proposed_actions':[{'action':'draft_market_opportunity','artifact_hash':None}],'artifact_hashes':[],'confidence':0.75,'blockers':[],'next_task_proposals':[],
               'artifact':{'kind':'A02_market_matrix','items':[
                {'classification':'aggregate_adult_need','title':{'tr':'Eğitim ihtiyacı','en':'Learning support need'},'interpretation':{'tr':'Sadece yetişkin örnekleminde ölçülen ihtiyaç.','en':'Need measured within an adult-only sample.'},'evidence_ids':[typed[1].id]},
                {'classification':'market_opportunity','title':{'tr':'Organik pazar araştırması','en':'Organic market research'},'interpretation':{'tr':'Onaylanmış pazar önceliği ile kamusal gözlemleri karşılaştır.','en':'Compare the approved market priority with public observations.'},'evidence_ids':[typed[0].id,derived_ref.id]}],
                'limitations':[{'tr':'Sentetik örnek, yayın veya harcama izni değildir.','en':'Synthetic fixture, not publishing or spending consent.'}]}}
            def send2(body,credential,timeout):
                expect('a02_fixture_key_only',credential,'sk-synthetic-never-sent-a01');calls2.append(h(body))
                return json.dumps({'id':'resp_fixture_a02','status':'completed','model':a2.model,'output':[{'type':'message','role':'assistant','status':'completed','content':[{'type':'output_text','text':json.dumps(reply2)}]}],'usage':{'input_tokens':10,'output_tokens':5}}).encode()
            def consume2(request,payload_sha):
                if derived_scenario=='revoke_before_dispatch':revoke_a02_source('market')
                return repo2.consume_dispatch(request,payload_sha)
            def reverify2(request,payload_sha):
                if derived_scenario=='revoke_before_reverify':revoke_a02_source('derived')
                if derived_scenario=='original_source_revoke':revoke_a02_source('original')
                return repo2.reverify_dispatch(request,payload_sha)
            transport2=OpenAIResponsesTransport(consume_permit=consume2,reverify_permit=reverify2,token_count=lambda *_:100,
               resolve_credential=TenantKeyResolver(repo2,vcipher,target_key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True),
               verify_usage=ProductionUsageReviewer(factory('production_usage_reviewer'),target_key,lambda e:Usage(e.input_tokens,e.output_tokens,12),expected_database=pg.DB),
               allowed_models=frozenset({a2.model}),enabled=True,send_once=send2)
            actual2=start_container_worker('A02',scope=scope2,plan=plan2,store=store,model=a2.model,
                credential_ref=vref,configuration_sha256=config2,reply=reply2,response_id='resp_fixture_a02',expected_payload=payload2,calls=calls2,expect=expect)
            expect('a02_actual_worker_ready',actual2._ready(),True)
            if derived_scenario=='revoke_before_claim':
                revoke_a02_source('aggregate')
                expect('a02_revoked_claim_denied',claim.claim(),None)
                expect('a02_revoked_worker_hold',actual2.tick(),Tick.HOLD)
                expect('a02_no_provider_after_revoke',calls2,[])
                with admin() as c:expect('a02_unchanged_planned',c.execute("SELECT state,generation,lease_until FROM snapshot_v1.queue_job WHERE request_key=%s",(a02job,)).fetchone(),('PLANNED',0,None))
                report(calls,calls2);return
            result=actual2.tick()
            if derived_scenario!='success':
                expect('a02_revoked_dispatch_not_promoted',result in (Tick.NOT_PROMOTED,Tick.HOLD),True)
                expect('a02_no_provider_after_revocation',calls2,[])
                with admin() as c:
                    expect('a02_no_artifact_after_revocation',c.execute("SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE job_key=%s",(a02job,)).fetchone(),(0,))
                    expect('a02_no_usage_after_revocation',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s",(a02job,)).fetchone(),(0,))
                    expect('a02_permit_at_most_once',c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s",(a02job,)).fetchone(),(0 if derived_scenario=='revoke_before_dispatch' else 1,))
                report(calls,calls2);return
            # On unexpected positive failure, diagnostic has only fixture state
            # enums, counts and booleans; never raw output, request or key.
            if result is not Tick.REVIEW_PENDING:
                with admin() as c:
                    queue_state=c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,a02job)).fetchone()
                    attempts=c.execute("SELECT state,output_sha256 IS NOT NULL,raw_reply_sha256 IS NOT NULL FROM snapshot_v1.role_attempt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,a02job)).fetchall()
                    audit=c.execute("SELECT stage,state,count(*) FROM snapshot_v1.role_attempt_audit WHERE tenant_id=%s AND subject=%s AND job_id=%s GROUP BY stage,state ORDER BY stage,state",(tenant,subject,a02job)).fetchall()
                    dispatch_count=c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,a02job)).fetchone()[0]
                    usage_count=c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,a02job)).fetchone()[0]
                print(json.dumps({'a02_fixture_diagnostic':True,'tick':getattr(result,'name','UNKNOWN'),'callbacks':len(calls2),'queue_state':queue_state,
                    'attempt_states':attempts,'audit_states':audit,'dispatch_count':dispatch_count,'usage_count':usage_count}),file=sys.stderr,flush=True)
            expect('a02_actual_worker_review_pending',result,Tick.REVIEW_PENDING)
            expect('a02_exact_single_fixture_callback',calls2,[payload2])
            with admin() as c:
                row=c.execute("SELECT state,generation,producer,draft_sha256,lease_owner,lease_until FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,a02job)).fetchone()
                expect('a02_durable_queue_review',row[:3],('REVIEW_PENDING',1,a02worker))
                expect('a02_released_lease',row[4:],(None,None));digest2=row[3]
                expect('a02_durable_content_exact',store.contains(target_key,digest2),True)
                expect('a02_exact_artifact_receipt',c.execute("SELECT receipt_id,digest,actor_role,provenance,kind FROM snapshot_v1.artifact_receipt WHERE tenant_id=%s AND job_subject=%s AND job_key=%s",(tenant,subject,a02job)).fetchall(),[('draft-'+digest2,digest2,'A02','AGENT_ARTIFACT','A02_market_matrix')])
                expect('a02_exact_queue_events',c.execute("SELECT state FROM snapshot_v1.queue_event WHERE tenant_id=%s AND subject=%s AND request_key=%s ORDER BY revision",(tenant,subject,a02job)).fetchall(),[('PLANNED',),('RUNNING',),('REVIEW_PENDING',)])
                expect('a02_exact_three_source_lineage',c.execute("SELECT source_receipt_id,source_sha256,source_kind FROM snapshot_v1.a02_output_source WHERE job_id=%s ORDER BY source_receipt_id",(a02job,)).fetchall(),sorted((r.id,r.digest,r.kind) for r in refs2))
                expect('a02_single_real_usage_receipt',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s",(a02job,)).fetchone(),(1,))
            raw2=next(f.read_bytes() for f in Path(directory).glob('*.json') if h(f.read_bytes())==digest2);doc2=json.loads(raw2)
            expect('a02_bilingual_real_artifact_content',[(x['classification'],set(x['title']),set(x['interpretation'])) for x in doc2['artifact']['items']],
                  [('aggregate_adult_need',{'tr','en'},{'tr','en'}),('market_opportunity',{'tr','en'},{'tr','en'})])
            expect('a02_no_action_permission',doc2['execution_authorized'],False)
            expect('a02_independent_review_still_required',doc2['artifact_state'],'DRAFT_REVIEW_REQUIRED')
            expect('a02_no_repeat_after_terminal',actual2.tick(),Tick.HOLD)
            expect('a02_still_one_callback',calls2,[payload2])
            review_reader,evidence_meta,_=start_review('A02','EVIDENCE',expect)
            review_reader_a15,authority_meta,review_queue=start_review('A02','INDEPENDENT',expect)
            expect('review_source_producer_denied',review_reader.sources(target_key,'A02_market_matrix',digest2,a02worker),[])
            rows=review_reader.sources(target_key,'A02_market_matrix',digest2,tester_id)
            expect('actual_a02_independent_three_sources',sorted((x[1],x[2],x[0]) for x in rows),sorted((r.id,r.digest,r.kind) for r in refs2))
            check=verify_content(raw2,digest2,'A02_market_matrix',rows)
            expect('draft_not_accepted_before_review',review_reader.accepted(target_key,'A02_market_matrix',digest2),False)
            reviewer2=ArtifactActor(tenant,reviewer_id,'A15',True);tester2=ArtifactActor(tenant,tester_id,'EVIDENCE',True)
            review_job=ArtifactJob(subject,a02job,1)
            target2=authority_meta.read(reviewer2,review_job,'draft-'+digest2,review_target=True)
            expect('actual_a02_immutable_review_target',target2.digest,digest2)
            if review_scenario=='legacy_accept':
                expect('legacy_accept_without_proof',review_queue.accept(tenant,subject,a02job,reviewer_id,digest2),True)
                expect('legacy_accepted_still_denied',review_reader.accepted(target_key,'A02_market_matrix',digest2),False)
                report(calls,calls2);return
            expect('real_exact_a02_test',isolated_review('A02','evidence',key=target_key,actor=tester_id,parent=digest2,raw=raw2,proof_sha=check.proof_sha,expect=expect,target=target2),'registered')
            proof2=authority_meta.read(reviewer2,review_job,'test-'+check.proof_sha)
            reviewer_rows=review_reader_a15.sources(target_key,'A02_market_matrix',digest2,reviewer_id)
            expect('independent_a15_exact_a02_recheck',verify_content(raw2,digest2,'A02_market_matrix',reviewer_rows),check)
            verdict2=pass_digest(check,reviewer_id)
            expect('actual_a15_a02_pass',isolated_review('A02','review',key=target_key,actor=reviewer_id,parent=digest2,raw=raw2,proof_sha=check.proof_sha,expect=expect,verdict=verdict2),'registered')
            expect('pass_without_accept_denied',review_reader.accepted(target_key,'A02_market_matrix',digest2),False)
            expect('a02_actual_independent_accept',isolated_review('A02','accept',key=target_key,actor=reviewer_id,parent=digest2,raw=raw2,proof_sha=check.proof_sha,expect=expect,verdict=verdict2),True)
            expect('accepted_a02_current_sources',review_reader.accepted(target_key,'A02_market_matrix',digest2),True)
            with admin() as c:expect('a02_exact_three_lineage_retained',c.execute("SELECT count(*) FROM snapshot_v1.a02_output_source WHERE job_id=%s",(a02job,)).fetchone(),(3,))
            return dict(db=db,factory=factory,admin=admin,expect=expect,checks=checks,tenant=tenant,subject=subject,
                d=d,foreign=foreign,other=other,ctx=ctx,queue=queue,budget=budget,period=period,vcipher=vcipher,vref=vref,vals=vals,ledger=ledger,release065=schema_setup is not None,
                accepted={'A01_competitor_profile':(jobid,1,'draft-'+digest,digest),
                          'A02_market_matrix':(a02job,1,'draft-'+digest2,digest2)},
                raw={'A01_competitor_profile':raw,'A02_market_matrix':raw2},
                callbacks=len(calls)+len(calls2), revoke_a02=lambda:revoke_a02_source('derived'))
        finally:store.close()
