"""Disposable PG16 actual source-intake gate; all data synthetic, no A14 execution."""
import os,sys,time,secrets,json
from pathlib import Path
from datetime import date,datetime,timezone,timedelta
from hashlib import sha256
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'runtime'))
import w07_service_harness as pg
from psycopg import sql,Error
from internal.db.migration_authority import migrate
from internal.runtime.a14_historical_evidence import normalized,checked,linked,HistoricalEvidenceReader,CAMPAIGNS,EXPERIMENTS
from test_a14_historical_evidence import sample
from internal.skills.role_envelope import RoleJob,ArtifactInput
from internal.skills.role_execution import ExecutionKey,REVIEWED_MANIFEST
from internal.skills.role_attempts import _digest,_COLUMNS
from internal.contracts.service import Context,Submission
from internal.queue.postgres import PostgresQueue
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request

def h(x):return sha256(x).hexdigest()
def main():
    scenario=os.getenv('A14_HISTORY_FIXTURE','revocation')
    if scenario not in ('revocation','expiry') or (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','smarton_ci','a14_history_disposable_test_only'):raise AssertionError('fixture only')
    sys.path.insert(0,str(pg.ROOT/'deploy/smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_a14_'+r for r in CANONICAL})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    def factory(role):return lambda:db(role)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def expect(name,got,want):
        if got!=want:raise AssertionError(name)
        checks.append(name)
    with admin() as c:expect('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:expect('canonical018_fixture',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    roles=('a14_history_approver','a14_history_importer','a14_history_reader')
    pg.ROLES.update({r:'fixture_'+secrets.token_hex(24) for r in roles})
    with admin() as c:
        previous=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute('ALTER ROLE a14_history_importer SET log_parameter_max_length=0')
        c.execute('ALTER ROLE a14_history_importer SET log_parameter_max_length_on_error=0')
        c.execute((pg.ROOT/'internal/db/034_a14_historical_evidence.proposal.sql').read_text(),prepare=False)
        expect('proposal_not_canonical_adoption',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),previous)
    tenant='Lale';subject='Okur';worker='fixture-a14';job='fixture-a14-history-job';scope='fixture-a14-history-grant'
    for t in (tenant,'Çam'):
        with db('snapshot_seed') as c:
            pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_A14',true)",(t,worker))
            c.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(t,subject))
    with db('snapshot_seed') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES('Lale','Other','viewer',true)")
    camp,exp=sample(datetime.now(timezone.utc).date())
    cb,eb=normalized(CAMPAIGNS,[camp]),normalized(EXPERIMENTS,[exp])
    expect('fixture_canonical_and_linked',linked(cb,eb),True)
    receipt_c='a14-'+'1'*32;receipt_e='a14-'+'2'*32
    refs=tuple(ArtifactInput(r,tenant,k,h(d),'VERIFIED_JOB_INPUT',None,True) for r,k,d in ((receipt_c,CAMPAIGNS,cb),(receipt_e,EXPERIMENTS,eb)))
    # Exact synthetic SOURCE-ONLY role scope. Deliberately no fabricated
    # A13_validated_aggregates; this is not a dispatch-valid A14 role job.
    role_job=RoleJob(tenant,refs,(),worker);job_sha=_digest(role_job)
    key=ExecutionKey(tenant,subject,job,worker,1)
    def approve(receipt,kind,raw,*,t=tenant,s=subject,j=job,w=worker,g=1,sc=scope,sg=1,js=job_sha,expiry=None,attested=True):
        with db('a14_history_approver') as c:
            return c.execute('SELECT snapshot_v1.a14_approve_history(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                (t,s,receipt,j,w,g,sc,sg,js,kind,h(raw),expiry or int(time.time())+600,attested)).fetchone()[0]
    def imp(receipt,kind,raw,*,t=tenant,s=subject):
        with db('a14_history_importer') as c:return c.execute('SELECT snapshot_v1.a14_import_history(%s,%s,%s,%s,%s)',(t,s,receipt,kind,raw)).fetchone()[0]
    reader=HistoricalEvidenceReader(factory('a14_history_reader'),expected_database=pg.DB)
    def read(receipt,kind,raw,**changes):
        args=dict(receipt_id=receipt,kind=kind,expected_sha=h(raw),scope_id=scope,scope_generation=1,job_sha=job_sha);args.update(changes)
        return reader.read(args.pop('key',key),**args)
    expect('unapproved_import_denied',imp(receipt_c,CAMPAIGNS,cb),False)
    expect('unapproved_reader_denied',read(receipt_c,CAMPAIGNS,cb),None)
    expect('no_attestation_denied',approve(receipt_c,CAMPAIGNS,cb,attested=False),False)
    expect('wrong_role_worker_denied',approve(receipt_c,CAMPAIGNS,cb,w='Other'),False)
    expect('bad_receipt_id_denied',approve('invalid',CAMPAIGNS,cb),False)
    # Exact attested malformed bytes in separate jobs: prove schema checks
    # do not merely rely on the approved hash. Nothing imported.
    def altered(k,row,patch):
        return json.dumps({'schema':1,'kind':k,'audience':'adult_aggregate_only','rows':[{**row,**patch}]},separators=(',',':')).encode()
    malformed=[
      ('wrong_record_id',CAMPAIGNS,altered(CAMPAIGNS,camp,{'recordId':'cmp-x'})),
      ('negative_amount',CAMPAIGNS,altered(CAMPAIGNS,camp,{'spendMinorUnits':-1})),
      ('noninteger_amount',CAMPAIGNS,altered(CAMPAIGNS,camp,{'spendMinorUnits':1.5})),
      ('backwards_period',CAMPAIGNS,altered(CAMPAIGNS,camp,{'periodEndExclusive':camp['periodStart']})),
      ('low_count',CAMPAIGNS,altered(CAMPAIGNS,camp,{'clicks':1})),
      ('low_adult_cohort',CAMPAIGNS,altered(CAMPAIGNS,camp,{'adultCohortSize':19})),
      ('broken_funnel',CAMPAIGNS,altered(CAMPAIGNS,camp,{'clicks':None,'conversions':40})),
      ('child_data',CAMPAIGNS,altered(CAMPAIGNS,camp,{'childAge':7})),
      ('future_observation',CAMPAIGNS,altered(CAMPAIGNS,camp,{'observedAtEpoch':int(time.time())+3600})),
      ('noncanonical',CAMPAIGNS,cb+b' '),
      ('duplicated_key',CAMPAIGNS,cb.replace(b'"version":3',b'"version":3,"version":3')),
      ('duplicate_record',CAMPAIGNS,cb.replace(b'rows":[',b'rows":['+json.dumps(camp,separators=(',',':')).encode()+b',')),
    ]
    for i,(name,k,raw) in enumerate(malformed,100):
        rid='a14-'+format(i,'032x')
        expect('fixture_attest_'+name,approve(rid,k,raw,j='adversarial-'+str(i)),True)
        expect('actual_reject_'+name,imp(rid,k,raw),False)
    # Verify actual exact valid pair. Independent partner must be imported
    # first before the registered experiment verifies its baseline.
    campaign_until=int(time.time())+(30 if scenario=='expiry' else 600)
    expect('approve_campaign_history',approve(receipt_c,CAMPAIGNS,cb,expiry=campaign_until),True)
    expect('approve_experiment_distinct',approve(receipt_e,EXPERIMENTS,eb),True)
    expect('duplicate_approval_denied',approve(receipt_c,CAMPAIGNS,cb),False)
    expect('same_kind_job_alias_denied',approve('a14-'+'3'*32,CAMPAIGNS,cb),False)
    expect('experiment_without_actual_history_denied',imp(receipt_e,EXPERIMENTS,eb),False)
    expect('wrong_exact_hash_denied',imp(receipt_c,CAMPAIGNS,normalized(CAMPAIGNS,[{**camp,'spendMinorUnits':2345}])),False)
    expect('foreign_import_denied',imp(receipt_c,CAMPAIGNS,cb,t='Çam'),False)
    expect('wrong_subject_import_denied',imp(receipt_c,CAMPAIGNS,cb,s='Other'),False)
    expect('wrong_kind_import_denied',imp(receipt_c,EXPERIMENTS,eb),False)
    with admin() as c:c.execute('ALTER ROLE a14_history_importer RESET log_parameter_max_length')
    expect('unsafe_input_logging_denies_import',imp(receipt_c,CAMPAIGNS,cb),False)
    with admin() as c:c.execute('ALTER ROLE a14_history_importer SET log_parameter_max_length=0')
    expect('actual_import_campaign_receipt',imp(receipt_c,CAMPAIGNS,cb),True)
    expect('actual_import_registered_experiment',imp(receipt_e,EXPERIMENTS,eb),True)
    expect('duplicate_import_denied',imp(receipt_c,CAMPAIGNS,cb),False)
    # Additional exact independently approved pairs with mismatching
    # experiment definitions; each is valid-shaped but cannot bind baseline.
    attacks=[('bogus_history_id',{'baselineReceiptId':'cmp-'+'f'*32}),
      ('wrong_history_version',{'baselineReceiptVersion':99}),('wrong_history_sha',{'baselineSourceSHA256':'f'*64}),
      ('nonmatching_window',{'testEndExclusive':str(date.fromisoformat(exp['testEndExclusive'])+timedelta(days=1))}),
      ('wrong_denominator_sample',{'minimumAdultSample':121}),
      ('registered_before_observation',{'registeredAtEpoch':camp['observedAtEpoch']-1})]
    for i,(name,patch) in enumerate(attacks,300):
        cid='a14-'+format(i*2,'032x');eid='a14-'+format(i*2+1,'032x');j='test-pair-'+str(i)
        e2=normalized(EXPERIMENTS,[{**exp,**patch}])
        expect('fixture_approve_history_'+name,approve(cid,CAMPAIGNS,cb,j=j),True)
        expect('fixture_import_history_'+name,imp(cid,CAMPAIGNS,cb),True)
        expect('fixture_approve_definition_'+name,approve(eid,EXPERIMENTS,e2,j=j),True)
        expect('actual_link_reject_'+name,imp(eid,EXPERIMENTS,e2),False)
    expect('reader_prelease_denied',read(receipt_c,CAMPAIGNS,cb),None)
    ctx=Context(tenant,subject,True,True)
    queue=PostgresQueue(factory('queue_runtime'),factory('queue_reviewer'))
    expect('actual_queue_submission',queue.submit(ctx,job),Submission.COMMITTED)
    budget=BudgetAuthority(factory('budget_runtime'),factory('budget_receipt_issuer'),factory('budget_reconciler'),expected_database=pg.DB)
    with admin() as c:period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    if period!=date(2026,12,1):
        with db('snapshot_seed') as c:
            pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Lale','operating',%s,'USD',100)",(period,))
    expect('synthetic_budget_hold_only',budget.reserve(ctx,Request('fixture-a14-hold','operating',period,'USD',1),enabled=True).reason,'reserved')
    expect('actual_queue_lease',queue.claim(tenant,subject,job,worker,seconds=60).generation,1)
    with admin() as c:
        deadline,lease_until=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM lease_until))::bigint FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,job)).fetchone()
    expect('reader_lease_without_model_grant_denied',read(receipt_c,CAMPAIGNS,cb),None)
    vals=dict(tenant_id=tenant,subject=subject,job_id=job,worker_actor=worker,lease_generation=1,role='A14',skill='marketing-analytics',
      version='w10-v1',skill_sha256='2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7',envelope_sha256='ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169',
      manifest_sha256=REVIEWED_MANIFEST,role_job_sha256=job_sha,authority_sha256=h(b'synthetic source-only no model'),policy_version='role-artifact-v2',
      scope_grant_id=scope,scope_generation=1,reservation_id='fixture-a14-hold',reservation_generation=1,reserved_microusd=10000,model='gpt-approved-test',route='gpt-primary',
      idempotency_key='fixture-a14-idem',deadline=deadline,lease_until=lease_until,grant_expires_at=lease_until,reservation_expires_at=lease_until,
      max_input_tokens=1000,max_output_tokens=1000,fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
    with db('production_grant_issuer') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(vals[k] for k in _COLUMNS))
    for ref,k,raw in zip(refs,(CAMPAIGNS,EXPERIMENTS),(cb,eb)):
        result=read(ref.id,k,raw)
        expect('exact_verified_job_ref_'+k,result[0],ref)
        expect('exact_verified_job_bytes_'+k,result[1].content,raw)
        expect('exact_provider_consent_'+k,(result[1].approved_provider,result[1].model_input_authorized),('openai',True))
    for name,changes in (('tenant',dict(key=replace(key,tenant='Çam'))),('subject',dict(key=replace(key,subject='Other'))),
        ('job',dict(key=replace(key,job_id='other'))),('worker',dict(key=replace(key,worker_actor='other'))),
        ('generation',dict(key=replace(key,lease_generation=2))),('scope',dict(scope_id='other')),('scope_generation',dict(scope_generation=2)),
        ('job_sha',dict(job_sha='f'*64)),('digest',dict(expected_sha='f'*64))):
        expect('wrong_'+name+'_denied',read(receipt_c,CAMPAIGNS,cb,**changes),None)
    expect('wrong_kind_denied',read(receipt_c,EXPERIMENTS,cb),None)
    if scenario=='revocation':
        with ThreadPoolExecutor(1) as pool:
            with db('a14_history_approver') as c:
                expect('actual_revoke_campaign',c.execute('SELECT snapshot_v1.a14_revoke_history(%s,%s,%s)',(tenant,subject,receipt_c)).fetchone()[0],True)
                pending=pool.submit(read,receipt_e,EXPERIMENTS,eb)
                limit=time.monotonic()+2;locked=False
                while time.monotonic()<limit:
                    with admin() as q:locked=q.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='a14_history_reader' AND wait_event_type='Lock')").fetchone()[0]
                    if locked or pending.done():break
                    time.sleep(.025)
                expect('paired_reader_waits_other_consent_revoke',locked,True)
            expect('paired_reader_denies_committed_revoke',pending.result(timeout=8),None)
    else:
        time.sleep(max(0,campaign_until+1-time.time()))
        with admin() as c:expect('expiry_while_live_job_lease',c.execute("SELECT state='RUNNING' AND lease_until>clock_timestamp() FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,job)).fetchone(),(True,))
    expect('both_kinds_denied_campaign',read(receipt_c,CAMPAIGNS,cb),None)
    expect('both_kinds_denied_experiment',read(receipt_e,EXPERIMENTS,eb),None)
    # Short-lived approved hash on other job cannot be imported after expiry.
    short='a14-'+'4'*32
    expect('short_consent',approve(short,CAMPAIGNS,cb,j='expired-job',expiry=int(time.time())+2),True)
    time.sleep(3)
    expect('expired_import_denied',imp(short,CAMPAIGNS,cb),False)
    for role,statement in (('a14_history_reader','SELECT * FROM snapshot_v1.a14_history_snapshot'),
        ('a14_history_importer','SELECT * FROM snapshot_v1.a14_history_approval'),
        ('a14_history_approver','DELETE FROM snapshot_v1.a14_history_revocation'),
        ('a14_history_reader','SELECT snapshot_v1.a14_revoke_history(NULL,NULL,NULL)'),
        ('a14_history_reader','SELECT snapshot_v1.a14_history_normalized(NULL,NULL)'),
        ('a14_history_importer','UPDATE snapshot_v1.a14_history_snapshot SET content=content')):
        with db(role) as c:
            try:c.execute(statement)
            except Error as exc:expect('restricted_acl_'+str(len(checks)),exc.sqlstate,'42501');c.rollback()
            else:raise AssertionError('unexpected source privilege')
    with admin() as c:
        expect('exact_main_distinct_immutable_pair',c.execute("SELECT count(*),count(DISTINCT kind),count(DISTINCT normalized_sha256) FROM snapshot_v1.a14_history_snapshot WHERE receipt_id IN (%s,%s)",(receipt_c,receipt_e)).fetchone(),(2,2,2))
        expect('only_six_adversarial_campaigns_plus_main_pair_imported',c.execute('SELECT count(*) FROM snapshot_v1.a14_history_snapshot').fetchone(),(2+len(attacks),))
        expect('immutable_revocation_count',c.execute('SELECT count(*) FROM snapshot_v1.a14_history_revocation').fetchone(),(1 if scenario=='revocation' else 0,))
        expect('no_model_attempts',c.execute('SELECT count(*) FROM snapshot_v1.role_attempt').fetchone(),(0,))
        expect('no_provider_dispatch',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
        expect('no_usage_receipts',c.execute('SELECT count(*) FROM snapshot_v1.production_usage_receipt').fetchone(),(0,))
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'scenario':scenario,'synthetic_examples_only':True,
        'external_provider_calls':0,'external_source_fetches':0,'canonical034_adopted':False,'a14_full_role_executed':False}))
if __name__=='__main__':main()
