"""Actual disposable PG16; synthetic typed examples, no external network/model."""
import os,sys,time,secrets,json
from pathlib import Path
from datetime import date
from hashlib import sha256
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from psycopg import sql,Error
from internal.db.migration_authority import migrate
from internal.runtime.a01_public_evidence import PublicSnapshot,PublicEvidenceReader,WEB,ADS
from internal.skills.role_envelope import RoleJob,ArtifactInput
from internal.skills.role_execution import ExecutionKey,REVIEWED_MANIFEST
from internal.skills.role_attempts import _digest,_COLUMNS
from internal.contracts.service import Context,Submission
from internal.queue.postgres import PostgresQueue
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request

def main():
    if (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','smarton_ci','a01_source_disposable_test_only'):raise AssertionError('fixture only')
    sys.path.insert(0,str(pg.ROOT/'deploy/smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_a01_'+r for r in CANONICAL})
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
    roles=('a01_source_approver','a01_source_importer','a01_source_reader')
    pg.ROLES.update({r:'fixture_'+secrets.token_hex(24) for r in roles})
    with admin() as c:
        previous=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length=0')
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length_on_error=0')
        c.execute((pg.ROOT/'internal/db/027_a01_public_evidence_intake.proposal.sql').read_text(),prepare=False)
        expect('proposal_not_canonical_adoption',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),previous)
    tenant='Lale';subject='Okur';worker='fixture-a01';job='fixture-public-job';scope='fixture-a01-grant'
    for t in (tenant,'Çam'):
        with db('snapshot_seed') as c:
            pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_A01',true)",(t,worker))
            c.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(t,subject))
    with db('snapshot_seed') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES('Lale','Other','viewer',true)")
    now=int(time.time())
    # Existing public URL shapes only, typed classifications SYNTHETIC, not actual research.
    web=PublicSnapshot(WEB,'https://www.iana.org/domains/reserved',now-30,'public_educational_content','public_web')
    ads=PublicSnapshot(ADS,'https://adstransparency.google.com/',now-30,'public_ad_observed','google_ads_transparency')
    receipt_web='a01-'+'1'*32;receipt_ads='a01-'+'2'*32
    refs=tuple(ArtifactInput(receipt,tenant,d.kind,d.digest,'PUBLIC_EVIDENCE',None,True) for receipt,d in ((receipt_web,web),(receipt_ads,ads)))
    role_job=RoleJob(tenant,refs,(),worker);job_sha=_digest(role_job)
    key=ExecutionKey(tenant,subject,job,worker,1)
    def approve(receipt,d,*,t=tenant,s=subject,j=job,w=worker,g=1,sc=scope,sg=1,js=job_sha,expiry=None,attested=True):
        with db('a01_source_approver') as c:
            return c.execute('SELECT snapshot_v1.a01_approve_public(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
              (t,s,receipt,j,w,g,sc,sg,js,d.kind,d.digest,expiry or int(time.time())+600,attested)).fetchone()[0]
    def imp(receipt,d,*,t=tenant,s=subject):
        with db('a01_source_importer') as c:
            return c.execute('SELECT snapshot_v1.a01_import_public(%s,%s,%s,%s,%s,%s,%s,%s)',
              (t,s,receipt,d.kind,d.source_url,d.captured_at_utc_epoch,d.observation,d.channel)).fetchone()[0]
    reader=PublicEvidenceReader(factory('a01_source_reader'),expected_database=pg.DB)
    def read(receipt,d,**changes):
        args=dict(receipt_id=receipt,kind=d.kind,expected_sha=d.digest,scope_id=scope,scope_generation=1,job_sha=job_sha);args.update(changes)
        return reader.read(args.pop('key',key),**args)
    expect('unapproved_import_denied',imp(receipt_web,web),False)
    expect('unapproved_reader_denied',read(receipt_web,web),None)
    expect('no_attestation_denied',approve(receipt_web,web,attested=False),False)
    expect('approved_web',approve(receipt_web,web),True)
    ads_until=int(time.time())+30
    expect('approved_ads_distinct_kind',approve(receipt_ads,ads,expiry=ads_until),True)
    expect('duplicate_approval_denied',approve(receipt_web,web),False)
    expect('same_kind_one_job_alias_denied',approve('a01-'+'3'*32,web),False)
    expect('wrong_exact_hash_denied',imp(receipt_web,replace(web,observation='public_offer_visible')),False)
    expect('foreign_import_denied',imp(receipt_web,web,t='Çam'),False)
    expect('wrong_subject_import_denied',imp(receipt_web,web,s='Other'),False)
    expect('wrong_kind_import_denied',imp(receipt_web,ads),False)
    with admin() as c:c.execute('ALTER ROLE a01_source_importer RESET log_parameter_max_length')
    expect('unsafe_input_logging_denies_import',imp(receipt_web,web),False)
    with admin() as c:c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length=0')
    expect('real_import_web',imp(receipt_web,web),True)
    expect('real_import_ads',imp(receipt_ads,ads),True)
    expect('duplicate_import_denied',imp(receipt_web,web),False)
    expect('reader_prelease_denied',read(receipt_web,web),None)
    ctx=Context(tenant,subject,True,True)
    queue=PostgresQueue(factory('queue_runtime'),factory('queue_reviewer'))
    expect('actual_queue_submission',queue.submit(ctx,job),Submission.COMMITTED)
    budget=BudgetAuthority(factory('budget_runtime'),factory('budget_receipt_issuer'),factory('budget_reconciler'),expected_database=pg.DB)
    with admin() as c:period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    if period!=date(2026,12,1):
        with db('snapshot_seed') as c:
            pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Lale','operating',%s,'USD',100)",(period,))
    expect('actual_budget_hold',budget.reserve(ctx,Request('fixture-a01-hold','operating',period,'USD',1),enabled=True).reason,'reserved')
    expect('actual_queue_lease',queue.claim(tenant,subject,job,worker,seconds=60).generation,1)
    with admin() as c:
        deadline,lease_until=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM lease_until))::bigint FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,job)).fetchone()
    expect('reader_active_lease_without_model_grant_denied',read(receipt_web,web),None)
    vals=dict(tenant_id=tenant,subject=subject,job_id=job,worker_actor=worker,lease_generation=1,role='A01',skill='marketing-competitor-profiling',
      version='w10-v1',skill_sha256='29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2',envelope_sha256='e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853',
      manifest_sha256=REVIEWED_MANIFEST,role_job_sha256=job_sha,authority_sha256=sha256(b'fixture-only-no-model').hexdigest(),policy_version='role-artifact-v2',
      scope_grant_id=scope,scope_generation=1,reservation_id='fixture-a01-hold',reservation_generation=1,reserved_microusd=10000,model='gpt-approved-test',route='gpt-primary',
      idempotency_key='fixture-a01-idem',deadline=deadline,lease_until=lease_until,grant_expires_at=lease_until,reservation_expires_at=lease_until,
      max_input_tokens=1000,max_output_tokens=1000,fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
    with db('production_grant_issuer') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(vals[k] for k in _COLUMNS))
    for ref,d in zip(refs,(web,ads)):
        result=read(ref.id,d)
        expect('exact_model_input_ref_'+d.kind,result[0],ref)
        expect('exact_model_input_bytes_'+d.kind,result[1].content,d.normalized())
        expect('exact_provider_consent_'+d.kind,(result[1].approved_provider,result[1].model_input_authorized),('openai',True))
    expect('foreign_tenant_read_denied',read(receipt_web,web,key=replace(key,tenant='Çam')),None)
    expect('foreign_subject_read_denied',read(receipt_web,web,key=replace(key,subject='Other')),None)
    expect('wrong_job_read_denied',read(receipt_web,web,key=replace(key,job_id='other')),None)
    expect('wrong_worker_read_denied',read(receipt_web,web,key=replace(key,worker_actor='other')),None)
    expect('wrong_generation_read_denied',read(receipt_web,web,key=replace(key,lease_generation=2)),None)
    expect('wrong_grant_generation_denied',read(receipt_web,web,scope_generation=2),None)
    expect('wrong_scope_denied',read(receipt_web,web,scope_id='other'),None)
    expect('wrong_job_digest_denied',read(receipt_web,web,job_sha='f'*64),None)
    expect('wrong_source_digest_denied',read(receipt_web,web,expected_sha='f'*64),None)
    expect('wrong_kind_read_denied',read(receipt_web,web,kind=ADS),None)
    # Reader blocks behind in-flight revoke of the exact receipt; after
    # commitment it must see denial, not the previously current approval.
    with ThreadPoolExecutor(1) as pool:
        with db('a01_source_approver') as c:
            expect('revoke_web_current_consent',c.execute('SELECT snapshot_v1.a01_revoke_public(%s,%s,%s)',(tenant,subject,receipt_web)).fetchone()[0],True)
            pending=pool.submit(read,receipt_web,web)
            limit=time.monotonic()+2
            locked=False
            while time.monotonic()<limit:
                with admin() as q:locked=q.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='a01_source_reader' AND wait_event_type='Lock')").fetchone()[0]
                if locked or pending.done():break
                time.sleep(.025)
            expect('reader_waits_for_exact_revoke_lock',locked,True)
        expect('reader_denies_committed_revoke',pending.result(timeout=8),None)
    expect('revoked_web_read_denied',read(receipt_web,web),None)
    expect('other_kind_still_readable',read(receipt_ads,ads)[0],refs[1])
    # A second approval on a different job can expire before import.
    short='a01-'+'4'*32
    expect('short_lived_approval',approve(short,web,j='future-job',expiry=int(time.time())+2),True)
    time.sleep(3)
    expect('expired_consent_import_denied',imp(short,web),False)
    stale=replace(web,captured_at_utc_epoch=now-8*86400);staleid='a01-'+'5'*32
    expect('stale_exact_approval_not_import',approve(staleid,stale,j='stale-job'),True)
    expect('stale_snapshot_import_denied',imp(staleid,stale),False)
    # A current lease outlives short-lived model-input consent. Assert that
    # expiry itself is sufficient to deny, independently of revoked source.
    time.sleep(max(0,ads_until+1-time.time()))
    with admin() as c:
        expect('expired_source_live_job_lease',c.execute("SELECT state='RUNNING' AND lease_until>clock_timestamp() FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,job)).fetchone(),(True,))
    expect('expired_model_consent_read_denied',read(receipt_ads,ads),None)
    for role,statement in (('a01_source_reader','SELECT * FROM snapshot_v1.a01_public_snapshot'),
        ('a01_source_importer','SELECT * FROM snapshot_v1.a01_public_approval'),
        ('a01_source_approver','DELETE FROM snapshot_v1.a01_public_revocation'),
        ('a01_source_reader','SELECT snapshot_v1.a01_revoke_public(NULL,NULL,NULL)'),
        ('a01_source_reader','SELECT snapshot_v1.a01_normalized(NULL,NULL,NULL,NULL,NULL)'),
        ('a01_source_importer','UPDATE snapshot_v1.a01_public_snapshot SET content=content')):
        with db(role) as c:
            try:c.execute(statement)
            except Error as exc:expect('restricted_acl_'+str(len(checks)),exc.sqlstate,'42501');c.rollback()
            else:raise AssertionError('unexpected source privilege')
    with admin() as c:
        expect('two_distinct_immutable_receipts',c.execute("SELECT count(*),count(DISTINCT kind),count(DISTINCT normalized_sha256) FROM snapshot_v1.a01_public_snapshot").fetchone(),(2,2,2))
        expect('immutable_revocation_record',c.execute('SELECT count(*) FROM snapshot_v1.a01_public_revocation').fetchone(),(1,))
        expect('no_model_attempts',c.execute('SELECT count(*) FROM snapshot_v1.role_attempt').fetchone(),(0,))
        expect('no_provider_dispatches',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
        expect('no_usage_receipts',c.execute('SELECT count(*) FROM snapshot_v1.production_usage_receipt').fetchone(),(0,))
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'synthetic_examples_only':True,'external_provider_calls':0,'external_source_fetches':0,'canonical027_adopted':False}))
if __name__=='__main__':main()
