"""Actual disposable PG16; synthetic aggregate and owner-policy examples only.
No external fetch or provider calls; source intake is not complete A02 acceptance.
"""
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
from internal.runtime.a02_typed_evidence import AdultAggregate,MarketPriorities,A02EvidenceReader,AGGREGATE,MARKET
from internal.skills.role_envelope import RoleJob,ArtifactInput
from internal.skills.role_execution import ExecutionKey,REVIEWED_MANIFEST
from internal.skills.role_attempts import _digest,_COLUMNS
from internal.contracts.service import Context,Submission
from internal.queue.postgres import PostgresQueue
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request

def h(s):return sha256(s.encode()).hexdigest()
def rid(n):return 'a02-'+format(n,'032x')
def main():
    if (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','smarton_ci','a02_source_disposable_test_only'):raise AssertionError('fixture only')
    sys.path.insert(0,str(pg.ROOT/'deploy/smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_a02_'+r for r in CANONICAL})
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
    roles=('a02_aggregate_approver','a02_aggregate_importer','a02_market_approver','a02_market_importer','a02_source_reader')
    pg.ROLES.update({r:'fixture_'+secrets.token_hex(24) for r in roles})
    with admin() as c:
        previous=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        for role in ('a02_aggregate_importer','a02_market_importer'):
            c.execute(sql.SQL('ALTER ROLE {} SET log_parameter_max_length=0').format(sql.Identifier(role)))
            c.execute(sql.SQL('ALTER ROLE {} SET log_parameter_max_length_on_error=0').format(sql.Identifier(role)))
        c.execute((pg.ROOT/'internal/db/033_a02_typed_source_intake.proposal.sql').read_text(),prepare=False)
        expect('proposal_not_canonical_adoption',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),previous)
    tenant='Lale';subject='Okur';worker='fixture-a02';job='fixture-a02-source';scope='fixture-a02-scope'
    for t in (tenant,'Çam'):
        with db('snapshot_seed') as c:
            pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_A02',true)",(t,worker))
            c.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(t,subject))
    with db('snapshot_seed') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES('Lale','Other','viewer',true)")
    now=int(time.time());current_week=345600+(now-345600)//604800*604800
    adult=AdultAggregate(current_week-604800,100,'learning_support',30,False)
    suppressed=AdultAggregate(current_week-1209600,200,'parent_resources',None,True)
    market=MarketPriorities(now-60,'TR','EU','adult_awareness','organic_search','high')
    def kind(d):return AGGREGATE if type(d) is AdultAggregate else MARKET
    def provenance(d):return 'AUTHORIZED_AGGREGATE' if kind(d)==AGGREGATE else 'OWNER_POLICY'
    def ref(receipt,d):return ArtifactInput(receipt,tenant,kind(d),d.digest,provenance(d),None,True)
    refs=(ref(rid(1),adult),ref(rid(2),market))
    # Deliberately only two real source inputs; no invented A01 reviewed artifact.
    # This is a source-intake grant fixture, not a valid full A02 execution job.
    role_job=RoleJob(tenant,refs,(),worker);job_sha=_digest(role_job)
    key=ExecutionKey(tenant,subject,job,worker,1)
    def ar(d):return 'a02_aggregate_approver' if kind(d)==AGGREGATE else 'a02_market_approver'
    def approve(receipt,d,*,t=tenant,s=subject,j=job,w=worker,g=1,sc=scope,sg=1,js=job_sha,expiry=None,attested=True,role=None,digest=None):
        with db(role or ar(d)) as c:
            return c.execute('SELECT snapshot_v1.a02_approve_source(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
              (t,s,receipt,j,w,g,sc,sg,js,kind(d),digest or d.digest,expiry if expiry is not None else int(time.time())+600,attested)).fetchone()[0]
    def imp_aggregate(receipt,d,*,t=tenant,s=subject,attested=True):
        with db('a02_aggregate_importer') as c:
            return c.execute('SELECT snapshot_v1.a02_import_aggregate(%s,%s,%s,%s,%s,%s,%s,%s,%s)',
              (t,s,receipt,d.period_start_utc_epoch,d.adult_sample_count,d.need_category,d.need_count,d.suppressed,attested)).fetchone()[0]
    def imp_market(receipt,d,*,t=tenant,s=subject):
        with db('a02_market_importer') as c:
            return c.execute('SELECT snapshot_v1.a02_import_market(%s,%s,%s,%s,%s,%s,%s,%s,%s)',
              (t,s,receipt,d.effective_at_utc_epoch,d.primary_market,d.secondary_market,d.objective,d.channel,d.priority)).fetchone()[0]
    def revoke(c,receipt):return c.execute('SELECT snapshot_v1.a02_revoke_source(%s,%s,%s)',(tenant,subject,receipt)).fetchone()[0]
    reader=A02EvidenceReader(factory('a02_source_reader'),expected_database=pg.DB)
    def read(receipt,d,**changes):
        args=dict(receipt_id=receipt,kind=kind(d),expected_sha=d.digest,scope_id=scope,scope_generation=1,job_sha=job_sha);args.update(changes)
        return reader.read(args.pop('key',key),**args)
    expect('unapproved_aggregate_import_denied',imp_aggregate(rid(1),adult),False)
    expect('unapproved_owner_market_import_denied',imp_market(rid(2),market),False)
    expect('unapproved_reader_denied',read(rid(1),adult),None)
    expect('aggregate_attestation_required',approve(rid(1),adult,attested=False),False)
    expect('owner_attestation_required',approve(rid(2),market,attested=False),False)
    expect('market_approver_cannot_approve_aggregate',approve(rid(1),adult,role='a02_market_approver'),False)
    expect('aggregate_approver_cannot_approve_market',approve(rid(2),market,role='a02_aggregate_approver'),False)
    expect('approved_adult_source',approve(rid(1),adult),True)
    expect('independently_approved_owner_market',approve(rid(2),market),True)
    expect('duplicate_approval_denied',approve(rid(1),adult),False)
    expect('same_kind_one_job_alias_denied',approve(rid(3),adult),False)
    expect('wrong_exact_aggregate_hash_denied',imp_aggregate(rid(1),replace(adult,need_count=40)),False)
    expect('wrong_exact_market_hash_denied',imp_market(rid(2),replace(market,priority='low')),False)
    expect('aggregate_importer_cannot_import_market_receipt',imp_aggregate(rid(2),adult),False)
    expect('market_importer_cannot_import_aggregate_receipt',imp_market(rid(1),market),False)
    expect('no_aggregate_import_attestation',imp_aggregate(rid(1),adult,attested=False),False)
    expect('foreign_import_denied',imp_aggregate(rid(1),adult,t='Çam'),False)
    expect('wrong_subject_import_denied',imp_market(rid(2),market,s='Other'),False)
    # Invalid cells never reach storage; SQL validation repeats Python exactly.
    for name,d in (
        ('small_sample',replace(adult,adult_sample_count=39)),('low_cell',replace(adult,need_count=19)),
        ('small_complement',replace(adult,need_count=81)),('suppression_raw_count',replace(adult,suppressed=True)),
        ('missing_unsuppressed_count',replace(adult,need_count=None)),('sensitive_group',replace(adult,need_category='child_profile')),
        ('arbitrary_group',replace(adult,need_category='a-person@example.com')),('not_whole_week',replace(adult,period_start_utc_epoch=adult.period_start_utc_epoch+60)),
        ('future_week',replace(adult,period_start_utc_epoch=current_week)),('overflow',replace(adult,period_start_utc_epoch=9223372036854775807))):
        expect(name+'_denied',imp_aggregate(rid(1),d),False)
    expect('arbitrary_paid_channel_denied',imp_market(rid(2),replace(market,channel='paid_search')),False)
    expect('unknown_market_code_denied',imp_market(rid(2),replace(market,primary_market='SpecificPerson')),False)
    with admin() as c:c.execute('ALTER ROLE a02_aggregate_importer RESET log_parameter_max_length')
    expect('unsafe_parameter_logging_denies_aggregate',imp_aggregate(rid(1),adult),False)
    with admin() as c:c.execute('ALTER ROLE a02_aggregate_importer SET log_parameter_max_length=0')
    expect('exact_import_aggregate',imp_aggregate(rid(1),adult),True)
    expect('exact_import_market',imp_market(rid(2),market),True)
    expect('duplicate_import_denied',imp_aggregate(rid(1),adult),False)
    # A different job with the same completed UTC week cannot import another
    # slice; even another category would permit unsafe differencing.
    other_slice=replace(adult,need_category='product_information')
    expect('other_job_same_week_approval_exact',approve(rid(4),other_slice,j='another-job'),True)
    expect('another_slice_same_week_denied',imp_aggregate(rid(4),other_slice),False)
    expect('prelease_read_denied',read(rid(1),adult),None)
    ctx=Context(tenant,subject,True,True);queue=PostgresQueue(factory('queue_runtime'),factory('queue_reviewer'))
    budget=BudgetAuthority(factory('budget_runtime'),factory('budget_receipt_issuer'),factory('budget_reconciler'),expected_database=pg.DB)
    with admin() as c:period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    if period!=date(2026,12,1):
        with db('snapshot_seed') as c:
            pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Lale','operating',%s,'USD',100)",(period,))
    def running_grant(j,sc,js,hold):
        expect('queue_submission_'+j,queue.submit(ctx,j),Submission.COMMITTED)
        expect('fixture_hold_'+j,budget.reserve(ctx,Request(hold,'operating',period,'USD',1),enabled=True).reason,'reserved')
        expect('queue_lease_'+j,queue.claim(tenant,subject,j,worker,seconds=60).generation,1)
        with admin() as c:
            deadline,lease_until=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM lease_until))::bigint FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,j)).fetchone()
        vals=dict(tenant_id=tenant,subject=subject,job_id=j,worker_actor=worker,lease_generation=1,role='A02',skill='marketing-customer-research',
          version='w10-v1',skill_sha256='afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0',envelope_sha256='d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c',
          manifest_sha256=REVIEWED_MANIFEST,role_job_sha256=js,authority_sha256=h(j+'-fixture-only-no-model'),policy_version='role-artifact-v2',
          scope_grant_id=sc,scope_generation=1,reservation_id=hold,reservation_generation=1,reserved_microusd=10000,model='gpt-approved-test',route='gpt-primary',
          idempotency_key=j+'-idem',deadline=deadline,lease_until=lease_until,grant_expires_at=lease_until,reservation_expires_at=lease_until,
          max_input_tokens=1000,max_output_tokens=1000,fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
        with db('production_grant_issuer') as c:
            pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(vals[k] for k in _COLUMNS))
        return vals
    def provider_grant(vals):
        j=vals['job_id']
        with db('production_provider_approver') as c:
            pg.bind(c,tenant);c.execute("""INSERT INTO snapshot_v1.production_provider_approval
              (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
              VALUES(%s,%s,%s,1,%s,%s,%s,%s,%s,'ref-fixture-only',1000,1000000,1000000,10000,to_timestamp(%s))""",
              (tenant,subject,j,vals['authority_sha256'],vals['model'],h(j+'-request'),h(j+'-payload'),h(j+'-config'),vals['lease_until']))
    vals=running_grant(job,scope,job_sha,'fixture-a02-hold')
    expect('role_grant_without_provider_consent_denied',read(rid(1),adult),None)
    provider_grant(vals)
    for ref0,d in zip(refs,(adult,market)):
        result=read(ref0.id,d)
        expect('exact_ref_'+kind(d),result[0],ref0)
        expect('exact_bytes_'+kind(d),result[1].content,d.normalized())
        expect('provider_consent_'+kind(d),(result[1].approved_provider,result[1].model_input_authorized),('openai',True))
    expect('foreign_tenant_read_denied',read(rid(1),adult,key=replace(key,tenant='Çam')),None)
    expect('foreign_subject_read_denied',read(rid(1),adult,key=replace(key,subject='Other')),None)
    expect('wrong_job_read_denied',read(rid(1),adult,key=replace(key,job_id='other')),None)
    expect('wrong_worker_read_denied',read(rid(1),adult,key=replace(key,worker_actor='other')),None)
    expect('wrong_generation_read_denied',read(rid(1),adult,key=replace(key,lease_generation=2)),None)
    expect('wrong_grant_generation_denied',read(rid(1),adult,scope_generation=2),None)
    expect('wrong_scope_denied',read(rid(1),adult,scope_id='other'),None)
    expect('wrong_job_digest_denied',read(rid(1),adult,job_sha='f'*64),None)
    expect('wrong_source_digest_denied',read(rid(1),adult,expected_sha='f'*64),None)
    expect('wrong_kind_read_denied',read(rid(1),adult,kind=MARKET),None)
    expect('A01_artifact_not_aliased',read(rid(1),adult,kind='A01_public_competitor_profile'),None)
    with db('a02_market_approver') as c:expect('owner_approver_cannot_revoke_aggregate',revoke(c,rid(1)),False)
    with db('a02_aggregate_approver') as c:expect('aggregate_approver_cannot_revoke_owner_policy',revoke(c,rid(2)),False)
    # Exact advisory lock serializes committed source revoke with current read.
    with ThreadPoolExecutor(1) as pool:
        with db('a02_aggregate_approver') as c:
            expect('actual_aggregate_revocation',revoke(c,rid(1)),True)
            pending=pool.submit(read,rid(1),adult)
            limit=time.monotonic()+2;locked=False
            while time.monotonic()<limit:
                with admin() as q:locked=q.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='a02_source_reader' AND wait_event_type='Lock')").fetchone()[0]
                if locked or pending.done():break
                time.sleep(.025)
            expect('reader_waits_for_source_revocation',locked,True)
        expect('reader_denies_committed_revocation',pending.result(timeout=8),None)
    expect('aggregate_remains_revoked',read(rid(1),adult),None)
    expect('separate_owner_policy_still_readable',read(rid(2),market)[0],refs[1])
    with admin() as c:c.execute('GRANT EXECUTE ON FUNCTION snapshot_v1.a02_bind(text,text,text) TO a02_source_reader')
    expect('additional_helper_privilege_denies_reader',read(rid(2),market),None)
    with admin() as c:c.execute('REVOKE EXECUTE ON FUNCTION snapshot_v1.a02_bind(text,text,text) FROM a02_source_reader')
    expect('exact_acl_restored_readable',read(rid(2),market)[0],refs[1])
    # Provider revocation is independent of aggregate revocation and owner consent.
    with db('production_provider_revoker') as c:
        pg.bind(c,tenant);expect('provider_grant_revoked',c.execute("UPDATE snapshot_v1.production_provider_approval SET active=false WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,job)).rowcount,1)
    expect('provider_revocation_denies_unrevoked_market',read(rid(2),market),None)

    # A separate, exact suppressed input is readable with no small raw count.
    # A second job uses only the approved aggregate input to exercise intake
    # TTL; never a valid reviewed A02 job or model dispatch.
    j2='fixture-expiry-job';sc2='fixture-expiry-scope';key2=ExecutionKey(tenant,subject,j2,worker,1)
    r2=ref(rid(8),suppressed);js2=_digest(RoleJob(tenant,(r2,),(),worker))
    expect('suppressed_aggregate_approval',approve(rid(8),suppressed,j=j2,sc=sc2,js=js2,expiry=int(time.time())+25),True)
    expect('suppressed_aggregate_import',imp_aggregate(rid(8),suppressed),True)
    vals2=running_grant(j2,sc2,js2,'fixture-a02-expiry-hold');provider_grant(vals2)
    kw2=dict(key=key2,scope_id=sc2,job_sha=js2)
    result2=read(rid(8),suppressed,**kw2)
    expect('suppressed_exact_ref',result2[0],r2)
    expect('suppressed_count_not_stored',json.loads(result2[1].content)['needCount'],None)
    expect('suppressed_flag_exact',json.loads(result2[1].content)['suppressed'],True)
    with admin() as c:ttl=c.execute("SELECT consent_until FROM snapshot_v1.a02_source_approval WHERE tenant_id=%s AND subject=%s AND receipt_id=%s",(tenant,subject,rid(8))).fetchone()[0]
    time.sleep(max(0,ttl+1-time.time()))
    with admin() as c:expect('expired_consent_with_current_lease',c.execute("SELECT state='RUNNING' AND lease_until>clock_timestamp() FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,j2)).fetchone(),(True,))
    expect('source_consent_expiry_denies_read',read(rid(8),suppressed,**kw2),None)
    stale=replace(adult,period_start_utc_epoch=current_week-6*604800)
    expect('stale_week_approval',approve(rid(9),stale,j='stale-job'),True)
    expect('stale_week_import_denied',imp_aggregate(rid(9),stale),False)
    stale_market=replace(market,effective_at_utc_epoch=now-31*86400)
    expect('stale_policy_approval',approve(rid(10),stale_market,j='stale-policy'),True)
    expect('stale_policy_import_denied',imp_market(rid(10),stale_market),False)
    for role,statement in (
        ('a02_source_reader','SELECT * FROM snapshot_v1.a02_source_snapshot'),
        ('a02_market_importer','SELECT * FROM snapshot_v1.a02_source_approval'),
        ('a02_aggregate_approver','DELETE FROM snapshot_v1.a02_source_revocation'),
        ('a02_source_reader','SELECT snapshot_v1.a02_revoke_source(NULL,NULL,NULL)'),
        ('a02_source_reader','SELECT snapshot_v1.a02_normalize_aggregate(NULL,NULL,NULL,NULL,NULL)'),
        ('a02_aggregate_importer','UPDATE snapshot_v1.a02_source_snapshot SET content=content'),
        ('a02_aggregate_importer','SELECT snapshot_v1.a02_import_market(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)'),
        ('a02_market_importer','SELECT snapshot_v1.a02_import_aggregate(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)')):
        with db(role) as c:
            try:c.execute(statement)
            except Error as exc:expect('restricted_acl_'+str(len(checks)),exc.sqlstate,'42501');c.rollback()
            else:raise AssertionError('unexpected source privilege')
    with admin() as c:
        expect('three_distinct_immutable_receipts',c.execute("SELECT count(*),count(DISTINCT kind),count(DISTINCT normalized_sha256) FROM snapshot_v1.a02_source_snapshot").fetchone(),(3,2,3))
        expect('immutable_revocation_record',c.execute('SELECT count(*) FROM snapshot_v1.a02_source_revocation').fetchone(),(1,))
        expect('no_model_attempts',c.execute('SELECT count(*) FROM snapshot_v1.role_attempt').fetchone(),(0,))
        expect('no_provider_dispatches',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
        expect('no_usage_receipts',c.execute('SELECT count(*) FROM snapshot_v1.production_usage_receipt').fetchone(),(0,))
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'synthetic_examples_only':True,'external_provider_calls':0,'external_source_fetches':0,'canonical033_adopted':False,'complete_a02_execution':False}))
if __name__=='__main__':main()
