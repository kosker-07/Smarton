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
from internal.runtime.worker import WorkerScope,QueueWorker,Tick
from internal.runtime.gm_readiness_repository import GMReadinessRepository
from internal.runtime.gm_input_repository import GMInputRepository
from internal.runtime.profile_repository import ProfileRepository
from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,GA4StrategyReader,_request
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.postgres import PostgresReadBroker

def h(value):return sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()

from full_chain_055_a02 import produce_a01_a02
from gm_union_overlay import apply_gm_union
from full_chain_055_a14 import produce_a13_a14

def main():
    shared=produce_a01_a02()
    second=produce_a13_a14(shared)
    assert shared['callbacks']==2 and second['callbacks']==2
    accepted=shared['accepted']|second['accepted']
    source_raw=shared['raw']|second['raw']
    expected_kinds={'A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report'}
    assert set(accepted)==set(source_raw)==expected_kinds
    db,factory,admin,expect,checks,tenant,subject,d,foreign,other,ctx,queue,budget,period,vcipher,vref=(
        shared[k] for k in ('db','factory','admin','expect','checks','tenant','subject','d','foreign','other','ctx','queue','budget','period','vcipher','vref'))
    # Do not insert historical grants, attempts, audits, output or usage.
    # Read all four exact accepted rows and the actual per-job dispatches.
    with admin() as c:
        rows=c.execute("""SELECT r.kind,q.request_key,q.generation,r.receipt_id,r.digest,q.producer,q.reviewer,
          a.state,p.active,q.state FROM snapshot_v1.queue_job q
          JOIN snapshot_v1.artifact_receipt r ON (q.tenant_id,q.subject,q.request_key,q.generation,q.draft_sha256)=(r.tenant_id,r.job_subject,r.job_key,r.generation,r.digest)
          JOIN snapshot_v1.role_attempt a ON (q.tenant_id,q.subject,q.request_key)=(a.tenant_id,a.subject,a.job_id)
          JOIN snapshot_v1.production_provider_approval p ON (a.tenant_id,a.subject,a.job_id,a.lease_generation)=(p.tenant_id,p.subject,p.job_id,p.lease_generation)
          WHERE q.tenant_id=%s AND q.subject=%s AND r.provenance='AGENT_ARTIFACT' ORDER BY r.kind""",(tenant,subject)).fetchall()
        expect('same_database_four_accepted_role_jobs',len(rows),4)
        expect('accepted_receipts_match_worker_returns',{r[0]:tuple(r[1:5]) for r in rows},accepted)
        expect('distinct_actual_worker_and_reviewer',all(r[5]!=r[6] and r[6] and r[7:] == ('REVIEW_PENDING',True,'ACCEPTED') for r in rows),True)
        expect('four_actual_dispatch_receipts',c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s",(tenant,subject)).fetchone(),(4,))
        expect('four_actual_usage_receipts',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE tenant_id=%s AND subject=%s",(tenant,subject)).fetchone(),(4,))
        producers={r[0]:r[5] for r in rows}
    shared['producers']=producers
    with db('snapshot_seed') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES (%s,'gm-worker','artifact_producer_GM',true)",(tenant,))
    # Same genuine outputs, re-materialized from the hash-verified private
    # results of each actual QueueWorker; this is not seeded history.
    with TemporaryDirectory() as directory:
        store=PrivateDraftStore('/var/lib/smarton/private-drafts' if os.getenv('GM_ACTUAL_PROCESS')=='yes' else directory)
        try:
            for kind,(source_job,generation,receipt,digest) in accepted.items():
                key=ExecutionKey(tenant,subject,source_job,producers[kind],generation)
                expect('actual_private_bytes_digest_'+kind,h(source_raw[kind]),digest)
                expect('retain_actual_private_bytes_'+kind,store.put(key,digest,source_raw[kind]),True)
            gm_fixture(shared,second,accepted,store)
        finally:store.close()

# Failure cases that run for both providers.
SHARED=('revoke','mount','terminate','slow','expiry','db-expiry','nologin','kill','idle','overlap')
def gm_fixture(shared,second,accepted,store):
    db,factory,admin,expect,checks,tenant,subject,d,foreign,other,ctx,queue,budget,period,vcipher,vref=(
        shared[k] for k in ('db','factory','admin','expect','checks','tenant','subject','d','foreign','other','ctx','queue','budget','period','vcipher','vref'))
    # Original 044 proof/hold/dispatch fixture; unlike the old harness, every
    # source receipt is produced by the actual role workers above.
    manifest,content=_reviewed()
    if os.getenv('FULL_CHAIN_GM_DISPATCH','0')=='1':
        with admin() as c:
            # No history is fabricated: overlay applies after four real
            # accepted role jobs, exactly as a review-only integration.
            if os.getenv('GM_CASE','').endswith(('first','fresh')):expect('GM_union_before_the_role_jobs',c.execute("SELECT to_regclass('snapshot_v1.deepseek_vault') IS NOT NULL").fetchone(),(True,))
            else:apply_gm_union(c,db,expect)
            expect('strict_overlay_keeps_canonical_ledger',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),shared['ledger'])
    import customer_run_case as run
    run.later_than_five_minutes();gm_job=run.job('GM','fixture-gm-draft')
    expect('actual_gm_queue_admission',run.submit(queue,ctx,gm_job),Submission.COMMITTED)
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
          VALUES(%s,%s,%s,'A13_attribution_evidence',%s,1,%s,%s)""",(tenant,subject,gm_job,accepted['A13_attribution_evidence'][0],accepted['A13_attribution_evidence'][2],accepted['A13_attribution_evidence'][3]))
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
    # Complete from actual predecessor receipts and require explicit seal.
    with db('gm_evidence_approver') as c:
        bind_gm(c)
        for kind,(sj,gen,rid,sd) in accepted.items():
            if kind=='A13_attribution_evidence':continue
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
    from internal.runtime.a02_a14_review import ReviewSources
    strict_review=ReviewSources(factory('a02a14_review_reader'),expected_database=pg.DB)
    for kind in ('A02_market_matrix','A14_performance_report'):
        sj,sg,rid,sd=accepted[kind]
        expect('strict042_current_before_gm_'+kind,strict_review.accepted(ExecutionKey(tenant,subject,sj,shared['producers'][kind],sg),kind,sd),True)
    import role_provider_055 as a13
    a13.downstream(db,admin,expect,'a13_result_a14_review',lambda:strict_review.accepted(ExecutionKey(tenant,subject,sj,shared['producers'][kind],sg),kind,sd),False)
    with admin() as c:
        expect('time_zone_names_identical',c.execute("SELECT count(*) FROM (SELECT DISTINCT name FROM pg_timezone_names) a FULL JOIN snapshot_v1.known_time_zone b USING(name) WHERE a.name IS NULL OR b.name IS NULL").fetchone(),(0,))
        expect('time_zone_table_no_login_role',c.execute("SELECT count(*) FROM pg_roles r WHERE rolcanlogin AND NOT rolsuper AND rolname<>'snapshot_owner' AND has_any_column_privilege(r.oid,'snapshot_v1.known_time_zone','SELECT,INSERT,UPDATE')").fetchone(),(0,))
    zone_key=ExecutionKey(tenant,subject,accepted['A14_performance_report'][0],shared['producers']['A14_performance_report'],accepted['A14_performance_report'][1])
    with admin() as c:zones=c.execute("SELECT DISTINCT time_zone FROM snapshot_v1.ga4_live_binding WHERE tenant_id=%s AND subject=%s",(tenant,subject)).fetchall()
    expect('one_time_zone_fixture',len(zones),1)
    with admin() as c:c.execute("SET session_replication_role=replica");c.execute("INSERT INTO snapshot_v1.known_time_zone VALUES('Removed/FromServer')")
    for number,zone in enumerate(('Not/AZone','Removed/FromServer',zones[0][0].lower(),'EST5EDT4',zones[0][0])):
        with admin() as c:
            c.execute("SET session_replication_role=replica")
            c.execute("UPDATE snapshot_v1.ga4_live_binding SET time_zone=%s WHERE tenant_id=%s AND subject=%s",(zone,tenant,subject))
        expect('time_zone_case_'+str(number),strict_review.accepted(zone_key,'A14_performance_report',accepted['A14_performance_report'][3]),number==4)
    with admin() as c:c.execute("DELETE FROM snapshot_v1.known_time_zone WHERE name='Removed/FromServer'")
    # A changed output source link of A14 must still be refused, then accepted again.
    sj,sg,rid,sd=accepted['A14_performance_report'];a14_key=ExecutionKey(tenant,subject,sj,shared['producers']['A14_performance_report'],sg)
    for change,column,value in (('digest','source_sha256',"repeat('0',64)"),('source_id','source_receipt_id,history_receipt_id',"'other-receipt','other-receipt'"),
        ('parent','artifact_receipt_id',"'draft-'||repeat('0',64)"),('missing','job_id',"'moved-away'")):
        where=" WHERE tenant_id=%s AND subject=%s AND source_kind='campaign_receipts' AND job_id=%s"
        with admin() as c:
            c.execute("SET session_replication_role=replica")
            old=c.execute("SELECT "+column+" FROM snapshot_v1.a14_output_source"+where,(tenant,subject,sj)).fetchone()
            expect('a14_change_'+change,c.execute("UPDATE snapshot_v1.a14_output_source SET ("+column+")=ROW("+value+")"+where,(tenant,subject,sj)).rowcount,1)
        expect('a14_changed_'+change+'_refused',strict_review.accepted(a14_key,'A14_performance_report',sd),False)
        with admin() as c:
            c.execute("SET session_replication_role=replica")
            c.execute("UPDATE snapshot_v1.a14_output_source SET ("+column+")=ROW("+",".join(['%s']*len(old))+")"+where,(*old,tenant,subject,'moved-away' if change=='missing' else sj))
        expect('a14_restored_'+change+'_accepted',strict_review.accepted(a14_key,'A14_performance_report',sd),True)
    if os.getenv('FULL_CHAIN_GM_DISPATCH','0')!='1':
        # No GM role grant or hold/dispatch: verify strict source
        # revocations independently from any future 048 integration.
        shared['revoke_a02']()
        sj,sg,rid,sd=accepted['A02_market_matrix']
        expect('strict042_a02_source_revocation_caught',strict_review.accepted(ExecutionKey(tenant,subject,sj,shared['producers']['A02_market_matrix'],sg),'A02_market_matrix',sd),False)
        second['revoke_a14']()
        sj,sg,rid,sd=accepted['A14_performance_report']
        expect('strict042_a14_source_revocation_caught',strict_review.accepted(ExecutionKey(tenant,subject,sj,shared['producers']['A14_performance_report'],sg),'A14_performance_report',sd),False)
        with admin() as c:
            expect('no_gm_dispatch',c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s",(gm_job,)).fetchone(),(0,))
        print(json.dumps({'actual_pg16':True,'passed':len(checks),'failed':0,'checks':checks,'actual_accepted_role_jobs':4,'synthetic_role_callbacks':4,'external_provider_calls':0,'gm_sealed':True,'gm_dispatched':False,'strict042_review_current_and_revocation':True,'canonical_adopted':False}))
        return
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
    deepseek=os.getenv('GM_CASE','').startswith('deepseek');provider='deepseek' if deepseek else 'openai';model='deepseek-flash' if deepseek else 'gpt-approved-test'
    gm_job_hash=_digest(gm_job_typed);gm_config=h('fixture-gm-model-config')
    expires=int(time.time())+55
    cents=32 if deepseek else 1;micro=cents*10000
    gm_tokens=1048576 if deepseek else 1000 if os.getenv('GM_CASE')=='undercount' else 20000;gm_rate=300000 if deepseek else 400000;gm_out_rate=1200000 if deepseek else 1000000
    fresh=os.getenv('GM_CASE')=='deepseek-fresh';only=os.getenv('GM_CASE')=='deepseek-only';gone=os.getenv('GM_CASE')=='openai-key-gone'
    def openai_key_removed():expect('GM_openai_key_removed',shared['vault'].handle(shared['vctx'],'revoke',{},shared['vb']),Response(200,{'configured':False}))
    if only:
        # The accepted A01/A02/A14 work stays; the customer's OpenAI key does not.
        openai_key_removed();expect('GM_no_key_at_all_no_sources',binding.proof(gm_key,'fixture-gm-grant','PLANNED'),None)
    if deepseek or gone:
        from internal.vault.deepseek_keys import DeepSeekVaultAdminRepository,DeepSeekCipher
        from internal.skills import deepseek_strategy_transport as ds
        ds_writer=DeepSeekVaultAdminRepository(factory('vault_writer'),DeepSeekCipher(lambda _:b'd'*32,'fixture-v1'),expected_database=pg.DB,enabled=True)
        if not fresh:
         with db('vault_admin_issuer') as c:
            pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.deepseek_vault_admin_grant VALUES(%s,%s,clock_timestamp()+interval '1 hour',true)",(tenant,subject))
        if only:
            # Without an OpenAI key there is no other cap to match, so it is stored,
            # but it is not the cap the customer approved for these sources.
            expect('GM_deepseek_other_cap_stored',ds_writer.handle(shared['vctx'],'rotate',{'apiKey':'ds-synthetic-never-sent-gm','monthlyCapMinor':101},shared['vb']),Response(200,{'configured':True}))
            expect('GM_deepseek_other_cap_no_sources',binding.proof(gm_key,'fixture-gm-grant','PLANNED'),None)
        elif not fresh:expect('GM_deepseek_other_cap_refused',ds_writer.handle(shared['vctx'],'rotate',{'apiKey':'ds-synthetic-never-sent-gm','monthlyCapMinor':101},shared['vb']),Response(403))
        if not fresh:expect('GM_deepseek_key_stored',ds_writer.handle(shared['vctx'],'rotate',{'apiKey':'ds-synthetic-never-sent-gm','monthlyCapMinor':100},shared['vb']),Response(200,{'configured':True}))
    if only:expect('GM_sources_current_with_deepseek_key_only',binding.proof(gm_key,'fixture-gm-grant','PLANNED'),planned)
    if deepseek:
        with admin() as c:openai_ref=vref;vref,ds_generation=c.execute('SELECT key_ref,generation FROM snapshot_v1.deepseek_vault WHERE tenant_id=%s',(tenant,)).fetchone()
        ds_token,ds_price=h('fixture-tokenizer'),h('fixture-price')
        with db('production_provider_approver') as c:
            pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.deepseek_execution_configuration VALUES(%s,%s,%s,%s,%s,clock_timestamp()+interval '1 hour',true)",(tenant,gm_config,ds_token,ds_price,ds.RATE))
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
        'fixture-gm-bound-hold',1,'operating','USD',micro,model,'gpt-primary',provider,'fixture-gm-idem',gm_deadline,expires,expires,expires,gm_tokens,1000,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
    gm_authority_hash=_digest(gm_authority)
    gm_repo=RoleAttemptRepository(factory('role_attempt_runtime'),gm_key,lambda _:gm_job_typed,expected_database=pg.DB,production_mode=True,provider_mode=provider)
    def expected_ev(k,i):
        ref=next(x for x in gm_job_typed.inputs if x.id==i)
        return ApprovedEvidence(tenant,i,ref.digest,expected_raw[ref.kind],True,provider,'fixture-gm-grant')
    pre_coordinator=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
        model_routes={'gpt-primary':frozenset({gm_authority.model})},current=lambda _:gm_authority,evidence=expected_ev,claim=gm_repo.claim,finish=gm_repo.finish,transport=lambda _:None,audit=lambda _:True,enable_gm_strategy_v2=True,provider=provider)
    _,gm_request=pre_coordinator._prepare(gm_key,gm_authority)
    gm_body=ds._payload(gm_request) if deepseek else _payload(gm_request)
    gm_payload=h(gm_body)
    if os.getenv('GM_PLAN_FIXTURE_ONLY')=='yes':
        import gm_fixture_commitment_probe as probe
        def fixture_read_exact(ref):
            # Called only after the actual independently sealed GM reader proof; no customer route.
            if ref.kind in ('versioned_brand_facts','approved_goals_caps'):
                with admin() as c:
                    row=c.execute("""SELECT convert_to(br.payload::text,'UTF8'),convert_to(jsonb_build_object('goals',go.payload,'currency','USD','owner_cap_minor',b.owner_cap_minor,'customer_cap_minor',b.customer_cap_minor,'measured_server_charge_minor',o.server_charge_minor,'period_start',to_char(b.period_start,'YYYY-MM-DD'),'goal_version',b.goal_version)::text,'UTF8')
                     FROM snapshot_v1.gm_evidence_bundle b JOIN profile_v1.profile br ON br.tenant_id=b.tenant_id AND br.kind='brand' AND br.version=b.brand_version
                     JOIN profile_v1.profile go ON go.tenant_id=b.tenant_id AND go.kind='goal' AND go.version=b.goal_version
                     JOIN snapshot_v1.owner_monthly_spend_policy o ON o.period_start=b.period_start WHERE b.tenant_id=%s AND b.subject=%s AND b.job_id=%s""",(tenant,subject,gm_job)).fetchone()
                return bytes(row[0 if ref.kind=='versioned_brand_facts' else 1]) if row else None
            rows=[(sj,gen,digest,actor) for kind,sj,gen,digest,actor in historical_sources if kind==ref.kind and digest==ref.digest]
            if len(rows)!=1:return None
            sj,gen,digest,actor=rows[0]
            return private_read(ExecutionKey(tenant,subject,sj,actor,gen),digest)
        probe.run(admin,db,binding,planned,gm_authority,manifest,content,fixture_read_exact,gm_request.request_sha256,gm_payload,accepted)
        raise SystemExit(0)
    hold_intent=GMHoldIntent(gm_key,'fixture-gm-grant',1,gm_job_hash,seal,planned.source_tuple_sha256,gm_authority_hash)
    expect('GM_no_preapproval_no_hold',hold_adapter.reserve(hold_intent,enabled=True).reason,'stopped')
    with db('production_grant_issuer') as c:
        pg.bind(c,tenant)
        c.execute("""INSERT INTO snapshot_v1.gm_hold_approval
         (tenant_id,subject,job_id,worker_actor,generation,scope_id,scope_generation,seal_sha,source_tuple_sha,job_sha,authority_sha,reservation_id,amount,period_start,model,config_sha,credential_ref,grant_expiry,reservation_expiry,lease_until,provider_owner_ceiling_microusd)
         VALUES(%s,%s,%s,'gm-worker',1,'fixture-gm-grant',1,%s,%s,%s,%s,'fixture-gm-bound-hold',%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
          (tenant,subject,gm_job,seal,planned.source_tuple_sha256,gm_job_hash,gm_authority_hash,cents,period,model,gm_config,vref,expires,expires,expires,micro))
    with db('production_grant_issuer') as c:
        # One provider's model never carries the other one's key reference.
        pg.bind(c,tenant)
        try:c.execute("""INSERT INTO snapshot_v1.gm_hold_approval
         (tenant_id,subject,job_id,worker_actor,generation,scope_id,scope_generation,seal_sha,source_tuple_sha,job_sha,authority_sha,reservation_id,amount,period_start,model,config_sha,credential_ref,grant_expiry,reservation_expiry,lease_until,provider_owner_ceiling_microusd)
         VALUES(%s,%s,%s,'gm-worker',2,'fixture-gm-grant',2,%s,%s,%s,%s,'fixture-gm-crossed',1,%s,%s,%s,%s,%s,%s,%s,10000)""",
          (tenant,subject,gm_job,seal,planned.source_tuple_sha256,gm_job_hash,gm_authority_hash,period,'gpt-approved-test' if deepseek else 'deepseek-flash',gm_config,vref,expires,expires,expires))
        except Exception as exc:expect('GM_model_with_other_provider_key_refused',(exc.sqlstate,exc.diag.constraint_name),('23514','exact_provider_model_ref'));c.rollback()
        else:raise AssertionError('crossed provider')
    def gm_held():
        with admin() as c:return c.execute("SELECT (SELECT held FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'),(SELECT count(*) FROM snapshot_v1.gm_hold_binding WHERE tenant_id=%s)",(tenant,period,tenant)).fetchone()
    a13.second_consent(db,admin,expect,gm_job,model,lambda:hold_adapter.reserve(hold_intent,enabled=True).reason,gm_held)
    expect('GM_changed_seal_no_hold',hold_adapter.reserve(replace(hold_intent,seal_sha=h('changed')),enabled=True).reason,'stopped')
    expect('GM_changed_role_job_no_hold',hold_adapter.reserve(replace(hold_intent,job_sha=h('changed')),enabled=True).reason,'stopped')
    expect('GM_changed_source_tuple_no_hold',hold_adapter.reserve(replace(hold_intent,source_tuple_sha=h('changed')),enabled=True).reason,'stopped')
    expect('GM_no_enable_no_hold',hold_adapter.reserve(hold_intent,enabled=False).reason,'stopped')
    expect('fixture_generic_unbound_hold',budget.reserve(ctx,Request('fixture-gm-generic-hold','operating',period,'USD',1),enabled=True).reason,'reserved')
    generic_vals=dict(shared['vals'],job_id=gm_job,worker_actor='gm-worker',role='GM',skill='marketing-marketing-plan',skill_sha256='ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30',
        envelope_sha256='50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca',role_job_sha256=gm_job_hash,authority_sha256=gm_authority_hash,policy_version='gm-strategy-v2',
        scope_grant_id='fixture-gm-grant',reservation_id='fixture-gm-generic-hold',reserved_microusd=micro,idempotency_key='fixture-gm-idem',model=model,max_input_tokens=gm_tokens,grant_expires_at=expires,reservation_expires_at=expires,lease_until=expires)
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
    def gm_hold_open():
        try:return hold_adapter.reserve(hold_intent,enabled=True).reason in ('reserved','replay')
        except Exception:return False
    a13.downstream(db,admin,expect,'a13_result_gm_hold',gm_hold_open,False,True)
    hold_started=Event()
    def hold_race_revoke():
        with db('production_provider_revoker') as c:
            pg.bind(c,tenant);c.execute("SET LOCAL lock_timeout='10s'")
            c.execute("SET LOCAL application_name='gm-hold-contender-revoker'")
            hold_started.set()
            changed=c.execute("UPDATE snapshot_v1.production_provider_approval SET active=false WHERE tenant_id=%s AND subject=%s AND job_id='"+accepted['A02_market_matrix'][0]+"' AND lease_generation=1",(tenant,subject)).rowcount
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
    a13.unused_role(admin,factory,expect,pg.DB,'GM',gm_key,'fixture-gm-bound-hold',lambda:hold_adapter.reserve(hold_intent,enabled=True).reason)
    with admin() as c:
        expect('one_actual_GM_hold_increment',c.execute("SELECT held FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(tenant,period)).fetchone()[0],before+cents)
        expect('one_exact_binding',c.execute("SELECT reservation_id FROM snapshot_v1.gm_hold_binding WHERE tenant_id=%s AND job_id=%s",(tenant,gm_job)).fetchall(),[('fixture-gm-bound-hold',)])
    actual_vals=dict(generic_vals,reservation_id='fixture-gm-bound-hold',deadline=gm_deadline,authority_sha256=gm_authority_hash)
    with db('production_grant_issuer') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(['%s']*len(_COLUMNS))+")",tuple(actual_vals[k] for k in _COLUMNS))
    with db('production_provider_approver') as c:
        pg.bind(c,tenant)
        c.execute("""INSERT INTO snapshot_v1.production_provider_approval
          (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
          VALUES(%s,%s,%s,1,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))""",
          (tenant,subject,gm_job,gm_authority_hash,gm_authority.model,gm_request.request_sha256,gm_payload,gm_config,vref,gm_tokens,gm_rate,gm_out_rate,micro,expires))
        if deepseek:c.execute('INSERT INTO snapshot_v1.deepseek_approval VALUES(%s,%s,%s,1,%s,%s,to_timestamp(%s),true)',(tenant,subject,gm_job,ds_generation,[e.sha256 for e in gm_request.evidence],expires))
    from internal.runtime.gm_claim import GMClaim
    gm_scope=WorkerScope(tenant,subject,'gm-worker')
    print('gm body bytes',len(gm_body),file=sys.stderr)
    # The canonical ledger counts whole cents: the last cent fits, one more never.
    from datetime import date as _date
    later=_date(period.year+1,period.month,1)
    with admin() as c:
        c.execute("SET session_replication_role=replica")
        c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap,settled,held) VALUES(%s,'operating',%s,'USD',10000,9999,0)",(tenant,later))
    def cent(key,amount):return budget.reserve(ctx,Request(key,'operating',later,'USD',amount),enabled=True).reason
    expect('cent_two_over_cap',cent('fixture-cent-two',2),'limit')
    expect('cent_last_fits',cent('fixture-cent-last',1),'reserved')
    expect('cent_replay_not_charged_twice',cent('fixture-cent-last',1),'replay')
    expect('cent_next_refused',cent('fixture-cent-next',1),'limit')
    with admin() as c:expect('cent_ledger_exact',c.execute("SELECT cap,settled,held FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(tenant,later)).fetchone(),(10000,9999,1))
    gm_claim=GMClaim(factory('role_attempt_runtime'),scope=gm_scope,job_key=gm_job,scope_grant_id='fixture-gm-grant',credential_ref=vref,configuration_sha256=gm_config,expected_database=pg.DB)
    expect('GM_exact_claim_ready',gm_claim.ready() and gm_claim.vault_ready(),True)
    wrong=GMClaim(factory('role_attempt_runtime'),scope=gm_scope,job_key=gm_job,scope_grant_id='wrong-scope',credential_ref=vref,configuration_sha256=gm_config,expected_database=pg.DB)
    expect('GM_wrong_scope_no_claim',wrong.claim(),None)
    a13.downstream(db,admin,expect,'a13_result_gm_claim',gm_claim.claim,None,True)
    from role_worker_supervisor_055 import start_worker
    from internal.runtime.gm_input_bundle import bind_gm_sources
    from internal.runtime.gm_promotion import GMPromotion
    gm_calls=[]
    if not deepseek:resolver_gm=TenantKeyResolver(gm_repo,vcipher,gm_key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    gm_review=ProductionUsageReviewer(factory('production_usage_reviewer'),gm_key,lambda e:Usage(e.input_tokens,e.output_tokens,9),expected_database=pg.DB)
    ids=sorted(x.id for x in gm_job_typed.inputs)
    def loc(tr,en):return {'tr':tr,'en':en}
    reply_v2={'result_schema_version':2,'status':'DRAFT','evidence_ids':ids,'proposed_actions':[{'action':'draft_strategy','artifact_hash':None}],
        'artifact_hashes':[],'confidence':0.75,'blockers':[],'next_task_proposals':[],
        'strategy':{'objective':loc('Organik görünürlüğü değerlendirmek','Evaluate organic visibility'),
          'recommendations':[{'title':loc('Ölçüm kalitesini incele','Review measurement quality'),
            'rationale':loc('Ölçüm boşluklarını doğrula','Confirm measurement gaps'),'channel':'analytics','proposed_work':'improve_measurement','metric':'sessions','horizon':'next_7_days','priority':'high','evidence_ids':ids}],
          'limitations':[loc('Harcama onayı yoktur','No spending approval')]}}
    def send_gm(body,credential,timeout):
        expect('GM_fixture_only_credential',credential,'ds-synthetic-never-sent-gm' if deepseek else 'sk-synthetic-never-sent-a01')
        actual=bind_gm_sources(gm_key,'fixture-gm-grant',binding.resolve,private_read,clock=time.time)
        expect('GM_callback_has_exact_six_private_inputs',actual is not None and _digest(actual.role_job)==gm_job_hash,True)
        gm_calls.append(h(body))
        if deepseek:return json.dumps({'id':'resp_fixture_gm','model':model,'choices':[{'index':0,'finish_reason':'stop','message':{'role':'assistant','content':json.dumps(reply_v2)}}],'usage':{'prompt_tokens':10,'completion_tokens':5,'total_tokens':15}}).encode()
        return json.dumps({'id':'resp_fixture_gm','status':'completed','model':gm_authority.model,'output':[{'type':'message','role':'assistant','status':'completed','content':[{'type':'output_text','text':json.dumps(reply_v2)}]}],'usage':{'input_tokens':10,'output_tokens':5}}).encode()
    if not deepseek:transport_gm=OpenAIResponsesTransport(consume_permit=gm_repo.consume_dispatch,reverify_permit=gm_repo.reverify_dispatch,token_count=lambda *_:100,
        resolve_credential=resolver_gm,verify_usage=gm_review,allowed_models=frozenset({gm_authority.model}),enabled=True,send_once=send_gm)
    if os.getenv('GM_ACTUAL_PROCESS')=='yes':
        from gm_actual_process import GMProcess
        case=os.getenv('GM_CASE','normal')
        if case.removeprefix('deepseek-') in SHARED:case=case.removeprefix('deepseek-')
        def during_tls(process):
            if case=='revoke':
                with db('production_provider_revoker') as c:
                    pg.bind(c,tenant)
                    if c.execute("UPDATE snapshot_v1.production_provider_approval SET active=false WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=1",(tenant,subject,gm_job)).rowcount!=1:raise AssertionError('revoke')
            elif case=='deepseek-approval':
                with db('production_provider_revoker') as c:
                    pg.bind(c,tenant)
                    if c.execute('UPDATE snapshot_v1.deepseek_approval SET active=false WHERE tenant_id=%s AND subject=%s AND job_id=%s',(tenant,subject,gm_job)).rowcount!=1:raise AssertionError('revoke')
            elif case=='deepseek-config':
                with db('production_provider_revoker') as c:
                    pg.bind(c,tenant)
                    if c.execute('UPDATE snapshot_v1.deepseek_execution_configuration SET active=false WHERE tenant_id=%s',(tenant,)).rowcount!=1:raise AssertionError('revoke')
            elif case=='deepseek-key':expect('GM_deepseek_key_removed',ds_writer.handle(shared['vctx'],'revoke',{},shared['vb']),Response(200,{'configured':False}))
            elif case=='openai-key-gone':openai_key_removed()
            elif case=='deepseek-source':shared['revoke_a02']()
            elif case=='mount':process.mount('smarton-gm-authorization',json.dumps({**process.good,'capMicroUSD':9999}))
            elif case=='terminate':process.child.terminate();time.sleep(.5)
            elif case=='expiry':time.sleep(max(0,short-time.time())+1)
            elif case=='db-expiry':
                with admin() as c:
                    c.execute("SET session_replication_role=replica")
                    if c.execute("UPDATE snapshot_v1.production_provider_approval SET expires_at=clock_timestamp()+interval '500 milliseconds' WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,gm_job)).rowcount!=1:raise AssertionError('expiry')
                time.sleep(1)
            elif case=='nologin':
                with admin() as c:c.execute('ALTER ROLE role_attempt_runtime NOLOGIN')
        gm_worker=GMProcess(during_tls=during_tls,after_body=(lambda p:p.child.kill()) if case=='kill' else None,slow=33 if case=='slow' else 0,scope=gm_scope,planned=planned,send=send_gm,expect=expect,calls=gm_calls,master=('smarton-deepseek-vault-master-fixture-v1','d'*32) if deepseek else ('smarton-vault-master-fixture-v1','z'*32),authorization={'provider':provider,'model':gm_authority.model,**({'tokenizerSHA256':ds_token,'pricingSHA256':ds_price} if deepseek else {}),
            'roleJobSHA256':gm_job_hash,'authoritySHA256':gm_authority_hash,'payloadSHA256':gm_payload,'configurationSHA256':gm_config,'credentialRef':vref,
            'approvedInputTokens':gm_tokens,'maxOutputTokens':1000,'inputRate':gm_rate,'outputRate':gm_out_rate,'capMicroUSD':micro,'expiresAt':expires})
    else:
        gm_worker=start_worker('GM',scope=gm_scope,plan=planned,store=store,manifest=manifest,content=content,model=gm_authority.model,
            credential_ref=vref,configuration_sha256=gm_config,cipher=vcipher,synthetic_send=send_gm,expect=expect,gm_private_resolver=private_read,
            gm_approved_job_sha=gm_job_hash,gm_approved_authority_sha=gm_authority_hash,gm_role_job=gm_job_typed)
    if os.getenv('GM_CASE','normal') not in ('normal','recovery','deepseek','first','deepseek-first','deepseek-only','deepseek-fresh'):
        case=os.environ['GM_CASE']
        if case.removeprefix('deepseek-') in SHARED:case=case.removeprefix('deepseek-')
        # case: first result, handshakes, request bodies, attempt state, receipts, draft
        first,shakes,sent,wanted,receipts,drafted={
            'revoke':(Tick.HOLD,1,0,'NOT_SENT',0,False),'mount':(Tick.HOLD,1,0,'NOT_SENT',0,False),'terminate':(Tick.HOLD,1,0,'NOT_SENT',0,False),
            'expiry':(Tick.HOLD,1,0,'NOT_SENT',0,False),'db-expiry':(Tick.HOLD,1,0,'NOT_SENT',0,False),'nologin':(Tick.HOLD,1,0,'PRESEND',0,False),
            **{k:(Tick.HOLD,1,0,'NOT_SENT',0,False) for k in ('deepseek-approval','deepseek-config','deepseek-key','deepseek-source','openai-key-gone')},
            'undercount':(Tick.HOLD,0,0,'NOT_SENT',0,False),'slow':(Tick.HOLD,1,1,'UNKNOWN_EXTERNAL',0,False),'kill':('KILLED',1,1,'PRESEND',0,False),
            'idle':(Tick.HOLD,0,0,None,0,False),'overlap':([Tick.HOLD,Tick.REVIEW_PENDING],1,1,'REVIEW_PENDING',1,True)}[case]
        if case in ('expiry','idle'):
            # idle: too late to claim (less than 15 s of lease left), so the job waits.
            if case=='idle':time.sleep(max(0,expires-14-time.time()))
            short=expires-5 if case=='idle' else int(time.time())+14
            gm_worker.mount('smarton-gm-authorization',json.dumps({**gm_worker.good,'expiresAt':short}))
        if case=='overlap':
            with ThreadPoolExecutor(2) as pool:got=sorted((f.result() for f in [pool.submit(gm_worker.tick) for _ in range(2)]),key=lambda x:x.name)
        else:got=gm_worker.tick()
        expect('GM_'+case+'_result',got,first)
        if case=='idle':
            expect('GM_idle_ends_with_authorization',gm_worker.last,'gm worker: HOLD (authorization ended without work)')
            expect('GM_idle_ends_in_time',short<=time.time()<short+6,True)
        expect('GM_'+case+'_tls_handshakes',gm_worker.handshakes,shakes)
        expect('GM_'+case+'_request_bodies',gm_worker.bodies,sent)
        with admin() as c:
            row=c.execute("SELECT state FROM snapshot_v1.role_attempt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,gm_job)).fetchone();state=row and row[0]
            print('attempt state',case,state,file=sys.stderr);expect('GM_'+case+'_attempt_state',state,wanted)
            expect('GM_'+case+'_hold_kept',c.execute("SELECT count(*) FROM snapshot_v1.reservation WHERE tenant_id=%s AND request_key='fixture-gm-bound-hold'",(tenant,)).fetchone(),(1,))
            expect('GM_'+case+'_receipts',c.execute("SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,gm_job)).fetchone(),(receipts,))
            expect('GM_'+case+'_draft',c.execute("SELECT draft_sha256 IS NOT NULL FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,gm_job)).fetchone(),(drafted,))
        expect('GM_'+case+'_second_start_holds',gm_worker.tick(),Tick.HOLD)
        expect('GM_'+case+'_no_second_connection',(gm_worker.handshakes,gm_worker.bodies),(shakes,sent))
        print(json.dumps({'case':os.environ['GM_CASE'],'passed':len(checks),'failed':0,'attempt_state':state,'request_bodies':sent,'external_provider_calls':0}))
        return
    expect('GM_actual_worker_tick',gm_worker.tick(),Tick.REVIEW_PENDING)
    expect('GM_only_one_synthetic_provider_callback',gm_calls,[gm_payload])
    if deepseek:
        with admin() as c:
            where=" WHERE tenant_id=%s AND subject=%s AND job_id=%s"
            expect('GM_deepseek_dispatch_and_receipt_provider',[c.execute('SELECT provider FROM snapshot_v1.'+n+where,(tenant,subject,gm_job)).fetchall() for n in ('production_dispatch','production_usage_receipt','deepseek_dispatch_binding')],[[('deepseek',)]]*3)
            expect('GM_deepseek_other_jobs_stay_openai',c.execute("SELECT provider,count(*)>=4 FROM snapshot_v1.production_dispatch WHERE job_id<>%s GROUP BY provider",(gm_job,)).fetchall(),[('deepseek' if fresh else 'openai',True)])
        with db('role_attempt_runtime') as c:
            pg.bind(c,tenant);c.execute("SELECT set_config('smarton.attempt_worker','gm-worker',true)")
            expect('GM_deepseek_job_not_on_openai_path',[c.execute('SELECT * FROM snapshot_v1.'+n+'_production_dispatch(%s,%s,%s,%s,1,%s,%s,%s)',(tenant,subject,gm_job,'gm-worker',gm_request.request_sha256,gm_payload,m)).fetchall() for n in ('consume','reverify') for m in (model,'gpt-approved-test')],[[]]*4)
            expect('GM_deepseek_job_gets_no_openai_key',c.execute('SELECT * FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,1,%s,%s)',(tenant,subject,gm_job,'gm-worker',openai_ref,gm_config)).fetchall(),[])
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
    # After GM review-pending promotion, revocations must be reflected
    # in both independent 042 proof and strict integrated GM readiness.
    if os.getenv('GM_CASE','normal') in ('normal','deepseek','deepseek-only','deepseek-fresh'):
        import gm_deepseek_final_case
        gm_deepseek_final_case.run(shared,gm_key,gm_digest,private_read,os.getenv('GM_CASE','normal'))
    else:shared['revoke_a02']()
    sj,sg,rid,sd=accepted['A02_market_matrix']
    expect('strict042_a02_revoked_post_gm',strict_review.accepted(ExecutionKey(tenant,subject,sj,shared['producers']['A02_market_matrix'],sg),'A02_market_matrix',sd),False)
    expect('strict_gm_a02_not_ready_after_revocation',repo.latest(d).body['inputs']['A02_market_matrix']!='READY',True)
    second['revoke_a14']()
    sj,sg,rid,sd=accepted['A14_performance_report']
    expect('strict042_a14_revoked_post_gm',strict_review.accepted(ExecutionKey(tenant,subject,sj,shared['producers']['A14_performance_report'],sg),'A14_performance_report',sd),False)
    expect('strict_gm_a14_not_ready_after_revocation',repo.latest(d).body['inputs']['A14_performance_report']!='READY',True)
    expect('strict_gm_revocation_never_redispatch',gm_worker.tick(),Tick.HOLD)
    expect('still_one_gm_callback',gm_calls,[gm_payload])
    if os.getenv('GM_CASE')=='recovery':
        import gm_recovery_case
        gm_recovery_case.run(expect,start=gm_worker.start)
    print(json.dumps({'actual_pg16':True,'passed':len(checks),'failed':0,'checks':checks,'actual_accepted_role_jobs':4,'synthetic_role_callbacks':4,'synthetic_gm_callbacks':1,'external_provider_calls':0,'gm_sealed':True,'gm_dispatched':True,'gm_six_actual_backlinks':True,'strict042_revocation':True,'canonical_adopted':False}))

if __name__=='__main__':main()
