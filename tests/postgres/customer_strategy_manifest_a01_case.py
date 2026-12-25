"""Disposable A01 derivation from independently approved exact plan; no provider dispatch."""
import json,copy
from hashlib import sha256
from psycopg.types.json import Jsonb
from pathlib import Path
from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.runtime.worker_authority import _reviewed
from internal.runtime.a01_atomic_hold import A01AtomicHold
import w07_service_harness as pg
import customer_run_case as customer
import role_provider_055 as rp

def run(factory,db,admin,tenant,subject,key,job,plan,a,vals,vref,period):
    tests=[]
    def check(name,actual,wanted):
        assert actual==wanted,(name,actual,wanted)
        tests.append(name)
    def h(s):return sha256(s.encode()).hexdigest()
    def call(role,stmt,args):
        with factory(role)() as c:
            v=c.execute(stmt,args).fetchone()[0];c.commit();return v
    assert rp.PROVIDER=='deepseek'
    migration=Path(__file__).resolve().parents[2]/'internal/db'
    with admin() as c:
        customer._logins(c,('customer_strategy_manifest_gate',))
        for name in ('customer_strategy_manifest_v1.proposal.sql','customer_strategy_manifest_a01_derivation.proposal.sql'):
            c.execute((migration/name).read_text(),prepare=False);c.commit()
    contract,content=_reviewed()
    _,request=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:None,evidence=plan.planned,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True,provider=rp.PROVIDER)._prepare(key,a)
    config=h('fixture-config')
    with db('production_provider_approver') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.deepseek_execution_configuration VALUES(%s,%s,%s,%s,%s,clock_timestamp()+interval '1 hour',true)",(tenant,config,rp.TOKENIZER,rp.PRICE,rp.ds.RATE));c.commit()
    execution={'grant':vals,'provider':{'request_sha256':request.request_sha256,'payload_sha256':sha256(rp._payload(request)).hexdigest(),'evidence_sha256':[x.sha256 for x in request.evidence]}}
    with admin() as c:
        gen=c.execute('SELECT generation FROM snapshot_v1.deepseek_vault WHERE tenant_id=%s',(tenant,)).fetchone()[0]
        source=c.execute("""SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at) ORDER BY a.receipt_id)::text,'UTF8')),'hex')
         FROM snapshot_v1.a01_public_approval a JOIN snapshot_v1.a01_public_snapshot v USING(tenant_id,subject,receipt_id)
         WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(%s,%s,%s,1)""",(tenant,subject,key.job_id)).fetchone()[0]
        commit=c.execute("SELECT encode(sha256(convert_to(%s::jsonb::text,'UTF8')),'hex')",(Jsonb(execution),)).fetchone()[0]
    root=customer._run['key']
    env={stage:dict(provider='deepseek',model='deepseek-flash',config_sha=config,credential_ref=vref,credential_generation=gen,source_version_sha=(source if stage=='A01' else h('future-'+stage)),purpose='strategy-draft:'+stage,cap_micro=10000) for stage in ('A01','A02','A13','A14','GM')}
    env['A01']['execution_plan_sha']=commit
    def phase(which,w=None,p=None):
        return call('customer_strategy_manifest_gate','SELECT snapshot_v1.'+which+'_manifest_a01(%s,%s,%s,%s,%s,%s)',(tenant,subject,root,key.job_id,Jsonb(w or env['A01']),Jsonb(p or execution)))
    def counts():
        with admin() as c:return c.execute("SELECT (SELECT count(*) FROM snapshot_v1.a01_hold_approval),(SELECT count(*) FROM snapshot_v1.a01_hold_binding),(SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.deepseek_approval),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone()
    check('default_off_prepare',phase('prepare'),False)
    check('independent_owner_exact_manifest',call('customer_strategy_limit_admin',"SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+interval '5 minutes',50000,%s)",(subject,root,Jsonb(env))),True)
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(tenant,subject));c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_gate_binding VALUES('customer_strategy_manifest_gate',%s,%s,%s)",(tenant,subject,root));c.commit()
    check('derive_before_hold_denied',phase('derive'),False)
    forged=copy.deepcopy(execution);forged['grant']['reserved_microusd']=20000
    check('forged_plan_or_cap_denied',phase('prepare',p=forged),False)
    check('forged_source_digest_denied',phase('prepare',w={**env['A01'],'source_version_sha':h('other')}),False)
    check('forged_credential_denied',phase('prepare',w={**env['A01'],'credential_generation':gen+1}),False)
    with admin() as c:c.execute('UPDATE snapshot_v1.deepseek_execution_configuration SET active=false WHERE tenant_id=%s AND configuration_sha256=%s',(tenant,config));c.commit()
    check('actual_config_revoked_denied',phase('prepare'),False)
    with admin() as c:
        c.execute('UPDATE snapshot_v1.deepseek_execution_configuration SET active=true WHERE tenant_id=%s AND configuration_sha256=%s',(tenant,config));c.commit()
        receipt=c.execute('SELECT receipt_id FROM snapshot_v1.a01_public_approval WHERE tenant_id=%s AND subject=%s ORDER BY receipt_id LIMIT 1',(tenant,subject)).fetchone()[0]
        c.execute('INSERT INTO snapshot_v1.a01_public_revocation(tenant_id,subject,receipt_id) VALUES(%s,%s,%s)',(tenant,subject,receipt));c.commit()
    check('actual_source_revoked_denied',phase('prepare'),False)
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute('DELETE FROM snapshot_v1.a01_public_revocation WHERE tenant_id=%s AND subject=%s AND receipt_id=%s',(tenant,subject,receipt));c.commit()
        c.execute('UPDATE snapshot_v1.deepseek_vault SET generation=generation+1 WHERE tenant_id=%s',(tenant,));c.commit()
    check('actual_vault_rotated_denied',phase('prepare'),False)
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute('UPDATE snapshot_v1.deepseek_vault SET generation=%s WHERE tenant_id=%s',(gen,tenant));c.commit()
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_policy SELECT tenant_id,version+1,max_minutes,set_by,set_at,valid_until FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s",(tenant,));c.commit()
    check('actual_window_changed_denied',phase('prepare'),False)
    with admin() as c:c.execute('DELETE FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s AND version=2',(tenant,));c.commit()
    check('all_negative_no_authority',counts(),(0,0,0,0,0,0))
    check('canonical_hold_approval_derived',phase('prepare'),True)
    check('prepare_replay_denied',phase('prepare'),False)
    check('still_no_provider_before_reservation',counts(),(1,0,0,0,0,0))
    check('derive_rejects_unbound_hold',phase('derive'),False)
    check('canonical_atomic_hold_reserved',A01AtomicHold(factory('a01_hold_writer'),expected_database=pg.DB).reserve(plan,enabled=True).reason,'reserved')
    check('canonical_bound_hold_present',counts(),(1,1,0,0,0,0))
    check('derive_exact_attempt_and_provider_rows',phase('derive'),True)
    check('derive_replay_denied',phase('derive'),False)
    check('one_each_no_dispatch',counts(),(1,1,1,1,1,0))
    with admin() as c:
        row=c.execute("SELECT g.role_job_sha256,g.authority_sha256,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref,d.credential_generation,d.evidence_sha256 FROM snapshot_v1.role_attempt_grant g JOIN snapshot_v1.production_provider_approval p USING(tenant_id,subject,job_id,lease_generation) JOIN snapshot_v1.deepseek_approval d USING(tenant_id,subject,job_id,lease_generation) WHERE g.job_id=%s",(key.job_id,)).fetchone()
        check('every_derived_digest_and_provider_field_exact',row,(vals['role_job_sha256'],vals['authority_sha256'],request.request_sha256,execution['provider']['payload_sha256'],config,vref,gen,execution['provider']['evidence_sha256']))
        check('send_fence_installed',c.execute("SELECT tgenabled FROM pg_trigger WHERE tgname='manifest_a01_dispatch_stopped' AND tgrelid='snapshot_v1.production_dispatch'::regclass").fetchone()[0],'O')
    print(json.dumps({'manifest_a01_pg16':True,'passed':len(tests),'checks':tests,'canonical_hold_rows':1,'canonical_attempt_grant_rows':1,'canonical_provider_approval_rows':1,'external_provider_calls':0,'dispatch_rows':0,'execution_authorized':False}),flush=True)
