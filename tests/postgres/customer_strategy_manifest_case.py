"""Disposable PG16 proof of metadata admission only; no provider permit or source authorization."""
import json
from psycopg.types.json import Jsonb
from hashlib import sha256
from pathlib import Path

def run(factory,admin,tenant,subject,key,jobs,login,owner):
    checks=[]
    def check(name,actual,wanted):
        assert actual==wanted,(name,actual,wanted)
        checks.append(name)
    def call(role,stmt,args):
        with factory(role)() as c:
            row=c.execute(stmt,args).fetchone();c.commit();return row[0]
    def h(s):return sha256(s.encode()).hexdigest()
    stages=('A01','A02','A13','A14','GM')
    with admin() as c:ref,generation=c.execute('SELECT key_ref,generation FROM snapshot_v1.deepseek_vault WHERE tenant_id=%s',(tenant,)).fetchone()
    env={stage:dict(provider='deepseek',model='deepseek-flash',config_sha=h('configuration'),credential_ref=ref,credential_generation=generation,source_version_sha=h('version-'+stage),purpose='strategy-draft:'+stage,cap_micro=100) for stage in stages}
    def approve(value,cap=500,s=subject,k=key,delta='10 minutes'):
        return call(owner,"SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+%s::interval,%s,%s)",(s,k,delta,cap,Jsonb(value)))
    def gate(stage='A01',t=tenant,s=subject,k=key,j=None,w=None,cap=100):
        return call(login,"SELECT snapshot_v1.admit_customer_strategy_manifest_stage(%s,%s,%s,%s,%s,%s,%s)",(t,s,k,j or jobs[stage],stage,Jsonb(env[stage] if w is None else w),cap))
    with admin() as c:
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_v1.proposal.sql').read_text(),prepare=False);c.commit()
    check('default_off',gate(),False)
    check('wrong_request',approve(env,k='wrong-request'),False)
    check('wrong_subject',approve(env,s='other-subject'),False)
    check('expired_approval',approve(env,delta='-1 second'),False)
    check('beyond_run',approve(env,delta='5 hours'),False)
    check('missing_stage',approve({k:v for k,v in env.items() if k!='GM'}),False)
    check('sum_above_cap',approve(env,499),False)
    check('wrong_purpose',approve({**env,'A01':{**env['A01'],'purpose':'publish'}}),False)
    check('owner_exact_approval',approve(env),True)
    check('no_overwrite',approve(env),False)
    check('wrong_tenant',gate(t='other-tenant'),False)
    check('wrong_job',gate(j=jobs['A13']),False)
    check('wrong_owner_request',gate(k='wrong'),False)
    check('wrong_source_version',gate(w={**env['A01'],'source_version_sha':h('new-source')}),False)
    check('wrong_credential_generation',gate(w={**env['A01'],'credential_generation':generation+1}),False)
    check('wrong_configuration',gate(w={**env['A01'],'config_sha':h('new-config')}),False)
    check('wrong_model',gate(w={**env['A01'],'model':'wrong-model'}),False)
    check('over_stage_cap',gate(cap=101),False)
    check('a02_before_a01_accepted',gate('A02'),False)
    check('gm_before_sources_accepted',gate('GM'),False)
    with factory(login)() as c:
        denied=c.execute("SELECT NOT has_table_privilege(current_user,'snapshot_v1.role_attempt_grant','INSERT'),NOT has_table_privilege(current_user,'snapshot_v1.production_provider_approval','INSERT'),NOT has_table_privilege(current_user,'snapshot_v1.customer_strategy_manifest','SELECT'),NOT has_function_privilege(current_user,'snapshot_v1.approve_customer_strategy_manifest(text,text,timestamptz,bigint,jsonb)','EXECUTE')").fetchone()
        check('no_broad_authority',denied,(True,True,True,True))
    # Fixture only: alter current envelope expiry then restore the exact value to exercise the actual DB denial.
    with admin() as c:
        expiry=c.execute('SELECT expires_at,approved_at FROM snapshot_v1.customer_strategy_manifest WHERE tenant_id=%s AND subject=%s AND request_key=%s',(tenant,subject,key)).fetchone()
        c.execute("UPDATE snapshot_v1.customer_strategy_manifest SET approved_at=clock_timestamp()-interval '2 seconds',expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,key));c.commit()
    check('elapsed_manifest_denied',gate(),False)
    with admin() as c:
        c.execute("UPDATE snapshot_v1.customer_strategy_manifest SET expires_at=%s,approved_at=%s WHERE tenant_id=%s AND subject=%s AND request_key=%s",(*expiry,tenant,subject,key));c.commit()
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_policy(tenant_id,version,max_minutes,set_by,set_at,valid_until) SELECT tenant_id,version+1,max_minutes,set_by,set_at,valid_until FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s",(tenant,));c.commit()
    check('new_window_version_closes_old_manifest',gate(),False)
    with admin() as c:c.execute('DELETE FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s AND version=2',(tenant,));c.commit()
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute('UPDATE snapshot_v1.deepseek_vault SET generation=generation+1 WHERE tenant_id=%s',(tenant,));c.commit()
    check('actual_vault_generation_rotation_denied',gate(),False)
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute('UPDATE snapshot_v1.deepseek_vault SET generation=%s WHERE tenant_id=%s',(generation,tenant));c.commit()
    check('exact_stage_admitted',gate(),True)
    check('stage_replay_denied',gate(),False)
    check('owner_revocation',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(subject,key)),True)
    check('next_stage_after_revoke',gate('A13'),False)
    with admin() as c:
        check('one_receipt_no_provider_rows',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_used),(SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_provider_approval)").fetchone(),(1,0,0))
    print(json.dumps({'manifest_metadata_pg16':True,'passed':len(checks),'checks':checks,'execution_authorized':False,'external_provider_calls':0}),flush=True)
