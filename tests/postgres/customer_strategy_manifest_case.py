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
    migrations=Path(__file__).resolve().parents[2]/'internal/db'
    up=(migrations/'customer_strategy_manifest_v1.proposal.sql').read_text()
    down=(migrations/'customer_strategy_manifest_v1_down.proposal.sql').read_text()
    with admin() as c:
        c.execute(up,prepare=False);c.commit()
        c.execute(down,prepare=False);c.commit()
        check('empty_rollback_removes_objects',c.execute("SELECT to_regclass('snapshot_v1.customer_strategy_manifest') IS NULL,to_regclass('snapshot_v1.customer_strategy_manifest_gate_binding') IS NULL,to_regprocedure('snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint)') IS NULL").fetchone(),(True,True,True))
        c.execute(up,prepare=False);c.commit()
    check('default_off',gate(),False)
    check('wrong_request',approve(env,k='wrong-request'),False)
    check('wrong_subject',approve(env,s='other-subject'),False)
    check('expired_approval',approve(env,delta='-1 second'),False)
    check('beyond_run',approve(env,delta='5 hours'),False)
    check('missing_stage',approve({k:v for k,v in env.items() if k!='GM'}),False)
    check('sum_above_cap',approve(env,499),False)
    check('wrong_purpose',approve({**env,'A01':{**env['A01'],'purpose':'publish'}}),False)
    def remove_map(stage):
        with admin() as c:
            c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,request_key,stage)=(%s,%s,%s,%s)",(tenant,subject,key,stage));c.commit()
    def restore_map(stage):
        with admin() as c:c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job VALUES(%s,%s,%s,%s,%s)",(tenant,subject,jobs[stage],key,stage));c.commit()
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_policy(tenant_id,version,max_minutes,set_by,set_at,valid_until) SELECT tenant_id,version+1,max_minutes,set_by,set_at,valid_until FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s",(tenant,));c.commit()
    check('stale_window_before_owner_approval',approve(env),False)
    remove_map('GM')
    check('stale_window_missing_gm_before_approval',approve(env),False)
    restore_map('GM')
    with admin() as c:c.execute('DELETE FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s AND version=2',(tenant,));c.commit()
    remove_map('A14')
    check('incomplete_map_before_owner_approval',approve(env),False)
    restore_map('A14')
    with admin() as c:
        q=c.execute('SELECT expires_at,active FROM snapshot_v1.queue_grant WHERE tenant_id=%s AND subject=%s',(tenant,subject)).fetchone()
        c.execute("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()+interval '1 minute' WHERE tenant_id=%s AND subject=%s",(tenant,subject));c.commit()
    check('shortened_grant_before_approval',approve(env),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_grant SET active=false,expires_at=%s WHERE tenant_id=%s AND subject=%s",(q[0],tenant,subject));c.commit()
    check('revoked_grant_before_approval',approve(env),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_grant SET active=%s WHERE tenant_id=%s AND subject=%s",(q[1],tenant,subject));c.commit()
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute("UPDATE snapshot_v1.customer_strategy_principal SET active=false WHERE duty='START'");c.commit()
    check('revoked_start_enrollment_before_approval',approve(env),False)
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute("UPDATE snapshot_v1.customer_strategy_principal SET active=true WHERE duty='START'");c.commit()
        c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s",(tenant,subject));c.commit()
    check('viewer_revoked_before_approval',approve(env),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject=%s",(tenant,subject));c.commit()
    check('owner_exact_approval',approve(env),True)
    check('no_overwrite',approve(env),False)
    check('approved_but_gate_not_bound',gate(),False)
    def bind(role,t=tenant,s=subject,k=key):
        with factory(role)() as c:
            c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
            c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_gate_binding VALUES(%s,%s,%s,%s)",(login,t,s,k));c.commit()
    import psycopg
    for role in (login,owner):
        try:bind(role)
        except psycopg.errors.InsufficientPrivilege:check('bind_denied_'+role,True,True)
        else:raise AssertionError('unauthorized binding accepted')
    bind('snapshot_owner')
    try:bind('snapshot_owner')
    except psycopg.errors.UniqueViolation:check('offline_binding_cannot_replace',True,True)
    else:raise AssertionError('second binding accepted')
    # Disposable adversarial fixtures: plant another fully mapped run with the same exact envelope, and a cross-tenant row.
    # Same-tenant copy is approved by the actual bound owner API. Cross-tenant row is deliberately planted by fixture admin only,
    # not a claim that the single current owner principal can authorize the other tenant.
    def other_run(t,k):
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            if t!=tenant:
                c.execute("INSERT INTO snapshot_v1.customer_strategy_run_policy SELECT %s,version,max_minutes,set_by,set_at,valid_until FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s",(t,tenant))
                c.execute("INSERT INTO snapshot_v1.customer_strategy_limit SELECT %s,version,max_open,max_day,set_by,set_at,valid_until FROM snapshot_v1.customer_strategy_limit WHERE tenant_id=%s",(t,tenant))
            c.execute("INSERT INTO snapshot_v1.customer_strategy_request SELECT %s,subject,%s,requested_at,valid_until FROM snapshot_v1.customer_strategy_request WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,k,tenant,subject,key))
            c.execute("INSERT INTO snapshot_v1.customer_strategy_run SELECT %s,subject,%s,operator,policy_version,minutes,started_at,deadline FROM snapshot_v1.customer_strategy_run WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,k,tenant,subject,key))
            new_jobs={}
            for stage in stages:
                job=c.execute('SELECT snapshot_v1.customer_strategy_stage_key(%s,%s)',(k,stage)).fetchone()[0]
                new_jobs[stage]=job
                c.execute("INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,created_at,deadline) SELECT %s,subject,%s,created_at,deadline FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,job,tenant,subject,jobs[stage]))
                c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job VALUES(%s,%s,%s,%s,%s)",(t,subject,job,k,stage))
            if t!=tenant:
                c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest SELECT %s,subject,%s,owner_actor,operator_actor,run_policy_version,limit_version,expires_at,total_cap_micro,envelope,approved_at FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,k,tenant,subject,key))
            c.commit()
        return new_jobs
    other='b'*48;other_jobs=other_run(tenant,other)
    check('same_tenant_other_run_has_owner_envelope',approve(env,k=other),True)
    check('known_valid_same_tenant_other_run_denied',gate(k=other,j=other_jobs['A01']),False)
    third='c'*48;foreign_jobs=other_run('Çam',third)
    check('known_cross_tenant_envelope_denied',gate(t='Çam',k=third,j=foreign_jobs['A01']),False)
    with admin() as c:
        check('both_foreign_envelopes_present',c.execute('SELECT count(*) FROM snapshot_v1.customer_strategy_manifest WHERE request_key IN (%s,%s) AND envelope=%s',(other,third,Jsonb(env))).fetchone()[0],2)
        # Remove the fixture-only second and foreign records before subsequent current-policy tests.
        c.execute('SET session_replication_role=replica')
        for t,k,j in ((tenant,other,other_jobs),('Çam',third,foreign_jobs)):
            c.execute('DELETE FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)',(t,subject,k))
            c.execute('DELETE FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)',(t,subject,k))
            c.execute('DELETE FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=ANY(%s)',(t,subject,list(j.values())))
            c.execute('DELETE FROM snapshot_v1.customer_strategy_run WHERE (tenant_id,subject,request_key)=(%s,%s,%s)',(t,subject,k))
            c.execute('DELETE FROM snapshot_v1.customer_strategy_request WHERE (tenant_id,subject,request_key)=(%s,%s,%s)',(t,subject,k))
        c.execute("DELETE FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id='Çam'")
        c.execute("DELETE FROM snapshot_v1.customer_strategy_limit WHERE tenant_id='Çam'");c.commit()
    check('wrong_tenant',gate(t='other-tenant'),False)
    check('wrong_job',gate(j=jobs['A13']),False)
    check('wrong_owner_request',gate(k='wrong'),False)
    check('wrong_source_version',gate(w={**env['A01'],'source_version_sha':h('new-source')}),False)
    check('wrong_credential_generation',gate(w={**env['A01'],'credential_generation':generation+1}),False)
    check('wrong_configuration',gate(w={**env['A01'],'config_sha':h('new-config')}),False)
    check('wrong_model',gate(w={**env['A01'],'model':'wrong-model'}),False)
    check('over_stage_cap',gate(cap=101),False)
    remove_map('A01')
    check('a02_missing_mapped_predecessor_denied',gate('A02'),False)
    restore_map('A01')
    remove_map('A13')
    check('a14_missing_mapped_predecessor_denied',gate('A14'),False)
    restore_map('A13')
    remove_map('GM')
    check('a01_missing_mapped_gm_denied',gate(),False)
    restore_map('GM')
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
    with admin() as c:
        c.execute("GRANT SELECT ON snapshot_v1.customer_strategy_manifest TO customer_strategy_manifest_gate");c.commit()
    check('gate_direct_table_acl_drift_denied',gate(),False)
    with admin() as c:
        c.execute("REVOKE SELECT ON snapshot_v1.customer_strategy_manifest FROM customer_strategy_manifest_gate")
        c.execute("GRANT EXECUTE ON FUNCTION snapshot_v1.customer_strategy_manifest_valid(jsonb,bigint) TO customer_strategy_manifest_gate");c.commit()
    check('gate_function_acl_drift_denied',gate(),False)
    with admin() as c:c.execute("REVOKE EXECUTE ON FUNCTION snapshot_v1.customer_strategy_manifest_valid(jsonb,bigint) FROM customer_strategy_manifest_gate");c.commit()
    check('exact_stage_admitted',gate(),True)
    check('stage_replay_denied',gate(),False)
    check('owner_revocation',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(subject,key)),True)
    check('next_stage_after_revoke',gate('A13'),False)
    with admin() as c:
        check('one_receipt_no_provider_rows',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_used),(SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_provider_approval)").fetchone(),(1,0,0))
    with admin() as c:
        before=c.execute("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_gate_binding),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_used),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_revoked)").fetchone()
        try:c.execute(down,prepare=False)
        except psycopg.errors.RaiseException as exc:
            check('populated_rollback_refused',exc.diag.message_primary,'customer strategy manifest evidence exists');c.rollback()
        else:raise AssertionError('populated manifest rollback succeeded')
        check('populated_rollback_retains_all_evidence',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_gate_binding),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_used),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_revoked)").fetchone(),before)
    print(json.dumps({'manifest_metadata_pg16':True,'passed':len(checks),'checks':checks,'execution_authorized':False,'external_provider_calls':0}),flush=True)
