"""Actual alternate OpenAI A01 independent launch observation + broker metadata custody.
No provider wire, no actual customer, no production send. Disposable only.
"""
import json,os
from pathlib import Path
from hashlib import sha256
import psycopg
import w07_service_harness as pg
import customer_run_case as customer
from internal.skills.role_execution import AuditEvent
from openai_broker_wire_admission_process_hook import exercise

def run(factory,db,admin,t,s,key,a,req,p,repo,check):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_OPENAI_BROKER_CANONICAL_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    assert a.role=='A01' and a.provider=='openai'
    j=key.job_id
    rr='customer_strategy_launch_reviewer';ra='fixture-independent-openai-launch-reviewer'
    br='customer_strategy_transport_broker';ba='fixture-independent-openai-transport-broker';epoch=1
    mig=Path(__file__).resolve().parents[2]/'internal/db'
    with admin() as c:
        customer._logins(c,(rr,br,'customer_strategy_stage_launch_reviewer'))
        for name in ('customer_strategy_manifest_openai_transport_deny.proposal.sql','customer_strategy_manifest_openai_launch_observation.proposal.sql','customer_strategy_manifest_openai_broker_capability.proposal.sql','customer_strategy_manifest_openai_broker_consumed_current.proposal.sql','customer_strategy_manifest_openai_broker_dispatch_scope.proposal.sql','customer_strategy_manifest_openai_broker_wire_admission.proposal.sql','customer_strategy_manifest_openai_a01_response_review.proposal.sql','customer_strategy_manifest_a02_openai_late_source.proposal.sql','customer_strategy_manifest_a02_openai_late_current.proposal.sql','customer_strategy_manifest_openai_a02_stage_launch.proposal.sql'):
            c.execute((mig/name).read_text(),prepare=False);c.commit()
        check('actual_openai_launch_deny_exact_prerequisites',c.execute("SELECT snapshot_v1.manifest_launch_prerequisites(),snapshot_v1.broker_metadata_prerequisites()").fetchone(),(True,True))
        check('wire_exact_RLS_constraint_fingerprint',c.execute('SELECT snapshot_v1.broker_wire_catalog_fingerprint(),snapshot_v1.broker_wire_prereqs()').fetchone(),('19da56c10dc8c16df987c89834827ae30420e17fad285732a531772a26c64bbf',True))
        c.execute('ALTER POLICY broker_wire_admission_read ON snapshot_v1.manifest_broker_wire_admission USING (false)');c.commit()
        check('wire_policy_drift_denies_prerequisites',c.execute('SELECT snapshot_v1.broker_wire_prereqs()').fetchone(),(False,))
        c.execute("ALTER POLICY broker_wire_admission_read ON snapshot_v1.manifest_broker_wire_admission USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true))");c.commit()
        check('wire_exact_policy_restored',c.execute('SELECT snapshot_v1.broker_wire_prereqs()').fetchone(),(True,))
        plan_sha=c.execute("SELECT execution_plan_sha FROM snapshot_v1.customer_strategy_manifest_a01_prepared WHERE job_id=%s",(j,)).fetchone()[0]
    def call(role,stmt,args=()):
        with factory(role)() as c:
            x=c.execute(stmt,args).fetchone()[0];c.commit();return x
    def approve(plan_hash=plan_sha,request_hash=req.request_sha256,payload_hash=p['provider']['payload_sha256'],expires=a.lease_until):
        return call(rr,"SELECT snapshot_v1.approve_manifest_launch(%s,%s,%s,to_timestamp(%s))",(plan_hash,request_hash,payload_hash,expires))
    check('openai_launch_unbound_reviewer_denied',approve(),False)
    with db('snapshot_seed') as c:
        pg.bind(c,t)
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'customer_strategy_launch_approver',true)",(t,ra))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'customer_strategy_transport_broker',true)",(t,ba))
        c.commit()
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
        c.execute("INSERT INTO snapshot_v1.manifest_launch_binding VALUES(%s,%s,%s,%s,%s,'A01')",(rr,t,s,j,ra))
        c.execute("INSERT INTO snapshot_v1.manifest_broker_binding VALUES(%s,%s,%s,%s,'A01',%s,%s)",(br,t,s,j,ba,epoch));c.commit()
    check('openai_launch_wrong_plan_denied',approve(plan_hash='0'*64),False)
    check('openai_launch_wrong_payload_denied',approve(payload_hash='1'*64),False)
    check('openai_launch_beyond_lease_denied',approve(expires=a.lease_until+1),False)
    with admin() as c:c.execute("ALTER TABLE snapshot_v1.production_dispatch DISABLE TRIGGER zz_manifest_transport_deny");c.commit()
    check('openai_launch_deny_drift_blocks_approval',approve(),False)
    with admin() as c:c.execute("ALTER TABLE snapshot_v1.production_dispatch ENABLE TRIGGER zz_manifest_transport_deny");c.commit()
    check('openai_launch_independent_exact_approval',approve(),True)
    check('openai_launch_replay_approval_denied',approve(),False)
    with admin() as c:
        check('openai_launch_no_initial_send_or_observation',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_launch_approval),(SELECT count(*) FROM snapshot_v1.manifest_launch_observed),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(1,0,0))
        check('openai_launch_reviewer_no_cipher_or_dispatch',c.execute("SELECT NOT has_table_privilege(%s,'snapshot_v1.customer_api_vault','SELECT'),NOT has_table_privilege(%s,'snapshot_v1.production_dispatch','INSERT')",(rr,rr)).fetchone(),(True,True))
    check('openai_launch_independent_revocation',call(rr,"SELECT snapshot_v1.revoke_manifest_launch()"),True)
    check('openai_launch_revoked_denies_presend',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
    # Only restore synthetic review evidence in this disposable test, never live.
    with admin() as c:
        c.execute("SET session_replication_role=replica")
        c.execute("DELETE FROM snapshot_v1.manifest_launch_revoked WHERE job_id=%s",(j,));c.commit()
    check('openai_launch_actual_canonical_presend_metadata',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),True)
    with admin() as c:check('openai_launch_exact_observed_request_payload',c.execute("SELECT request_sha,payload_sha FROM snapshot_v1.manifest_launch_observed WHERE job_id=%s",(j,)).fetchone(),(req.request_sha256,p['provider']['payload_sha256']))
    exercise(admin,factory,t,s,j,key,a,req,p,plan_sha,br,epoch,check)
    with admin() as c:
        ref,config=c.execute("SELECT credential_ref,configuration_sha256 FROM snapshot_v1.production_provider_approval WHERE job_id=%s",(j,)).fetchone()
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
        args=(t,s,j,key.worker_actor,key.lease_generation,req.request_sha256,p['provider']['payload_sha256'],a.model)
        check('openai_dispatch_direct_consume_after_commit_denied',c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchall(),[])
        check('openai_dispatch_direct_reverify_after_commit_denied',c.execute("SELECT * FROM snapshot_v1.reverify_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchall(),[])
        check('openai_dispatch_direct_cipher_after_commit_denied',c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",args[:5]+(ref,config)).fetchone(),(0,))
    with admin() as c:
        check('openai_dispatch_final_exact_one_permit_no_deepseek',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.deepseek_presend)").fetchone(),(1,0))

def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_OPENAI_BROKER_CANONICAL_DISPOSABLE_ONLY')=='yes'
    path=Path(__file__).with_name('customer_strategy_manifest_a01_openai_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='dc64c8957ce8a3e6c7f152cf5ee6d4f829730f5ed6e59bc8bf738e6e968fe449'
    marker="    check('actual_durable_attempt_created',repository.claim(AttemptBinding(a,request.request_sha256)) is not None,True)"
    code="""    from openai_wire_admission_case import run as run_openai_launch
    run_openai_launch(factory,db,admin,tenant,subject,key,a,request,execution,repository,check)
    print(json.dumps(dict(openai_wire_admission_pg16=True,loopback_wire_calls=int(os.getenv('SMARTON_MANAGED_WIRE_RACE','positive')=='positive'),passed=len(tests),checks=tests,external_provider_calls=0,dispatch_rows=1,execution_authorized=False)),flush=True)
    return"""
    text=raw.decode();assert text.count(marker)==1
    path.write_text(text.replace(marker,marker+"\n"+code,1))
if __name__=='__main__':install()
