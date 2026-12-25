"""Actual deferred A14 CLAIMED -> independent per-job launch -> PRESEND metadata only."""
import os,sys,time
from pathlib import Path
from hashlib import sha256
import psycopg
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
import customer_run_case as customer
from internal.skills.role_execution import AuditEvent
from internal.skills.role_attempts import RoleAttemptRepository

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A14_STAGE_LAUNCH_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'

def run(factory,admin,t,s,root,key,a,req,p,repo,attempt,c_ref,check):
    safety();j=key.job_id;ep=2
    reviewer='customer_strategy_a14_stage_launch_reviewer';actor='fixture-independent-stage-a14-launch'
    def old_a01(c):
        return tuple(c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1."+name+" x").fetchone()[0] for name in ('manifest_launch_binding','manifest_launch_approval','manifest_launch_observed','manifest_broker_binding','manifest_broker_request','manifest_broker_consumed','manifest_broker_wire_admission','manifest_broker_response_observed','manifest_broker_response_reviewed','manifest_stage_launch_binding','manifest_stage_launch_approval','manifest_stage_launch_revoked','manifest_stage_launch_observed','manifest_a13_stage_launch_binding','manifest_a13_stage_launch_approval','manifest_a13_stage_launch_observed','manifest_a13_stage_broker_binding','manifest_a13_stage_broker_request','manifest_a13_stage_broker_consumed','production_usage_receipt','artifact_receipt'))
    with admin() as c:
        before=old_a01(c);wire_fp=c.execute("SELECT snapshot_v1.broker_wire_catalog_fingerprint()").fetchone()[0]
        check('stage_A14_actual_claimed_predecessor_scope',c.execute("SELECT state,attempt_id,request_sha256 FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone(),('CLAIMED',attempt.attempt_id,req.request_sha256))
        plan_sha,source_sha,marker=c.execute("SELECT l.execution_plan_sha,l.source_sha,m.envelope->'A14'->>'source_version_sha' FROM snapshot_v1.manifest_a14_late_source l JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key) WHERE l.job_id=%s",(j,)).fetchone()
        p=c.execute("SELECT execution_plan FROM snapshot_v1.customer_strategy_manifest_a14_plan WHERE job_id=%s",(j,)).fetchone()[0]
        customer._logins(c,(reviewer,))
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a14_stage_launch.proposal.sql').read_text(),prepare=False);c.commit()
        check('stage_A14_new_actual_catalog_pins',c.execute("SELECT snapshot_v1.a14_stage_launch_prereqs(),snapshot_v1.broker_metadata_prerequisites(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.managed_a01_response_prereqs()").fetchone(),(True,)*4)
        check('stage_A14_new_reviewer_no_raw_or_old_singleton_access',c.execute("SELECT NOT has_table_privilege(%s,'snapshot_v1.manifest_a14_stage_launch_approval','INSERT'),NOT has_table_privilege(%s,'snapshot_v1.manifest_a14_late_source','SELECT'),NOT has_function_privilege(%s,'snapshot_v1.approve_manifest_launch(text,text,text,timestamptz)','EXECUTE'),NOT has_function_privilege('customer_strategy_launch_reviewer','snapshot_v1.approve_stage_a14_launch(text,text,text,bigint,text,text,text,text,timestamptz)','EXECUTE')",(reviewer,reviewer,reviewer)).fetchone(),(True,)*4)
        check('stage_A14_A02_reviewer_no_A14_grant',c.execute("SELECT NOT has_function_privilege('customer_strategy_stage_launch_reviewer','snapshot_v1.approve_stage_a14_launch(text,text,text,bigint,text,text,text,text,timestamptz)','EXECUTE'),NOT has_function_privilege(%s,'snapshot_v1.approve_stage_a02_launch(text,text,text,bigint,text,text,text,text,timestamptz)','EXECUTE')",(reviewer,)).fetchone(),(True,True))
    check('stage_A14_no_independent_launch_presend_HOLD',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
    def call(role,statement,args):
        with factory(role)() as c:
            result=c.execute(statement,args).fetchone()[0];c.commit();return result
    def approve(tv=t,sv=s,jv=j,epoch=ep,plan=plan_sha,source=source_sha,request=req.request_sha256,payload=p['provider']['payload_sha256'],expires=a.lease_until):
        return call(reviewer,'SELECT snapshot_v1.approve_stage_a14_launch(%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))',(tv,sv,jv,epoch,plan,source,request,payload,expires))
    check('stage_A14_unbound_reviewer_denied',approve(),False)
    with factory('snapshot_seed')() as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'customer_strategy_launch_approver',true)",(t,actor));c.commit()
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.a14_stage_launch_job',%s,true)",(t,s,j))
        c.execute("INSERT INTO snapshot_v1.manifest_a14_stage_launch_binding VALUES(%s,%s,%s,%s,'A14',%s,1,%s,%s)",(t,s,root,j,ep,reviewer,actor));c.commit()
    check('stage_A14_cross_tenant_denied',approve(tv='Çam'),False)
    check('stage_A14_cross_subject_denied',approve(sv='Other'),False)
    check('stage_A14_wrong_job_denied',approve(jv='other-job'),False)
    check('stage_A14_wrong_epoch_denied',approve(epoch=ep+1),False)
    check('stage_A14_wrong_plan_denied',approve(plan='0'*64),False)
    check('stage_A14_original_marker_not_source_denied',approve(source=marker),False)
    check('stage_A14_wrong_source_denied',approve(source='1'*64),False)
    check('stage_A14_wrong_request_denied',approve(request='2'*64),False)
    check('stage_A14_wrong_payload_denied',approve(payload='3'*64),False)
    check('stage_A14_beyond_lease_denied',approve(expires=a.lease_until+1),False)
    check('stage_A14_actual_independent_job_epoch_approval',approve(),True)
    check('stage_A14_approval_replay_denied',approve(),False)
    with admin() as c:
        check('stage_A14_actual_source_not_initial_marker',c.execute("SELECT stage,epoch,reviewer_actor,source_sha,attempt_id,request_sha,payload_sha FROM snapshot_v1.manifest_a14_stage_launch_approval WHERE job_id=%s",(j,)).fetchone(),('A14',ep,actor,source_sha,attempt.attempt_id,req.request_sha256,p['provider']['payload_sha256']))
        check('stage_A14_no_observation_before_presend',c.execute("SELECT count(*) FROM snapshot_v1.manifest_a14_stage_launch_observed WHERE job_id=%s",(j,)).fetchone()[0],0)
    # Disposable tamper negative: remove both mutable mapping and plan while immutable
    # owner manifest and real isolated attempt survive; deterministic stage identity holds.
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute("CREATE TEMP TABLE a14_launch_saved_map AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE job_key=%s",(j,))
        c.execute("CREATE TEMP TABLE a14_launch_saved_plan AS SELECT * FROM snapshot_v1.customer_strategy_manifest_a14_plan WHERE job_id=%s",(j,))
        c.execute("DELETE FROM snapshot_v1.customer_strategy_manifest_a14_plan WHERE job_id=%s",(j,))
        c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE job_key=%s",(j,));c.commit()
        check('stage_A14_missing_map_and_plan_deterministic_presend_HOLD',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM a14_launch_saved_map")
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_a14_plan SELECT * FROM a14_launch_saved_plan")
        c.execute('SET session_replication_role=origin');c.commit()
    check('stage_A14_owner_late_refinement_revoked',call('customer_strategy_limit_admin','SELECT snapshot_v1.revoke_manifest_a14_late_source(%s,%s,%s)',(s,root,j)),True)
    check('stage_A14_owner_revocation_denies_presend',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
    with admin() as c:c.execute("DELETE FROM snapshot_v1.manifest_a14_late_source_revoked WHERE job_id=%s",(j,));c.commit()
    check('stage_A14_history_revoked',call('a14_history_approver','SELECT snapshot_v1.a14_revoke_history(%s,%s,%s)',(t,s,c_ref.id)),True)
    check('stage_A14_history_revocation_denies_presend',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
    with admin() as c:c.execute("DELETE FROM snapshot_v1.a14_history_revocation WHERE receipt_id=%s",(c_ref.id,));c.commit()
    check('stage_A14_wrong_epoch_revocation_denied',call(reviewer,'SELECT snapshot_v1.revoke_stage_a14_launch(%s,%s,%s,%s)',(t,s,j,ep+1)),False)
    check('stage_A14_exact_reviewer_revocation',call(reviewer,'SELECT snapshot_v1.revoke_stage_a14_launch(%s,%s,%s,%s)',(t,s,j,ep)),True)
    check('stage_A14_reviewer_revocation_denies_presend',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
    with admin() as c:
        check('stage_A14_revoked_no_observation_or_presend',c.execute("SELECT a.state,(SELECT count(*) FROM snapshot_v1.manifest_a14_stage_launch_observed WHERE job_id=%s) FROM snapshot_v1.role_attempt a WHERE a.job_id=%s",(j,j)).fetchone(),('CLAIMED',0))
        c.execute("DELETE FROM snapshot_v1.manifest_a14_stage_launch_revoked WHERE job_id=%s",(j,));c.commit()
    check('stage_A14_actual_independent_presend_observation',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),True)
    check('stage_A14_presend_replay_denied',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
    with admin() as c:
        check('stage_A14_exact_durable_metadata_observation',c.execute("SELECT epoch,attempt_id,request_sha,payload_sha,source_sha FROM snapshot_v1.manifest_a14_stage_launch_observed WHERE job_id=%s",(j,)).fetchone(),(ep,attempt.attempt_id,req.request_sha256,p['provider']['payload_sha256'],source_sha))
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
        try:
            rows=c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,j,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'],a.model)).fetchall();c.rollback();denied=rows==[]
        except psycopg.errors.InsufficientPrivilege:c.rollback();denied=True
        check('stage_A14_actual_direct_provider_dispatch_still_denied',denied,True)
    with admin() as c:
        check('stage_A14_metadata_not_dispatch',c.execute("SELECT a.state,o.state,(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s) FROM snapshot_v1.role_attempt a JOIN snapshot_v1.role_attempt_grant g USING(tenant_id,subject,job_id,lease_generation) JOIN snapshot_v1.outbox o ON (g.tenant_id,g.reservation_id)=(o.tenant_id,o.request_key) WHERE a.job_id=%s",(j,j,j)).fetchone(),('PRESEND','HELD',0,0))
        check('stage_A14_original_A01_A02_history_exact',old_a01(c),before)
        check('stage_A14_A01_wire_fingerprint_exact',c.execute("SELECT snapshot_v1.broker_wire_catalog_fingerprint()").fetchone()[0],wire_fp)
        check('stage_A14_A01_receipt_release_exact',c.execute("SELECT snapshot_v1.a14_stage_launch_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone(),(True,)*3)

def install():
    safety()
    import openai_managed_a14_late_v9_claim_case as prior
    prior.install()
    path=Path(__file__).with_name('openai_managed_a14_late_actual_case.py')
    raw=path.read_text()
    marker="    isolated_claim(factory,admin,t,s,root,key,a,req,base,contract,content,plan,c_ref,prior,check)"
    replacement="    attempt=isolated_claim(factory,admin,t,s,root,key,a,req,base,contract,content,plan,c_ref,prior,check)\n    from openai_managed_a14_stage_launch_case import run as a14_stage_launch\n    from internal.skills.role_attempts import RoleAttemptRepository\n    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:a.role_job,expected_database=pg.DB,production_mode=True,provider_mode='openai')\n    a14_stage_launch(factory,admin,t,s,root,key,a,req,None,repo,attempt,c_ref,check)"
    assert raw.count(marker)==1
    path.write_text(raw.replace(marker,replacement,1))
if __name__=='__main__':install()
