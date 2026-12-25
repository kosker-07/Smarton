"""Actual independent A14 form2/V6 claim/PRESEND -> distinct per-job broker metadata.
Separate authenticated broker and canonical runtime LOGIN, no A14 dispatch,
provider wire, receipt, or unknown-result claim. Disposable PG16 only.
"""
import json,os,subprocess,sys,time
from hashlib import sha256
from pathlib import Path
from psycopg import sql
import psycopg
import w07_service_harness as pg
import customer_run_case as customer

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A14_STAGE_BROKER_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'

def run(factory,admin,t,s,root,key,a,req,p,repo,attempt,c_ref,check):
    safety();j=key.job_id;ep=2
    role='customer_strategy_a14_stage_transport_broker';canonical='role_attempt_runtime';actor='fixture-independent-stage-a14-broker';reviewer='customer_strategy_a14_stage_launch_reviewer'
    sig='snapshot_v1.consume_stage_a14_broker(text,text,text,text,bigint,bigint,bytea)'
    settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    def old_a01(c):
        return tuple(c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1."+name+" x").fetchone()[0] for name in ('manifest_launch_binding','manifest_launch_approval','manifest_launch_observed','manifest_broker_binding','manifest_broker_request','manifest_broker_consumed','manifest_broker_wire_admission','manifest_broker_response_observed','manifest_broker_response_reviewed','manifest_stage_launch_binding','manifest_stage_launch_approval','manifest_stage_launch_revoked','manifest_stage_launch_observed','manifest_a14_stage_launch_binding','manifest_a14_stage_launch_approval','manifest_a14_stage_launch_revoked','manifest_a14_stage_launch_observed','manifest_a13_stage_launch_binding','manifest_a13_stage_launch_approval','manifest_a13_stage_launch_observed','manifest_a13_stage_broker_binding','manifest_a13_stage_broker_request','manifest_a13_stage_broker_consumed','production_usage_receipt','artifact_receipt'))
    def counts(c):
        return c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_a14_stage_broker_request WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.manifest_a14_stage_broker_consumed WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)""",(j,)*4).fetchone()
    with admin() as c:
        previous=old_a01(c);wire_fp=c.execute("SELECT snapshot_v1.broker_wire_catalog_fingerprint()").fetchone()[0]
        customer._logins(c,(role,))
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a14_stage_broker.proposal.sql').read_text(),prepare=False);c.commit()
        check('a14_stage_broker_exact_new_prerequisites',c.execute("SELECT snapshot_v1.a14_stage_broker_prereqs(),snapshot_v1.a14_stage_launch_prereqs(),snapshot_v1.broker_metadata_prerequisites(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.managed_a01_response_prereqs()").fetchone(),(True,)*5)
        print('A14_STAGE_BROKER_FINGERPRINT='+c.execute("SELECT snapshot_v1.a14_stage_broker_catalog_fingerprint()").fetchone()[0],flush=True)
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a14_stage_wire_draft.proposal.sql').read_text(),prepare=False);c.commit()
        print('A14_STAGE_WIRE_FINGERPRINT='+c.execute("SELECT snapshot_v1.stage_a14_wire_catalog_fingerprint()").fetchone()[0],flush=True)
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a14_dispatch_route.proposal.sql').read_text(),prepare=False);c.commit()
        check('a14_wire_exact_composed_route_dormant',c.execute("SELECT snapshot_v1.manifest_transport_catalog(),snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams(),snapshot_v1.manifest_launch_prerequisites(),snapshot_v1.broker_metadata_prerequisites(),snapshot_v1.stage_a14_wire_prereqs()").fetchone(),(True,)*6)
        check('a14_wire_default_dormant_exact',c.execute("SELECT snapshot_v1.stage_a14_wire_prereqs(),snapshot_v1.a14_stage_broker_prereqs(),NOT has_function_privilege('role_attempt_runtime','snapshot_v1.stage_a14_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','EXECUTE')").fetchone(),(True,)*3)
        launch,plan,source,review_actor=c.execute("SELECT encode(sha256(convert_to(to_jsonb(x)::text,'UTF8')),'hex'),plan_sha,source_sha,reviewer_actor FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE job_id=%s",(j,)).fetchone()
        marker=c.execute("SELECT envelope->'A14'->>'source_version_sha' FROM snapshot_v1.customer_strategy_manifest WHERE request_key=%s",(root,)).fetchone()[0]
        check('a14_stage_broker_actual_observed_predecessor',c.execute("SELECT state,attempt_id,request_sha256 FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone(),('PRESEND',attempt.attempt_id,req.request_sha256))
        check('a14_stage_broker_distinct_role_and_no_raw_or_a01',c.execute("SELECT NOT has_table_privilege(%s,'snapshot_v1.manifest_a14_stage_broker_request','INSERT'),NOT has_table_privilege(%s,'snapshot_v1.customer_api_vault','SELECT'),NOT has_function_privilege(%s,'snapshot_v1.request_broker_launch(bigint,text,text,text,text,timestamptz)','EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE')",(role,role,role,role,sig,canonical,sig)).fetchone(),(True,)*5)
        before={r:dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(r,)).fetchone()[0] or [])) for r in (role,canonical)}
    def call(r,q,args=()):
        with factory(r)() as c:
            v=c.execute(q,args).fetchone()[0];c.commit();return v
    def request(tv=t,sv=s,jv=j,epoch=ep,launch_sha=launch,plan_sha=plan,source_sha=source,request_sha=req.request_sha256,payload=p['provider']['payload_sha256'],challenge='a'*64,expires=None):
        if expires is None:expires=min(int(time.time())+30,a.lease_until-1)
        return call(role,"SELECT snapshot_v1.request_stage_a14_broker(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))",(tv,sv,jv,epoch,launch_sha,plan_sha,source_sha,request_sha,payload,challenge,expires))
    def owner_bind(broker_actor):
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.a14_stage_broker_job',%s,true),set_config('smarton.a14_stage_broker_epoch',%s,true)",(t,s,j,str(ep)))
            c.execute("INSERT INTO snapshot_v1.manifest_a14_stage_broker_binding VALUES(%s,%s,%s,%s,'A14',%s,%s)",(t,s,j,ep,role,broker_actor));c.commit()
    check('a14_stage_broker_unbound_denied',request(),False)
    with admin() as c:
        c.execute("ALTER POLICY a14_stage_broker_exact_read ON snapshot_v1.manifest_a14_stage_launch_observed USING(false)");c.commit()
        check('a14_stage_broker_policy_drift_fingerprint_denied',c.execute("SELECT snapshot_v1.a14_stage_broker_prereqs()").fetchone(),(False,))
    check('a14_stage_broker_policy_drift_request_denied',request(),False)
    with admin() as c:
        c.execute("ALTER POLICY a14_stage_broker_exact_read ON snapshot_v1.manifest_a14_stage_launch_observed USING(session_user='customer_strategy_a14_stage_transport_broker' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_broker_job',true) AND epoch::text=current_setting('smarton.a14_stage_broker_epoch',true))");c.commit()
        check('a14_stage_broker_exact_policy_restored',c.execute("SELECT snapshot_v1.a14_stage_broker_prereqs(),snapshot_v1.a14_stage_broker_catalog_fingerprint()").fetchone(),(True,'b5bb395d134aa1097c9c456bb5f179a18764620b757b0ff511e835fca28b2a8c'))
    with factory('snapshot_seed')() as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'customer_strategy_transport_broker',true)",(t,actor));c.commit()
    # An owner binding is not sufficient when the actor equals the launch reviewer.
    owner_bind(review_actor)
    check('a14_stage_broker_wrong_independent_actor_denied',request(),False)
    with admin() as c:c.execute("DELETE FROM snapshot_v1.manifest_a14_stage_broker_binding WHERE job_id=%s",(j,));c.commit()
    owner_bind(actor)
    for label,kwargs in [('tenant',{'tv':'Other'}),('subject',{'sv':'Other'}),('job',{'jv':'other-job'}),('epoch',{'epoch':ep+1}),('launch',{'launch_sha':'0'*64}),('plan',{'plan_sha':'0'*64}),('source',{'source_sha':'0'*64}),('initial_marker',{'source_sha':marker}),('request',{'request_sha':'0'*64}),('payload',{'payload':'0'*64}),('challenge',{'challenge':'bad'}),('expiry',{'expires':a.lease_until+1})]:
        check('a14_stage_broker_forged_'+label+'_denied',request(**kwargs),False)
    # Actor and owner/reviewer revocations are actual held current metadata.
    with admin() as c:c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s",(t,actor));c.commit()
    check('a14_stage_broker_inactive_actor_denied',request(),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject=%s",(t,actor));c.commit()
    check('a14_stage_broker_owner_refinement_revoke',call('customer_strategy_limit_admin','SELECT snapshot_v1.revoke_manifest_a14_late_source(%s,%s,%s)',(s,root,j)),True)
    check('a14_stage_broker_owner_revoked_request_denied',request(),False)
    with admin() as c:c.execute("DELETE FROM snapshot_v1.manifest_a14_late_source_revoked WHERE job_id=%s",(j,));c.commit()
    check('a14_stage_broker_a14_stage_launch_revoke',call(reviewer,'SELECT snapshot_v1.revoke_stage_a14_launch(%s,%s,%s,%s)',(t,s,j,ep)),True)
    check('a14_stage_broker_a14_stage_launch_revoked_request_denied',request(),False)
    with admin() as c:c.execute("DELETE FROM snapshot_v1.manifest_a14_stage_launch_revoked WHERE job_id=%s",(j,));c.commit()
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.a14_stage_broker_job',%s,true),set_config('smarton.a14_stage_broker_epoch',%s,true)",(t,s,j,str(ep)))
        c.execute("INSERT INTO snapshot_v1.manifest_a14_stage_broker_disabled(tenant_id,subject,job_id,epoch) VALUES(%s,%s,%s,%s)",(t,s,j,ep));c.commit()
    check('a14_stage_broker_independent_disable_denies_request',request(),False)
    with admin() as c:
        c.execute("DELETE FROM snapshot_v1.manifest_a14_stage_broker_disabled WHERE job_id=%s",(j,))
        check('a14_stage_broker_all_denials_no_request_consumption',counts(c),(0,0,0,0))
        for r in before:
            for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(r),sql.Identifier(setting)))
        c.commit()
    test_challenge=b'c'*32;test_digest=sha256(test_challenge).hexdigest()
    def consume_test(challenge=test_challenge,worker=key.worker_actor,epoch=ep,gen=1):
        with factory(canonical)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            try:v=c.execute("SELECT snapshot_v1.consume_stage_a14_broker(%s,%s,%s,%s,%s,%s,%s)",(t,s,j,worker,gen,epoch,challenge)).fetchone()[0]
            except psycopg.errors.InsufficientPrivilege:c.rollback();return False
            c.commit();return v
    def reset_request():
        with admin() as c:
            c.execute("DELETE FROM snapshot_v1.manifest_a14_stage_broker_request WHERE job_id=%s",(j,));c.commit()
    try:
        check('a14_stage_broker_default_ungranted_consume_denied',consume_test(),False)
        with admin() as c:
            check('a14_stage_broker_default_no_request_or_consume',counts(c),(0,0,0,0))
            c.execute(sql.SQL('GRANT EXECUTE ON FUNCTION '+sig+' TO {}').format(sql.Identifier(canonical)));c.commit()
        check('a14_stage_broker_actual_request_before_launch_revocation',request(challenge=test_digest),True)
        check('a14_stage_broker_launch_revoked_after_request',call(reviewer,'SELECT snapshot_v1.revoke_stage_a14_launch(%s,%s,%s,%s)',(t,s,j,ep)),True)
        check('a14_stage_broker_launch_revoked_consume_denied',consume_test(),False)
        with admin() as c:
            check('a14_stage_broker_revoked_request_no_consume',counts(c),(1,0,0,0))
            c.execute("DELETE FROM snapshot_v1.manifest_a14_stage_launch_revoked WHERE job_id=%s",(j,));c.commit()
        reset_request()
        check('a14_stage_broker_actual_request_before_owner_revocation',request(challenge=test_digest),True)
        check('a14_stage_broker_owner_revoked_after_request',call('customer_strategy_limit_admin','SELECT snapshot_v1.revoke_manifest_a14_late_source(%s,%s,%s)',(s,root,j)),True)
        check('a14_stage_broker_owner_revoked_consume_denied',consume_test(),False)
        with admin() as c:
            check('a14_stage_broker_owner_revoked_no_consume',counts(c),(1,0,0,0))
            c.execute("DELETE FROM snapshot_v1.manifest_a14_late_source_revoked WHERE job_id=%s",(j,));c.commit()
        reset_request()
        check('a14_stage_broker_actual_request_before_history_revocation',request(challenge=test_digest),True)
        check('a14_stage_broker_actual_history_revocation',call('a14_history_approver','SELECT snapshot_v1.a14_revoke_history(%s,%s,%s)',(t,s,c_ref.id)),True)
        check('a14_stage_broker_actual_current_history_revocation_denies_consume',consume_test(),False)
        with admin() as c:
            check('a14_stage_broker_history_revocation_no_consume',counts(c),(1,0,0,0))
            c.execute("DELETE FROM snapshot_v1.a14_history_revocation WHERE receipt_id=%s",(c_ref.id,));c.commit()
        reset_request()
        check('a14_stage_broker_actual_independent_request',request(challenge=test_digest),True)
        check('a14_stage_broker_wrong_challenge_denied',consume_test(challenge=b'w'*32),False)
        check('a14_stage_broker_wrong_worker_denied',consume_test(worker='wrong-worker'),False)
        check('a14_stage_broker_wrong_epoch_denied',consume_test(epoch=ep+1),False)
        check('a14_stage_broker_wrong_generation_denied',consume_test(gen=2),False)
        check('a14_stage_broker_actual_canonical_current_consume',consume_test(),True)
        check('a14_stage_broker_consume_replay_denied',consume_test(),False)
        check('a14_stage_broker_request_replay_denied',request(challenge='b'*64),False)
        with admin() as c:
            check('a14_stage_broker_one_exact_metadata_consume_no_dispatch',counts(c),(1,1,0,0))
            lineage=c.execute("""SELECT r.challenge_sha,x.challenge_sha,r.attempt_id,x.attempt_id,r.launch_sha,r.plan_sha,r.source_sha,r.request_sha,r.payload_sha
              FROM snapshot_v1.manifest_a14_stage_broker_request r JOIN snapshot_v1.manifest_a14_stage_broker_consumed x USING(tenant_id,subject,job_id,epoch) WHERE r.job_id=%s""",(j,)).fetchone()
            check('a14_stage_broker_exact_actual_lineage',lineage[0]==lineage[1]==test_digest and lineage[2:]==(attempt.attempt_id,attempt.attempt_id,launch,plan,source,req.request_sha256,p['provider']['payload_sha256']),True)
            ref,conf=c.execute("SELECT credential_ref,configuration_sha FROM snapshot_v1.manifest_a14_stage_launch_approval WHERE job_id=%s",(j,)).fetchone()
        with factory(canonical)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            args=(t,s,j,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'],a.model)
            try:rows=c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchall();denied=not rows
            except psycopg.errors.InsufficientPrivilege:c.rollback();denied=True
            check('a14_stage_broker_postconsume_direct_dispatch_denied',denied,True)
        with factory(canonical)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            check('a14_stage_broker_postconsume_cipher_denied',c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",args[:5]+(ref,conf)).fetchone(),(0,))
        with admin() as c:
            check('a14_stage_broker_canonical_still_PRESEND_HELD_no_receipt',c.execute("""SELECT a.state,o.state,(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s) FROM snapshot_v1.role_attempt a JOIN snapshot_v1.role_attempt_grant g USING(tenant_id,subject,job_id,lease_generation) JOIN snapshot_v1.outbox o ON (g.tenant_id,g.reservation_id)=(o.tenant_id,o.request_key) WHERE a.job_id=%s""",(j,j)).fetchone(),('PRESEND','HELD',0))
            check('a14_stage_broker_old_A01_A02_and_A14_launch_history_exact',old_a01(c),previous)
            check('a14_stage_broker_old_A01_wire_fingerprint_exact',c.execute("SELECT snapshot_v1.broker_wire_catalog_fingerprint()").fetchone()[0],wire_fp)
    finally:
        with admin() as c:
            c.execute(sql.SQL('REVOKE EXECUTE ON FUNCTION '+sig+' FROM {}').format(sql.Identifier(canonical)))
            for r,config in before.items():
                for setting in settings:
                    if setting in config:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(r),sql.Identifier(setting),sql.Literal(config[setting])))
                    else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(r),sql.Identifier(setting)))
            c.commit()
            check('a14_stage_broker_private_callback_restored',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE')",(canonical,sig,role,sig)).fetchone(),(True,True))
            check('a14_stage_broker_role_settings_restored',{r:dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(r,)).fetchone()[0] or [])) for r in before},before)
            check('a14_stage_broker_final_prior_A01_A02_A14_pins',c.execute("SELECT snapshot_v1.a14_stage_broker_prereqs(),snapshot_v1.a14_stage_launch_prereqs(),snapshot_v1.stage_launch_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.manifest_a14_derivation_pins()").fetchone(),(True,)*6)
            c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a14_stage_wire_private_grants.proposal.sql').read_text(),prepare=False);c.commit()
            check('a14_wire_private_callbacks_exact_no_enable',c.execute("SELECT snapshot_v1.stage_a14_wire_prereqs(),has_function_privilege('role_attempt_runtime','snapshot_v1.stage_a14_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','EXECUTE'),(SELECT count(*) FROM snapshot_v1.manifest_stage_a14_wire_admission),(SELECT count(*) FROM snapshot_v1.manifest_stage_a14_send_enable)").fetchone(),(True,True,0,0))
def install():
    safety()
    import openai_managed_a14_stage_launch_case as prior
    prior.install()
    path=Path(__file__).with_name('openai_managed_a14_stage_launch_case.py')
    text=path.read_text()
    marker="        check('stage_A14_A01_receipt_release_exact',c.execute(\"SELECT snapshot_v1.a14_stage_launch_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()\").fetchone(),(True,)*3)"
    extra="\n    from openai_managed_a14_stage_broker_case import run as continue_broker\n    continue_broker(factory,admin,t,s,root,key,a,req,p,repo,attempt,c_ref,check)"
    assert text.count(marker)==1;path.write_text(text.replace(marker,marker+extra,1))
if __name__=='__main__':install()
