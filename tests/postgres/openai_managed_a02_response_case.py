"""Review-only actual A02 postcommit admission -> response/independent receipt.

The caller must supply the exact actual durable wire permit, challenge and
reviewed output policy. A synthetic response is used unless the actual loopback
caller provides raw bytes. There is no external provider traffic or charging.
"""
import os,sys
from pathlib import Path
from hashlib import sha256
import psycopg
from psycopg import sql
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
from internal.skills.role_execution import AttemptBinding,Completion,State,Usage
from internal.skills.role_attempts import AttemptUnavailable,_digest
from internal.skills.openai_transport import DispatchPermit
from internal.skills.production_receipt import ProductionUsageReviewer
from internal.runtime.provider_openai_managed_downstream_response_review import review_managed_a02_response
from openai_managed_downstream_response_case import fixture_reply,response,encode
OBSERVE='snapshot_v1.broker_observe_openai_a02_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)'
CONFIRM='snapshot_v1.confirm_managed_a02_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
CURRENT='snapshot_v1.stage_a02_committed_wire_current'
UNKNOWN='snapshot_v1.stage_a02_finish_wire_unknown'
def h(b):return sha256(b).hexdigest()
def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A02_RESPONSE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'
def run(factory,admin,t,s,j,key,a,req,policy,repo,attempt,permit,challenge,epoch,check,positive=True,raw=None):
    safety();assert key.job_id==j and a.role=='A02' and a.model=='gpt-approved-test' and a.provider=='openai'
    assert type(permit) is DispatchPermit and type(challenge) is bytes and len(challenge)==32 and type(positive) is bool
    assert req.request_sha256==permit.request_sha256
    runtime='role_attempt_runtime';reviewer_role='production_usage_reviewer';metadata='customer_strategy_stage_transport_broker'
    bind=AttemptBinding(a,req.request_sha256)
    raw=encode(response(a,fixture_reply('A02',a))) if raw is None else raw
    reviewed=review_managed_a02_response(req,policy,permit,raw)
    e=reviewed.evidence;u=reviewed.usage
    scope=(t,s,j,key.worker_actor,key.lease_generation,epoch,challenge,req.request_sha256,permit.payload_sha256,a.model)
    obs=scope+(e.response_id_sha256,e.response_sha256,e.reply_sha256,reviewed.normalized_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)
    confirm=(t,s,j,e.request_sha256,e.payload_sha256,e.configuration_sha256,e.response_id_sha256,e.response_sha256,e.reply_sha256,reviewed.normalized_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)
    def rows():
        with admin() as c:return c.execute("""SELECT
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.manifest_stage_a02_wire_admission WHERE job_id=%s AND state='MAY_HAVE_SENT'),
          (SELECT count(*) FROM snapshot_v1.manifest_stage_a02_response_observed WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.manifest_stage_a02_response_reviewed WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.manifest_stage_broker_unknown WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE job_key=%s)""",(j,)*7).fetchone()
    def state():
        with admin() as c:return c.execute("SELECT state,output_sha256,raw_reply_sha256,input_tokens,output_tokens,cost_microusd FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone()
    def budget():
        with admin() as c:return c.execute("""SELECT r.amount,o.state,b.held,b.settled,
          (SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key)
          FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o USING(tenant_id,request_key)
          JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency)
          WHERE r.tenant_id=%s AND r.request_key=%s""",(t,a.reservation_id)).fetchone()
    def a01_history():
        with admin() as c:
            return tuple(c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1."+name+" x").fetchone()[0] for name in ('manifest_launch_binding','manifest_launch_approval','manifest_launch_observed','manifest_broker_binding','manifest_broker_request','manifest_broker_consumed','manifest_broker_wire_admission','manifest_broker_response_observed','manifest_broker_response_reviewed'))
    def call(role,name,args):
        with factory(role)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
            if role==runtime:c.execute("SELECT set_config('smarton.attempt_worker',%s,true)",(key.worker_actor,))
            result=c.execute("SELECT "+name.split('(')[0]+"("+','.join(['%s']*len(args))+")",args).fetchone()
            c.commit();return result
    def reviewer_connection():
        return psycopg.connect(host=pg.HOST,port=pg.PORT,dbname=pg.DB,user=reviewer_role,password=pg.ROLES[reviewer_role],
            sslmode='verify-full',sslrootcert=os.environ['ROLE052_TEST_CA'],connect_timeout=5)
    def reviewer(verify):
        return ProductionUsageReviewer(reviewer_connection,key,verify,expected_database=pg.DB,provider_mode='openai',provider_marker=True)
    def finish_denied(completion):
        try:r=repo.finish(attempt,bind,completion)
        except AttemptUnavailable:return True
        return r is None
    def finish_probe(completion):
        # A generic canonical precheck may conservatively return UNKNOWN
        # rather than raise for unreceipted positive bytes. Verify no positive
        # result through the actual entrypoint, then roll back this negative
        # probe so the independent positive scenario retains its original
        # committed admission. No rollback of a real external attempt.
        usage=completion.usage
        params=(t,s,j,key.worker_actor,key.lease_generation,attempt.attempt_id,attempt.reservation_id,_digest(a),req.request_sha256,
           completion.state.value,completion.output_sha256,completion.raw_reply_sha256,
           usage.input_tokens if usage else None,usage.output_tokens if usage else None,usage.cost_microusd if usage else None)
        with factory(runtime)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            try:
                value=c.execute("SELECT snapshot_v1.finish_role_attempt("+','.join(['%s']*15)+")",params).fetchone()[0]
                denied=value in (None,'UNKNOWN_EXTERNAL')
            except psycopg.errors.InsufficientPrivilege:denied=True
            finally:c.rollback()
            return denied
    def change(xs,i,v):return xs[:i]+(v,)+xs[i+1:]
    previous=a01_history()
    with admin() as c:
        mig=Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a02_response_review.proposal.sql'
        c.execute(mig.read_text(),prepare=False);c.commit()
        check('stage_A02_response_composed_exact_profiles',c.execute("SELECT snapshot_v1.managed_a02_response_prereqs(),snapshot_v1.stage_a02_wire_prereqs(),snapshot_v1.stage_broker_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone(),(True,)*5)
        check('stage_A02_response_private_initial_grants',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE')",(runtime,OBSERVE,reviewer_role,CONFIRM,metadata,OBSERVE,runtime,CONFIRM)).fetchone(),(True,)*4)
        check('stage_A02_response_reviewer_no_raw_table_access',c.execute("SELECT NOT has_table_privilege(%s,'snapshot_v1.manifest_stage_a02_response_observed','SELECT'),NOT has_table_privilege(%s,'snapshot_v1.manifest_stage_a02_wire_admission','SELECT'),NOT has_table_privilege(%s,'snapshot_v1.manifest_stage_broker_unknown','SELECT'),NOT has_table_privilege(%s,'snapshot_v1.a01_public_derived','SELECT')",(reviewer_role,)*4).fetchone(),(True,)*4)
        c.execute(sql.SQL('GRANT EXECUTE ON FUNCTION '+OBSERVE+' TO {}').format(sql.Identifier(runtime)))
        c.execute(sql.SQL('GRANT EXECUTE ON FUNCTION '+CONFIRM+' TO {}').format(sql.Identifier(reviewer_role)))
        c.commit()
    try:
        before=budget()
        check('stage_A02_response_durable_admission_before_observation',rows(),(1,1,0,0,0,0,0))
        check('stage_A02_response_admitted_presend_hold',state(),('PRESEND',None,None,None,None,None))
        check('stage_A02_response_admitted_budget_hold',before[1],'HELD')
        check('stage_A02_response_current_postcommit',call(runtime,CURRENT,scope),(True,))
        check('stage_A02_response_direct_not_sent_after_admission_denied',finish_probe(Completion(State.NOT_SENT,req.request_sha256,None,None,None,None)),True)
        completion=Completion(State.REVIEW_PENDING,req.request_sha256,reviewed.normalized_sha256,reviewed.normalized,e.reply_sha256,u)
        check('stage_A02_response_output_before_observation_denied',finish_probe(completion),True)
        direct=reviewer(lambda evidence:u)
        check('stage_A02_response_receipt_before_observation_denied',direct(e),None)
        check('stage_A02_response_confirmation_before_observation_denied',call(reviewer_role,CONFIRM,confirm),(False,))
        check('stage_A02_response_observer_wrong_challenge_denied',call(runtime,OBSERVE,change(obs,6,b'0'*32)),(False,))
        check('stage_A02_response_observer_wrong_epoch_denied',call(runtime,OBSERVE,change(obs,5,epoch+1)),(False,))
        check('stage_A02_response_observer_wrong_cost_denied',call(runtime,OBSERVE,change(obs,16,u.cost_microusd+1)),(False,))
        check('stage_A02_response_observer_wrong_payload_denied',call(runtime,OBSERVE,change(obs,8,'f'*64)),(False,))
        if positive:
            check('stage_A02_response_actual_committed_observation',call(runtime,OBSERVE,obs),(True,))
            check('stage_A02_response_observer_replay_denied',call(runtime,OBSERVE,obs),(False,))
            check('stage_A02_response_receipt_before_confirmation_denied',direct(e),None)
            check('stage_A02_response_output_before_confirmation_denied',finish_probe(completion),True)
            check('stage_A02_response_wrong_response_confirmation_denied',call(reviewer_role,CONFIRM,change(confirm,7,'e'*64)),(False,))
            check('stage_A02_response_wrong_normalized_confirmation_denied',call(reviewer_role,CONFIRM,change(confirm,9,'d'*64)),(False,))
            # A matching confirmation and receipt in the same transaction must
            # fail. Roll back the confirmation and use the real separate API.
            with reviewer_connection() as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
                check('stage_A02_response_same_xact_confirm_prepared',c.execute("SELECT "+CONFIRM.split('(')[0]+"("+','.join(['%s']*13)+")",confirm).fetchone(),(True,))
                try:
                    c.execute("""INSERT INTO snapshot_v1.production_usage_receipt(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd,provider)
                     VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'openai')""",confirm[:9]+confirm[10:])
                except psycopg.errors.InsufficientPrivilege:c.rollback();denied=True
                else:c.rollback();denied=False
                check('stage_A02_response_same_xact_receipt_denied',denied,True)
            independently=review_managed_a02_response(req,policy,permit,raw)
            check('stage_A02_response_exact_independent_normalization',independently,reviewed)
            check('stage_A02_response_actual_durable_confirmation',call(reviewer_role,CONFIRM,confirm),(True,))
            check('stage_A02_response_confirmation_replay_denied',call(reviewer_role,CONFIRM,confirm),(False,))
            check('stage_A02_response_output_before_receipt_denied',finish_probe(completion),True)
            check('stage_A02_response_wrong_cost_receipt_denied',reviewer(lambda _:Usage(u.input_tokens,u.output_tokens,u.cost_microusd+1))(e),None)
            check('stage_A02_response_actual_independent_receipt',reviewer(lambda candidate:independently.usage if candidate==independently.evidence else None)(e),u)
            check('stage_A02_response_receipt_replay_denied',direct(e),None)
            forged=b'{"status":"DRAFT","forged":true}'
            check('stage_A02_response_forged_output_denied',finish_probe(Completion(State.REVIEW_PENDING,req.request_sha256,h(forged),forged,e.reply_sha256,u)),True)
            with admin() as c:
                src=c.execute("SELECT prosrc FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND p.proname='finish_role_attempt'").fetchone()[0]
                print('STAGE_A02_FINISH_GUCS',[(line.strip()) for line in src.splitlines() if 'set_config' in line or 'receipt' in line or 'attempt_current' in line],flush=True)
                c.execute("""CREATE FUNCTION snapshot_v1.stage_a02_response_disposable_debug(t text,s text,j text,w text,g bigint,r text) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ep bigint; ident text; adm bigint; unk bigint; ob bigint; rev bigint; rec bigint; rec2 bigint; cur boolean;
BEGIN
 ident:=snapshot_v1.manifest_transport_identity(t,s,j);
 PERFORM set_config('smarton.stage_launch_job',j,true);PERFORM set_config('smarton.stage_broker_job',j,true);PERFORM set_config('smarton.stage_a02_response_job',j,true);
 SELECT x.epoch INTO ep FROM snapshot_v1.manifest_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF FOUND THEN PERFORM set_config('smarton.stage_broker_epoch',ep::text,true);END IF;
 SELECT count(*) INTO adm FROM snapshot_v1.manifest_stage_a02_wire_admission x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 SELECT count(*) INTO unk FROM snapshot_v1.manifest_stage_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 SELECT count(*) INTO ob FROM snapshot_v1.manifest_stage_a02_response_observed x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 SELECT count(*) INTO rev FROM snapshot_v1.manifest_stage_a02_response_reviewed x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 SELECT count(*) INTO rec FROM snapshot_v1.production_usage_receipt x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 PERFORM set_config('smarton.broker_job',j,true);
 SELECT count(*) INTO rec2 FROM snapshot_v1.production_usage_receipt x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 cur:=snapshot_v1.manifest_a02_runtime_current(t,s,j,w,g,r);
 RETURN jsonb_build_object('identity',ident,'epoch',ep,'admission',adm,'unknown',unk,'observed',ob,'reviewed',rev,'receipt',rec,'receipt_broker_job',rec2,'current',cur,'profile',snapshot_v1.managed_a02_response_prereqs());
END;$f$;
ALTER FUNCTION snapshot_v1.stage_a02_response_disposable_debug(text,text,text,text,bigint,text) OWNER TO snapshot_owner;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a02_response_disposable_debug(text,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.stage_a02_response_disposable_debug(text,text,text,text,bigint,text) TO role_attempt_runtime;""",prepare=False);c.commit()
            try:
                with factory(runtime)() as c:
                    c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
                    print('STAGE_A02_RESPONSE_PREDICATES',c.execute("SELECT snapshot_v1.stage_a02_response_disposable_debug(%s,%s,%s,%s,%s,%s)",(t,s,j,key.worker_actor,key.lease_generation,req.request_sha256)).fetchone()[0],flush=True);c.rollback()
            finally:
                with admin() as c:c.execute("DROP FUNCTION snapshot_v1.stage_a02_response_disposable_debug(text,text,text,text,bigint,text)");c.commit()
            # Diagnostic only: actual canonical call without repository exception redaction.
            params=(t,s,j,key.worker_actor,key.lease_generation,attempt.attempt_id,attempt.reservation_id,_digest(a),req.request_sha256,completion.state.value,completion.output_sha256,completion.raw_reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)
            with factory(runtime)() as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
                try:result=c.execute("SELECT snapshot_v1.finish_role_attempt("+','.join(['%s']*15)+")",params).fetchone()[0];c.commit()
                except psycopg.Error as exc:
                    print('STAGE_A02_FINISH_DIAGNOSTIC',exc.sqlstate,exc.diag.message_primary,exc.diag.context,flush=True)
                    c.rollback();raise
            check('stage_A02_response_actual_exact_review_pending',result,'REVIEW_PENDING')
            check('stage_A02_response_exact_positive_lineage',rows(),(1,1,1,1,1,0,0))
            check('stage_A02_response_exact_canonical_output',state(),('REVIEW_PENDING',reviewed.normalized_sha256,e.reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd))
            # The independent metadata principal cannot turn the already
            # finalized positive result into a durable UNKNOWN marker.
            try:unknown_after=call(metadata,'snapshot_v1.mark_stage_a02_broker_unknown',(t,s,j,epoch,h(challenge)))==(True,)
            except psycopg.errors.InsufficientPrivilege:unknown_after=False
            check('stage_A02_response_metadata_unknown_after_output_denied',unknown_after,False)
            check('stage_A02_response_positive_no_false_artifact_or_autocharge',budget(),before)
        else:
            check('stage_A02_response_metadata_unknown_committed',call(metadata,'snapshot_v1.mark_stage_a02_broker_unknown',(t,s,j,epoch,h(challenge))),(True,))
            check('stage_A02_response_after_unknown_observation_denied',call(runtime,OBSERVE,obs),(False,))
            check('stage_A02_response_after_unknown_confirmation_denied',call(reviewer_role,CONFIRM,confirm),(False,))
            check('stage_A02_response_after_unknown_receipt_denied',direct(e),None)
            check('stage_A02_response_after_unknown_output_denied',finish_probe(completion),True)
            check('stage_A02_response_after_unknown_no_false_receipt_or_artifact',rows(),(1,1,0,0,0,1,0))
            check('stage_A02_response_actual_canonical_unknown',call(runtime,UNKNOWN,scope),(True,))
            check('stage_A02_response_actual_unknown_no_output',state(),('UNKNOWN_EXTERNAL',None,None,None,None,None))
            check('stage_A02_response_unknown_never_reopens',call(runtime,OBSERVE,obs),(False,))
            after=budget()
            check('stage_A02_response_after_unknown_held_pending',(after[:1],after[2:]),(before[:1],before[2:]))
            check('stage_A02_response_after_unknown_outbox_terminal',after[1],'UNKNOWN_EXTERNAL')
        check('stage_A02_response_old_A01_lineage_unchanged',a01_history(),previous)
    finally:
        with admin() as c:
            c.execute(sql.SQL('REVOKE EXECUTE ON FUNCTION '+OBSERVE+' FROM {}').format(sql.Identifier(runtime)))
            c.execute(sql.SQL('REVOKE EXECUTE ON FUNCTION '+CONFIRM+' FROM {}').format(sql.Identifier(reviewer_role)))
            c.commit()
            check('stage_A02_response_private_grants_restored',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE'),snapshot_v1.managed_a02_response_prereqs()",(runtime,OBSERVE,reviewer_role,CONFIRM)).fetchone(),(True,)*3)
