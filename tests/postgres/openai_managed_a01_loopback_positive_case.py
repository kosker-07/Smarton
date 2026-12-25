"""Managed A01 exact durable wire-admission/receipt/output review, no actual wire.

Actual same managed canonical permit → literal TLS synthetic success → independent receipt and A15 acceptance; positive disposable case only. Uses existing root admission/launch SQL functions and the canonical
ProductionUsageReviewer, RoleAttemptRepository, A01Promotion and independent
A15 review APIs. No production process/source modification in this fixture.
"""
from pathlib import Path
from hashlib import sha256
from dataclasses import replace
from tempfile import TemporaryDirectory
import json,os,secrets,time
import psycopg
from psycopg import sql
import w07_service_harness as pg
from internal.skills.role_execution import AttemptBinding,AuditEvent,Completion,State,Usage,RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.openai_transport import DispatchPermit,_payload
from internal.vault.customer_keys import VaultCipher,EncryptedSecret
from internal.runtime.provider_openai_loopback_review_wire import redacted_correlation
import openai_lost_reply_wire_case as fixturewire
from internal.skills.production_receipt import ProductionUsageReviewer
from internal.skills.role_attempts import AttemptUnavailable
from internal.runtime.provider_openai_managed_a01_response_review import review_managed_a01_response
from internal.runtime.a01_public_derived import A01PublicProjector,verify_public_content,exact_review_pass_digest
from internal.runtime.a01_promotion import A01Promotion
from internal.runtime.worker_authority import PrivateDraftStore
from internal.artifacts.postgres import ArtifactActor,ArtifactJob
from role_worker_supervisor_055 import start_review

SIGS=(
 'snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)',
 'snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)',
 'snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)',
 'snapshot_v1.broker_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)',
 'snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)',
 'snapshot_v1.broker_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)',
 'snapshot_v1.broker_observe_openai_a01_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)',
)
CONFIRM_SIG='snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
def h(x):return sha256(x if type(x) is bytes else x.encode()).hexdigest()
def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A01_RESPONSE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'
def _response(a):
    refs={ref.kind:ref.id for ref in a.role_job.inputs}
    web=refs['dated_public_source_snapshot'];ads=refs['lawful_ad_library_observations']
    reply={'result_schema_version':2,'status':'DRAFT','evidence_ids':[web,ads],
       'proposed_actions':[{'action':'draft_competitor_profile','artifact_hash':None}],'artifact_hashes':[],'confidence':0.75,'blockers':[],'next_task_proposals':[],
       'artifact':{'kind':'A01_competitor_profile','items':[
         {'classification':'public_content','title':{'tr':'Kamusal içerik','en':'Public content'},'interpretation':{'tr':'Kamuya açık eğitim içeriği gözlemi.','en':'Public educational content observation.'},'evidence_ids':[web]},
         {'classification':'observed_ad','title':{'tr':'Reklam gözlemi','en':'Ad observation'},'interpretation':{'tr':'Yalnızca görünen reklam bilgisi.','en':'Only publicly visible advertising information.'},'evidence_ids':[ads]}],
         'limitations':[{'tr':'Sentetik kayıt; gerçek reklam kararı değildir.','en':'Synthetic fixture; not an advertising decision.'}]}}
    return json.dumps({'id':'resp_managed_a01_synthetic_review','status':'completed','model':a.model,
       'output':[{'type':'message','role':'assistant','status':'completed','content':[{'type':'output_text','text':json.dumps(reply)}]}],
       'usage':{'input_tokens':10,'output_tokens':5}},sort_keys=True,separators=(',',':')).encode()

def run(factory,db,admin,t,s,key,a,req,p,repo,plan,contract,content,actual_claim,check):
    safety()
    positive=os.environ['MANAGED_A01_RESPONSE_CASE']=='positive'
    j=key.job_id;runtime='role_attempt_runtime';metadata='customer_strategy_transport_broker'
    bind=AttemptBinding(a,req.request_sha256)
    # Existing exact A01 policy and evidence loader, independently re-derived.
    coord=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,
       model_routes={'gpt-primary':frozenset({a.model})},current=repo.current,evidence=plan.current,
       claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=lambda _:True,
       enable_role_artifact_v2=True,provider='openai')
    policy,again=coord._prepare(key,a)
    check('managed_response_original_request_same',again,req)
    raw=_response(a);payload=p['provider']['payload_sha256'];body=_payload(req)
    check('managed_complete_exact_approved_wire_payload',h(body),payload)
    def rows():
        with admin() as c:
            return c.execute("""SELECT
              (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
              (SELECT count(*) FROM snapshot_v1.manifest_broker_wire_admission WHERE job_id=%s AND state='MAY_HAVE_SENT'),
              (SELECT count(*) FROM snapshot_v1.manifest_broker_response_observed WHERE job_id=%s),
              (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s),
              (SELECT count(*) FROM snapshot_v1.manifest_broker_unknown WHERE job_id=%s),
              (SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE job_key=%s)""",(j,)*6).fetchone()
    def state():
        with admin() as c:return c.execute("SELECT state,output_sha256,raw_reply_sha256,input_tokens,output_tokens,cost_microusd FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone()
    def budget():
        with admin() as c:return c.execute("""SELECT r.amount,o.state,b.held,b.settled,
          (SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key)
          FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o USING(tenant_id,request_key)
          JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency)
          WHERE r.tenant_id=%s AND r.request_key=%s""",(t,a.reservation_id)).fetchone()
    def reviewer_connection():
        return psycopg.connect(host=pg.HOST,port=pg.PORT,dbname=pg.DB,user='production_usage_reviewer',
            password=pg.ROLES['production_usage_reviewer'],sslmode='verify-full',sslrootcert=os.environ['ROLE052_TEST_CA'],connect_timeout=5)
    def reviewer(verify):
        return ProductionUsageReviewer(reviewer_connection,key,verify,expected_database=pg.DB,provider_mode='openai',provider_marker=True)
    def confirmation(response,digest=None):
        e=response.evidence;u=response.usage
        with reviewer_connection() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
            val=c.execute("SELECT "+CONFIRM_SIG.split('(')[0]+"("+','.join(['%s']*13)+")",
                 (t,s,j,e.request_sha256,e.payload_sha256,e.configuration_sha256,e.response_id_sha256,e.response_sha256,e.reply_sha256,
                  response.normalized_sha256 if digest is None else digest,u.input_tokens,u.output_tokens,u.cost_microusd)).fetchone()
            c.commit();return val
    def finish_denied(completion):
        try:r=repo.finish(actual_claim,bind,completion)
        except AttemptUnavailable:return True
        return r is None
    result={}
    def exercise(admin,factory,t,s,j,key,a,req,p,plan_sha,brole,epoch,check):
        assert brole==metadata and epoch==1
        migration=Path(__file__).resolve().parents[2]/'internal/db'/'customer_strategy_manifest_openai_a01_response_review.proposal.sql'
        settings=('log_parameter_max_length','log_parameter_max_length_on_error')
        with admin() as c:
            c.execute(migration.read_text(),prepare=False);c.commit()
            check('managed_response_exact_prereqs',c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone(),(True,True))
            check('managed_response_initial_no_grant',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE')",(runtime,SIGS[-1],metadata,SIGS[-1])).fetchone(),(True,True))
            check('managed_response_reviewer_no_observer_or_raw_access',c.execute("SELECT NOT has_function_privilege('production_usage_reviewer',%s,'EXECUTE'),NOT has_table_privilege('production_usage_reviewer','snapshot_v1.manifest_broker_response_observed','SELECT'),NOT has_table_privilege('production_usage_reviewer','snapshot_v1.manifest_broker_wire_admission','SELECT')",(SIGS[-1],)).fetchone(),(True,True,True))
            launch_sha=c.execute("SELECT encode(sha256(convert_to(to_jsonb(x)::text,'UTF8')),'hex') FROM snapshot_v1.manifest_launch_approval x WHERE job_id=%s",(j,)).fetchone()[0]
            before={role:dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or [])) for role in (brole,runtime)}
            for role in before:
                for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(setting)))
            for sig in SIGS:c.execute(sql.SQL('GRANT EXECUTE ON FUNCTION '+sig+' TO {}').format(sql.Identifier(runtime)))
            check('managed_response_confirm_initial_private',c.execute("SELECT NOT has_function_privilege('production_usage_reviewer',%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE')",(CONFIRM_SIG,runtime,CONFIRM_SIG)).fetchone(),(True,True))
            c.execute('GRANT EXECUTE ON FUNCTION '+CONFIRM_SIG+' TO production_usage_reviewer')
            c.commit()
        try:
            challenge=secrets.token_bytes(32);challenge_sha=h(challenge);expires=min(int(time.time())+40,a.lease_until-1)
            assert expires>time.time()+8
            with factory('snapshot_owner')() as c:
                c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.broker_job',%s,true)",(t,s,j))
                c.execute("INSERT INTO snapshot_v1.manifest_broker_send_enable VALUES(%s,%s,%s,'A01',%s,%s,to_timestamp(%s))",(t,s,j,epoch,launch_sha,expires));c.commit()
            with factory(metadata)() as c:
                check('managed_response_independent_metadata_attest',c.execute("SELECT snapshot_v1.attest_broker_launch(%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))",
                     (t,s,j,epoch,launch_sha,plan_sha,req.request_sha256,payload,expires)).fetchone(),(True,))
                check('managed_response_private_metadata_request',c.execute("SELECT snapshot_v1.request_broker_launch(%s,%s,%s,%s,%s,to_timestamp(%s))",
                     (epoch,plan_sha,req.request_sha256,payload,challenge_sha,expires)).fetchone(),(True,));c.commit()
            args=(t,s,j,key.worker_actor,key.lease_generation,req.request_sha256,payload,a.model)
            arm=(t,s,j,key.worker_actor,key.lease_generation,epoch,challenge,req.request_sha256,payload,a.model)
            def scope(c):
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            with factory(runtime)() as c:
                scope(c)
                check('managed_response_exact_private_consume',c.execute("SELECT snapshot_v1.broker_consume_launch(%s,%s,%s,%s,%s,%s,%s)",arm[:7]).fetchone(),(True,))
                check('managed_response_exact_private_arm',c.execute("SELECT snapshot_v1.broker_arm_dispatch(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",arm).fetchone(),(True,))
                permit_row=c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchone()
                check('managed_response_real_canonical_permit_shape',len(permit_row),7)
                cipher=c.execute("SELECT * FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",args[:5]+permit_row[:2]).fetchall()
                check('managed_complete_exact_protected_cipher_shape',len(cipher),1)
                assert cipher[0][0]==permit_row[0] and cipher[0][2]=='fixture-v1'
                fixture_credential=VaultCipher(lambda version:b'z'*32 if version=='fixture-v1' else None,'fixture-v1').decrypt(t,EncryptedSecret(*cipher[0]));cipher=None
                assert fixture_credential=='sk-synthetic-never-sent-a01'
                check('managed_response_actual_durable_admit',c.execute("SELECT snapshot_v1.broker_admit_wire(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",arm).fetchone(),(True,))
                check('managed_response_no_same_tx_wire_witness',c.execute("SELECT snapshot_v1.broker_committed_wire_current(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",arm).fetchone(),(False,))
                c.commit()
            permit=DispatchPermit(req.request_sha256,payload,a.model,*permit_row)
            correlation=redacted_correlation(req.request_sha256)
            previous_key=fixturewire._TEST_KEY;fixturewire._TEST_KEY='sk-synthetic-never-sent-a01'
            try:
                with fixturewire.fake_provider(correlation,response='complete',reply_bytes=raw) as (wire,observed):
                    with factory(runtime)() as c:
                        scope(c)
                        entered=[]
                        def presend():
                            check('managed_complete_actual_post_TLS_current',c.execute("SELECT snapshot_v1.broker_committed_wire_current(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",arm).fetchone(),(True,))
                            entered.append(True)
                        received=wire(body,fixture_credential,min(10,permit.deadline-time.time()),presend)
                        check('managed_complete_single_presend_callback',entered,[True])
                        c.commit()
                    check('managed_complete_exact_single_TLS_POST',observed,[{'path':'/v1/responses','body_sha':payload,'exact_length':True,'credential_ok':True,'correlation':correlation,'tls':True}])
            finally:
                fixturewire._TEST_KEY=previous_key;fixture_credential=None
            check('managed_complete_actual_received_exact_body',received,raw)
            response=review_managed_a01_response(req,policy,permit,received)
            result.update(permit=permit,response=response,raw=received,challenge_sha=challenge_sha)
            check('managed_response_exact_committed_dispatch_and_admission',rows(),(1,1,0,0,0,0))
            b=budget();check('managed_response_hold_before_reply',b[1],'HELD')
            check('managed_response_direct_not_sent_precommit',repo.audit(AuditEvent('PRECOMMIT','NOT_SENT',req.request_sha256)),True)
            check('managed_response_direct_not_sent_after_admission_denied',finish_denied(Completion(State.NOT_SENT,req.request_sha256,None,None,None,None)),True)
            check('managed_response_direct_not_sent_no_mutation',state(),('PRESEND',None,None,None,None,None))
            check('managed_response_direct_not_sent_cost_preserved',budget(),b)
            # Existing reviewer with a synthetic cost callback cannot insert a
            # matching receipt before independent private response observation.
            direct=reviewer(lambda evidence:response.usage)
            check('managed_response_confirm_before_observation_denied',confirmation(response),(False,))
            check('managed_response_receipt_before_observation_denied',direct(response.evidence),None)
            check('managed_response_no_receipt_before_observation',rows(),(1,1,0,0,0,0))
            e=response.evidence;u=response.usage
            fields=(e.response_id_sha256,e.response_sha256,e.reply_sha256,response.normalized_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)
            observe_sql="SELECT snapshot_v1.broker_observe_openai_a01_response("+','.join(['%s']*17)+")"
            with factory(runtime)() as c:
                scope(c)
                check('managed_response_exact_committed_wire_witness',c.execute("SELECT snapshot_v1.broker_committed_wire_current(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",arm).fetchone(),(True,))
                wrong=arm[:6]+(bytes([challenge[0]^1])+challenge[1:],)+arm[7:]
                check('managed_response_wrong_challenge_denied',c.execute(observe_sql,wrong+fields).fetchone(),(False,))
                check('managed_response_wrong_cost_denied',c.execute(observe_sql,arm+fields[:-1]+(u.cost_microusd+1,)).fetchone(),(False,))
                check('managed_response_over_input_denied',c.execute(observe_sql,arm+fields[:4]+(100001,u.output_tokens,u.cost_microusd)).fetchone(),(False,))
                if positive:
                    check('managed_response_actual_one_private_observation',c.execute(observe_sql,arm+fields).fetchone(),(True,))
                    check('managed_response_observation_replay_denied',c.execute(observe_sql,arm+fields).fetchone(),(False,))
                else:
                    check('managed_response_actual_unknown_finish',c.execute("SELECT snapshot_v1.broker_finish_wire_unknown(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",arm).fetchone(),(True,))
                    check('managed_response_late_observation_after_unknown_denied',c.execute(observe_sql,arm+fields).fetchone(),(False,))
                c.commit()
            if not positive:
                with factory(metadata)() as c:
                    check('managed_response_metadata_unknown_durable',c.execute("SELECT snapshot_v1.broker_mark_unknown(%s,%s)",(epoch,challenge_sha)).fetchone(),(True,));c.commit()
                check('managed_response_late_confirmation_after_unknown_denied',confirmation(response),(False,))
                check('managed_response_late_receipt_after_unknown_denied',direct(e),None)
                check('managed_response_unknown_no_output_or_usage',state(),('UNKNOWN_EXTERNAL',None,None,None,None,None))
                check('managed_response_unknown_exact_rows',rows(),(1,1,0,0,1,0))
                check('managed_response_unknown_exact_cost_pending',budget(),(b[0],'UNKNOWN_EXTERNAL',b[2],b[3],b[4]))
            else:
                check('managed_response_observed_only_rows',rows(),(1,1,1,0,0,0))
                check('managed_response_receipt_without_independent_confirmation_denied',direct(e),None)
                check('managed_response_wrong_normalized_confirmation_denied',confirmation(response,'0'*64),(False,))
                # Independent reviewer repeats raw response parsing and
                # normalization under independently reviewed approval/cost.
                independent=review_managed_a01_response(req,policy,permit,received)
                check('managed_response_independent_raw_review_same',independent,response)
                check('managed_response_actual_independent_confirmation',confirmation(independent),(True,))
                check('managed_response_confirmation_replay_denied',confirmation(independent),(False,))
                with admin() as c:check('managed_response_exact_durable_reviewer_digest',c.execute("SELECT normalized_output_sha,response_sha,reviewer_login FROM snapshot_v1.manifest_broker_response_reviewed WHERE job_id=%s",(j,)).fetchone(),(independent.normalized_sha256,independent.evidence.response_sha256,'production_usage_reviewer'))
                check('managed_response_receipt_changed_response_digest_denied',direct(replace(e,response_sha256='0'*64)),None)
                check('managed_response_receipt_changed_reply_digest_denied',direct(replace(e,reply_sha256='1'*64)),None)
                check('managed_response_receipt_changed_cost_denied',reviewer(lambda _:Usage(u.input_tokens,u.output_tokens,u.cost_microusd+1))(e),None)
                verified=reviewer(lambda candidate:independent.usage if candidate==independent.evidence else None)
                check('managed_response_actual_independent_usage_receipt',verified(e),u)
                check('managed_response_second_receipt_denied',verified(e),None)
                check('managed_response_one_receipt_not_settled',budget(),b)
                check('managed_response_exact_receipt_rows',rows(),(1,1,1,1,0,0))
            result['before']=b
        finally:
            with admin() as c:
                for sig in SIGS:c.execute(sql.SQL('REVOKE EXECUTE ON FUNCTION '+sig+' FROM {}').format(sql.Identifier(runtime)))
                c.execute('REVOKE EXECUTE ON FUNCTION '+CONFIRM_SIG+' FROM production_usage_reviewer')
                for role,config in before.items():
                    for setting in settings:
                        if setting in config:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(role),sql.Identifier(setting),sql.Literal(config[setting])))
                        else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(role),sql.Identifier(setting)))
                c.commit()
                check('managed_response_private_grants_restored',c.execute("SELECT bool_and(NOT has_function_privilege(%s,v,'EXECUTE')) FROM unnest(%s::text[]) v",(runtime,list(SIGS))).fetchone(),(True,))
                check('managed_response_confirmation_grant_restored',c.execute("SELECT NOT has_function_privilege('production_usage_reviewer',%s,'EXECUTE')",(CONFIRM_SIG,)).fetchone(),(True,))
                check('managed_response_exact_prereqs_after_grants',c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone(),(True,True))
    # Reuse exact root launch/revocation/identity and direct postcommit denial
    # fixture; replace only its exercise callback, not any source file.
    import openai_wire_admission_case as root
    old=root.exercise;root.exercise=exercise
    try:root.run(factory,db,admin,t,s,key,a,req,p,repo,check)
    finally:root.exercise=old
    response=result['response'];e=response.evidence;u=response.usage
    if not positive:
        with TemporaryDirectory() as directory:
            store=PrivateDraftStore(directory)
            try:
                check('managed_response_unknown_private_store_fixture',store.put(key,response.normalized_sha256,response.normalized),True)
                promoter=A01Promotion(factory('a01_promotion_writer'),expected_database=pg.DB,private_store=store,authority_current=plan.both_current)
                check('managed_response_unknown_no_promotion_even_exact_bytes',promoter.promote(key,response.normalized_sha256),False)
            finally:store.close()
        check('managed_response_unknown_no_artifact_final',rows(),(1,1,0,0,1,0));return
    # An otherwise-valid canonical receipt cannot authorize arbitrary normalized
    # bytes chosen by the runtime worker. Exact positive attempt is still PRESEND.
    forged=b'{"forged":"not-provider-normalized"}';forged_sha=h(forged)
    check('managed_response_forged_output_precommit',repo.audit(AuditEvent('PRECOMMIT','REVIEW_PENDING',req.request_sha256,forged_sha)),True)
    check('managed_response_forged_output_finish_denied',finish_denied(Completion(State.REVIEW_PENDING,req.request_sha256,forged_sha,forged,e.reply_sha256,u)),True)
    check('managed_response_forged_output_no_mutation',state(),('PRESEND',None,None,None,None,None))
    check('managed_response_exact_output_precommit',repo.audit(AuditEvent('PRECOMMIT','REVIEW_PENDING',req.request_sha256,response.normalized_sha256)),True)
    approved=Completion(State.REVIEW_PENDING,req.request_sha256,response.normalized_sha256,response.normalized,e.reply_sha256,u)
    check('managed_response_actual_canonical_finish',repo.finish(actual_claim,bind,approved),State.REVIEW_PENDING)
    check('managed_response_actual_review_pending_no_execution',state(),('REVIEW_PENDING',response.normalized_sha256,e.reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd))
    check('managed_response_duplicate_finish_denied',repo.finish(actual_claim,bind,approved),None)
    check('managed_response_actual_receipt_no_autocharge',budget(),result['before'])
    check('managed_response_no_artifact_before_promotion',rows(),(1,1,1,1,0,0))
    try:
        with factory(metadata)() as c:
            val=c.execute("SELECT snapshot_v1.broker_mark_unknown(%s,%s)",(1,result['challenge_sha'])).fetchone();c.commit()
    except psycopg.errors.InsufficientPrivilege:val=(False,)
    check('managed_response_unknown_cannot_reopen_finalized',val,(False,))
    digest=response.normalized_sha256;raw_output=response.normalized
    with TemporaryDirectory() as directory:
        store=PrivateDraftStore(directory)
        try:
            promoter=A01Promotion(factory('a01_promotion_writer'),expected_database=pg.DB,private_store=store,authority_current=plan.both_current)
            check('managed_response_promotion_without_bytes_denied',promoter.promote(key,digest),False)
            check('managed_response_private_exact_output',store.put(key,digest,raw_output),True)
            check('managed_response_actual_a01_promotion',promoter.promote(key,digest),True)
            check('managed_response_no_repeat_promotion',promoter.promote(key,digest),False)
            with admin() as c:
                check('managed_response_queue_review_pending',c.execute("SELECT state,generation,producer,draft_sha256 FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone(),('REVIEW_PENDING',key.lease_generation,key.worker_actor,digest))
                check('managed_response_exact_draft_receipt',c.execute("SELECT receipt_id,digest,actor_role,provenance FROM snapshot_v1.artifact_receipt WHERE job_key=%s AND kind='A01_competitor_profile'",(j,)).fetchone(),('draft-'+digest,digest,'A01','AGENT_ARTIFACT'))
            evidence_sources,evidence_meta,_=start_review('A01','EVIDENCE',check)
            review_sources,authority_meta,review_queue=start_review('A01','INDEPENDENT',check)
            projector=A01PublicProjector(factory('a01_derived_projector'),expected_database=pg.DB)
            tester_id='fixture-evidence';reviewer_id='fixture-a15'
            check('managed_response_producer_cannot_review',evidence_sources.read(key,parent_digest=digest,review_actor=key.worker_actor),None)
            source=evidence_sources.read(key,parent_digest=digest,review_actor=tester_id)
            independent=verify_public_content(raw_output,digest,source)
            check('managed_response_no_projection_before_independent_proof',projector.project(key,raw_output,independent),None)
            target_job=ArtifactJob(s,j,key.lease_generation);a15=ArtifactActor(t,reviewer_id,'A15',True);tester=ArtifactActor(t,tester_id,'EVIDENCE',True)
            target=authority_meta.read(a15,target_job,'draft-'+digest,review_target=True)
            check('managed_response_a15_exact_target_digest',target.digest,digest)
            check('managed_response_actual_evidence_test_receipt',evidence_meta.record_verified_test(tester,target_job,'test-'+independent.proof_sha256,independent.proof_sha256,target,verified_test=True),'registered')
            proof=authority_meta.read(a15,target_job,'test-'+independent.proof_sha256)
            check('managed_response_a15_independent_source_recheck',verify_public_content(raw_output,digest,review_sources.read(key,parent_digest=digest,review_actor=reviewer_id)),independent)
            verdict=exact_review_pass_digest(independent,reviewer_id)
            check('managed_response_actual_independent_pass',authority_meta.record_independent_review(a15,target_job,'review-'+verdict,verdict,target,proof,'PASS',independently_verified=True),'registered')
            check('managed_response_no_projection_before_queue_accept',projector.project(key,raw_output,independent),None)
            check('managed_response_actual_queue_accept_after_review',review_queue.accept(t,s,j,reviewer_id,digest),True)
            derived=projector.project(key,raw_output,independent)
            check('managed_response_actual_distinct_derived_artifact',derived is not None and derived[0]!='draft-'+digest and derived[1]!=digest,True)
            with admin() as c:
                check('managed_response_accepted_queue_exact',c.execute("SELECT state,draft_sha256 FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone(),('ACCEPTED',digest))
                check('managed_response_exact_derived_lineage',c.execute("SELECT source_artifact_sha256,review_sha256,proof_sha256 FROM snapshot_v1.a01_public_derived").fetchone(),(digest,verdict,independent.proof_sha256))
            check('managed_response_accepted_role_no_autocharge',budget(),result['before'])
        finally:store.close()

def install():
    safety()
    path=Path(__file__).with_name('customer_strategy_manifest_a01_openai_case.py')
    data=path.read_bytes()
    assert sha256(data).hexdigest()=='dc64c8957ce8a3e6c7f152cf5ee6d4f829730f5ed6e59bc8bf738e6e968fe449'
    marker="    check('actual_durable_attempt_created',repository.claim(AttemptBinding(a,request.request_sha256)) is not None,True)"
    inject="""    actual_claim=repository.claim(AttemptBinding(a,request.request_sha256))
    check('actual_durable_attempt_created',actual_claim is not None,True)
    from openai_managed_a01_loopback_positive_case import run as response_review
    response_review(factory,db,admin,tenant,subject,key,a,request,execution,repository,plan,contract,content,actual_claim,check)
    print(json.dumps(dict(managed_a01_positive_loopback_pg16=True,case=os.environ['MANAGED_A01_RESPONSE_CASE'],passed=len(tests),checks=tests,external_provider_calls=0,actual_wire_calls=1,execution_authorized=False)),flush=True)
    return"""
    text=data.decode();assert text.count(marker)==1
    path.write_text(text.replace(marker,inject,1))
if __name__=='__main__':install()
