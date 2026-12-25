"""Two distinct actual synthetic HTTPS stages; A14 protected nonroot broker.
No actual external provider and no live customer/credential; independent
A14 reviewer/terminal output is a subsequent separate proof.
"""
import json,os,subprocess,sys,time
from base64 import b64encode,b64decode
from hashlib import sha256
from pathlib import Path
import psycopg
import w07_service_harness as pg
from openai_managed_a14_stage_broker_case import safety
from internal.runtime.worker_authority import _reviewed
from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.openai_transport import _payload,DispatchPermit
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.runtime.provider_openai_loopback_review_wire import redacted_correlation
from internal.runtime.provider_openai_a14_positive_packet_review import fixture_bundle
from internal.runtime.provider_openai_managed_downstream_response_review import review_managed_a14_response
from openai_managed_downstream_response_case import fixture_reply,response,encode
import openai_lost_reply_wire_case as fixturewire
def run(factory,admin,t,s,j,ep,key,a,req,p,root,launch,plan,source,repo,attempt,source_plan,check,original_role_config):
    safety()
    # Caller already installed the exact A14 wire + canonical route + private callback catalog.
    runtime='role_attempt_runtime';metadata='customer_strategy_a14_stage_transport_broker'
    observer='snapshot_v1.broker_observe_openai_a14_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)'
    from psycopg import sql
    settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    with admin() as c:
        migration=Path(__file__).resolve().parents[2]/'internal/db'
        for path in ('customer_strategy_manifest_openai_a14_stage_wire_private_grants.proposal.sql','customer_strategy_manifest_openai_a14_response_review.proposal.sql'):
            c.execute((migration/path).read_text(),prepare=False);c.commit()
        check('stage_A14_positive_composed_pins',c.execute("SELECT snapshot_v1.stage_a14_wire_prereqs(),snapshot_v1.a14_stage_broker_prereqs(),snapshot_v1.manifest_transport_catalog(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.managed_a02_response_prereqs(),snapshot_v1.managed_a14_response_prereqs()").fetchone(),(True,)*7)
        def prior_rows(c):
            return tuple(c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1."+name+" x WHERE job_id<>%s",(j,)).fetchone()[0] for name in ('production_usage_receipt','manifest_broker_response_reviewed','manifest_stage_a02_response_reviewed','manifest_stage_a13_response_reviewed'))
        prior=prior_rows(c)
        prior_artifacts=c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.artifact_receipt x WHERE job_key<>%s",(j,)).fetchone()[0]
        check('stage_A14_positive_observer_default_private',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE')",(runtime,observer,metadata,observer)).fetchone(),(True,True))
        c.execute('GRANT EXECUTE ON FUNCTION '+observer+' TO role_attempt_runtime')
        before=original_role_config
        for r in before:
            for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(r),sql.Identifier(setting)))
        c.commit()
    contract,content=_reviewed();by={x.artifact_id:x for x in req.evidence}
    co=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:a,evidence=lambda k,x:by.get(x) if k==key else None,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True,provider='openai')
    policy,again=co._prepare(key,a);check('stage_A14_positive_exact_request_reconstruction',again,req)
    reply=fixture_reply('A14',a);reply['artifact_hashes']=[];reply['artifact']['limitations'].append({'tr':'Deney sonucu UNKNOWN; ölçülmedi.','en':'Experiment outcome UNKNOWN; not observed.'});raw=encode(response(a,reply));body=_payload(req);payload=p['provider']['payload_sha256'];correlation=redacted_correlation(req.request_sha256)
    check('stage_A14_positive_exact_body',sha256(body).hexdigest(),payload)
    try:
        expires=min(int(time.time())+40,a.lease_until-1);assert expires>time.time()+8
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.a14_stage_broker_job',%s,true),set_config('smarton.a14_stage_broker_epoch',%s,true)",(t,s,j,str(ep)))
            c.execute("INSERT INTO snapshot_v1.manifest_stage_a14_send_enable(tenant_id,subject,job_id,epoch,launch_sha,expires_at) VALUES(%s,%s,%s,%s,%s,to_timestamp(%s))",(t,s,j,ep,launch,expires));c.commit()
        old_key=fixturewire._TEST_KEY;fixturewire._TEST_KEY='sk-synthetic-never-sent-a01'
        try:
            with fixturewire.fake_provider(correlation,response='complete',reply_bytes=raw) as (wire,observed):
                def broker(expected):
                    fixture={'fixture':'disposable-pg16-openai-a14-stage-positive-review','host':pg.HOST,'port':int(pg.PORT),'database':pg.DB,'password':pg.ROLES[metadata],'canonical_password':pg.ROLES[runtime],'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),
                     'static_dir':os.getenv('SMARTON_A14_BROKER_STATIC'),'tenant':t,'subject':s,'job':j,'worker_actor':key.worker_actor,'generation':key.lease_generation,'launch_sha':launch,'epoch':ep,'request_sha':req.request_sha256,'payload_sha':payload,'shape_sha':exact_request_shape_sha256(req),'plan_sha':plan,'source_sha':source,'expires':expires,
                     'wire':{'port':wire.port,'certificate_b64':b64encode(wire.certificate_pem).decode(),'certificate_sha':wire.certificate_sha256,'payload_b64':b64encode(body).decode(),'correlation':correlation},'bundle':fixture_bundle(a,req,contract,content)}
                    proc=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).with_name('openai_a14_stage_positive_process_case.py'))],input=json.dumps(fixture),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
                    assert pg.ROLES[metadata] not in proc.stdout+proc.stderr and pg.ROLES[runtime] not in proc.stdout+proc.stderr and 'sk-synthetic-never-sent-a01' not in proc.stdout+proc.stderr
                    try:val=json.loads(proc.stdout)
                    except json.JSONDecodeError:val={'invalid_output':True}
                    packet=val.pop('protected_response',None)
                    if not expected:val.pop('redacted_diagnostic',None)
                    check('stage_A14_positive_actual_OS_'+('observed' if expected else 'restart_denied'),(proc.returncode,val),(0,{'positive_observed':expected,'broker_exit':78,'private_dsns_denied':True,'ip_denied':True,'no_ipc_payload':True}))
                    if expected:assert type(packet) is dict
                    else:check('stage_A14_positive_restart_no_private_output',packet,None)
                    return packet
                print(json.dumps({'A14_positive_before_broker_lease_seconds':max(0,int(a.lease_until-time.time()))}),flush=True)
                packet=broker(True)
                check('stage_A14_positive_single_actual_A14_TLS_POST',observed,[{'path':'/v1/responses','body_sha':payload,'exact_length':True,'credential_ok':True,'correlation':correlation,'tls':True}])
                if os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes':
                    # The independent strict A14 lane already exercised a
                    # fresh restart denial. Here spend the unchanged original
                    # permit on the single positive wire + receipt only.
                    check('stage_A14_positive_single_wire_for_same_catalog_GM',len(observed),1)
                else:broker(False);check('stage_A14_positive_restart_no_second_A14_TLS_POST',len(observed),1)
        finally:fixturewire._TEST_KEY=old_key
        check('stage_A14_positive_protected_handoff_kind',packet['kind'],'managed-a14-response-review-v1')
        received=b64decode(packet['raw'],validate=True);check('stage_A14_positive_exact_received_raw',sha256(received).hexdigest(),sha256(raw).hexdigest())
        permit=DispatchPermit(req.request_sha256,payload,a.model,*packet['permit'])
        independent=review_managed_a14_response(req,policy,permit,received);e=independent.evidence
        check('stage_A14_positive_independent_normalization',(packet['request_sha256'],packet['response_sha256'],packet['normalized_sha256']),(req.request_sha256,e.response_sha256,independent.normalized_sha256))
        with admin() as c:
            check('stage_A14_positive_observed_before_review',c.execute("SELECT response_sha,normalized_output_sha FROM snapshot_v1.manifest_stage_a14_response_observed WHERE job_id=%s",(j,)).fetchone(),(e.response_sha256,independent.normalized_sha256))
            check('stage_A14_positive_one_dispatch_one_admission_one_observation_no_receipt',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.manifest_stage_a14_wire_admission WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.manifest_stage_a14_response_observed WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)",(j,)*4).fetchone(),(1,1,1,0))
            check('stage_A14_positive_prior_three_receipts_unchanged',prior_rows(c),prior)
            check('stage_A14_positive_canonical_output_pending',c.execute("SELECT state,output_sha256 FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone(),('PRESEND',None))
        from openai_a14_composed_receipt_reviewer_process_hook import exercise
        from openai_a14_response_promotion_case import complete
        print(json.dumps({'A14_positive_before_reviewer_permit_seconds':max(0,int(permit.deadline-time.time()))}),flush=True)
        isolated=exercise(admin,a,req,policy,permit,received,independent,check)
        print(json.dumps({'actual_A14_protected_TLS_observed':True,'actual_A14_independent_receipt':True,'actual_external_provider_calls':0,'A14_output_accepted':False}),flush=True)
        digest,proof,verdict=complete(factory,admin,t,s,key,a,req,repo,attempt,isolated,source_plan,check)
        with admin() as c:
            check('stage_A14_positive_prior_three_receipts_immutable_after_acceptance',prior_rows(c),prior)
            check('stage_A14_positive_prior_artifacts_immutable',c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.artifact_receipt x WHERE job_key<>%s",(j,)).fetchone()[0],prior_artifacts)
            check('same_catalog_all_four_accepted',c.execute("SELECT m.stage,q.state FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key) WHERE m.request_key=%s AND m.stage IN ('A01','A02','A13','A14') ORDER BY m.stage",(root,)).fetchall(),[('A01','ACCEPTED'),('A02','ACCEPTED'),('A13','ACCEPTED'),('A14','ACCEPTED')])
        print(json.dumps({'actual_A01_synthetic_wire_calls':1,'actual_A02_synthetic_wire_calls':1,'actual_A13_synthetic_wire_calls':1,'actual_A14_synthetic_wire_calls':1,'actual_external_provider_calls':0,'A14_output_accepted':True}),flush=True)
    finally:
        with admin() as c:
            c.execute('REVOKE EXECUTE ON FUNCTION '+observer+' FROM role_attempt_runtime')
            for r,config in before.items():
                for setting in settings:
                    if setting in config:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(r),sql.Identifier(setting),sql.Literal(config[setting])))
                    else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(r),sql.Identifier(setting)))
            c.commit()

def install():
    safety()
    from openai_managed_a14_stage_broker_case import install as prior
    from unittest.mock import patch
    import openai_a01_a02_a13_accepted_same_catalog_hook as accepted
    from openai_actual_upstream_custody_hook import install as custody
    # Custody hook binds the original three-stage installer before this patch.
    # All actual prior acceptance points capture exact protected bytes once.
    with patch.object(accepted,'install',custody):prior()
    folder=Path(__file__).resolve().parent
    # Preserve upstream actual claims and independent launch; pass actual source plan through fixture-only continuation.
    edits={
      'openai_managed_a14_late_actual_case.py':[('a14_stage_launch(factory,admin,t,s,root,key,a,req,None,repo,attempt,c_ref,check)','a14_stage_launch(factory,admin,t,s,root,key,a,req,None,repo,attempt,c_ref,check,plan)')],
      'openai_managed_a14_stage_launch_case.py':[('def run(factory,admin,t,s,root,key,a,req,p,repo,attempt,c_ref,check):','def run(factory,admin,t,s,root,key,a,req,p,repo,attempt,c_ref,check,source_plan):'),('continue_broker(factory,admin,t,s,root,key,a,req,p,repo,attempt,c_ref,check)','continue_broker(factory,admin,t,s,root,key,a,req,p,repo,attempt,c_ref,check,source_plan)')],
      'openai_managed_a14_stage_broker_case.py':[('def run(factory,admin,t,s,root,key,a,req,p,repo,attempt,c_ref,check):','def run(factory,admin,t,s,root,key,a,req,p,repo,attempt,c_ref,check,source_plan):'),("    test_challenge=b'c'*32;test_digest=sha256(test_challenge).hexdigest()","    from openai_managed_a14_stage_positive_case import run as positive\n    positive(factory,admin,t,s,j,ep,key,a,req,p,root,launch,plan,source,repo,attempt,source_plan,check,before)\n    return\n    test_challenge=b'c'*32;test_digest=sha256(test_challenge).hexdigest()")]}
    for name,pairs in edits.items():
        path=folder/name;raw=path.read_text()
        for before,after in pairs:
            assert raw.count(before)==1,(name,before);raw=raw.replace(before,after,1)
        path.write_text(raw)
    # The 50-second immutable lease is unchanged. This separate positive
    # lane does not rerun destructive negatives already covered by the
    # independent late-owner, isolated claim, launch and metadata cases.
    # Keep all actual positive admissions, current/held proof and replay.
    def trim(name,start,end):
        path=folder/name;raw=path.read_text()
        assert raw.count(start)==1 and raw.count(end)==1,(name,start,end)
        i=raw.index(start);j=raw.index(end,i);assert j>i
        path.write_text(raw[:i]+raw[j:])
    def replace(name,before,after):
        path=folder/name;raw=path.read_text()
        assert raw.count(before)==1,(name,before)
        path.write_text(raw.replace(before,after,1))
    # A14 untouched owner consent and actual held plan after previous source acceptance.
    trim('openai_managed_a14_late_actual_case.py',"    try:call(factory,owner,'SELECT snapshot_v1.approve_manifest_a14_plan","    check('late_A14_atomic_owner_exact_plan'")
    trim('openai_managed_a14_late_actual_case.py',"    check('late_A14_independent_owner_revoked'","    r=holder.reserve(plan,enabled=True)")
    # The exact protected four-case worker claim/replay fixture; no
    # revocation mutation in the positive fixture after lease allocation.
    trim('openai_managed_a14_late_v9_claim_case.py',"        with factory(owner)() as c:\n            check('v9_late_A14_independent_source_revoked'","        decision=adapter.claim()")
    trim('openai_managed_a14_late_v9_claim_case.py',"        with factory(owner)() as c:\n            check('v9_late_A14_source_revoked_after_queue'","        r=invoke(['wrong_stage','forbidden_operation','claim_only','replay'])")
    # Exact independent approval and PRESEND, no destructive map/plan
    # deletes or revival of an approved attempt in this positive lane.
    trim('openai_managed_a14_stage_launch_case.py',"    check('stage_A14_cross_tenant_denied'","    check('stage_A14_actual_independent_job_epoch_approval'")
    trim('openai_managed_a14_stage_launch_case.py',"    # Disposable tamper negative:","    check('stage_A14_actual_independent_presend_observation'")
    # Broker private schema/ACL remain exact; actual independent actor
    # binds once. No test revocation or policy drift in this lane.
    trim('openai_managed_a14_stage_broker_case.py',"    with admin() as c:\n        c.execute(\"ALTER POLICY a14_stage_broker_exact_read ON snapshot_v1.manifest_a14_stage_launch_observed USING(false)\");c.commit()","    with factory('snapshot_seed')() as c:")
    trim('openai_managed_a14_stage_broker_case.py',"    # An owner binding is not sufficient","    owner_bind(actor)")
    trim('openai_managed_a14_stage_broker_case.py',"    for label,kwargs in","    with admin() as c:\n        c.execute(\"DELETE FROM snapshot_v1.manifest_a14_stage_broker_disabled")
    replace('openai_managed_a14_stage_broker_case.py',"        c.execute(\"DELETE FROM snapshot_v1.manifest_a14_stage_broker_disabled WHERE job_id=%s\",(j,))\n        check('a14_stage_broker_all_denials_no_request_consumption',counts(c),(0,0,0,0))","        check('a14_stage_broker_untouched_positive_no_request_consumption',counts(c),(0,0,0,0))")
    # Keep actual capture calls for A01/A02/A13, but perform the
    # distinct four-role custody verification once after A14 acceptance
    # (duplicate assertion labels would fail strict CI accounting).
    replace('openai_managed_a13_stage_positive_case.py',"        from openai_actual_upstream_custody_case import verify\n        verify(admin,check)\n","")
if __name__=='__main__':install()
