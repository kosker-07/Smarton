"""Two distinct actual synthetic HTTPS stages; A13 protected nonroot broker.
No actual external provider and no live customer/credential; independent
A13 reviewer/terminal output is a subsequent separate proof.
"""
import json,os,subprocess,sys,time
from base64 import b64encode,b64decode
from hashlib import sha256
from pathlib import Path
import psycopg
import w07_service_harness as pg
from openai_managed_a13_stage_wire_case import safety
from internal.runtime.worker_authority import _reviewed
from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.openai_transport import _payload,DispatchPermit
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.runtime.provider_openai_loopback_review_wire import redacted_correlation
from internal.runtime.provider_openai_a13_positive_packet_review import fixture_bundle
from internal.runtime.provider_openai_managed_downstream_response_review import review_managed_a13_response
from openai_managed_downstream_response_case import fixture_reply,response,encode
import openai_lost_reply_wire_case as fixturewire
def run(factory,admin,t,s,j,ep,key,a,req,p,root,launch,plan,source,check):
    safety()
    # Caller already installed the exact A13 wire + canonical route + private callback catalog.
    runtime='role_attempt_runtime';metadata='customer_strategy_a13_stage_transport_broker'
    observer='snapshot_v1.broker_observe_openai_a13_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)'
    from psycopg import sql
    settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    with admin() as c:
        migration=Path(__file__).resolve().parents[2]/'internal/db'
        for path in ('customer_strategy_manifest_openai_a02_stage_wire_private_grants.proposal.sql','customer_strategy_manifest_openai_a02_response_review.proposal.sql','customer_strategy_manifest_openai_a13_response_review.proposal.sql'):
            c.execute((migration/path).read_text(),prepare=False);c.commit()
        check('stage_A13_positive_composed_pins',c.execute("SELECT snapshot_v1.stage_a13_wire_prereqs(),snapshot_v1.a13_stage_broker_prereqs(),snapshot_v1.manifest_transport_catalog(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.managed_a02_response_prereqs(),snapshot_v1.managed_a13_response_prereqs()").fetchone(),(True,)*7)
        prior=c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.manifest_broker_response_reviewed x").fetchone()[0]
        check('stage_A13_positive_observer_default_private',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE')",(runtime,observer,metadata,observer)).fetchone(),(True,True))
        c.execute('GRANT EXECUTE ON FUNCTION '+observer+' TO role_attempt_runtime')
        before=dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(metadata,)).fetchone()[0] or []))
        for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(metadata),sql.Identifier(setting)))
        c.commit()
    contract,content=_reviewed();by={x.artifact_id:x for x in req.evidence}
    co=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:a,evidence=lambda k,x:by.get(x) if k==key else None,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=False,provider='openai')
    policy,again=co._prepare(key,a);check('stage_A13_positive_exact_request_reconstruction',again,req)
    raw=encode(response(a,fixture_reply('A13',a)));body=_payload(req);payload=p['provider']['payload_sha256'];correlation=redacted_correlation(req.request_sha256)
    check('stage_A13_positive_exact_body',sha256(body).hexdigest(),payload)
    try:
        expires=min(int(time.time())+40,a.lease_until-1);assert expires>time.time()+8
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.a13_stage_broker_job',%s,true),set_config('smarton.a13_stage_broker_epoch',%s,true)",(t,s,j,str(ep)))
            c.execute("INSERT INTO snapshot_v1.manifest_stage_a13_send_enable(tenant_id,subject,job_id,epoch,launch_sha,expires_at) VALUES(%s,%s,%s,%s,%s,to_timestamp(%s))",(t,s,j,ep,launch,expires));c.commit()
        old_key=fixturewire._TEST_KEY;fixturewire._TEST_KEY='sk-synthetic-never-sent-a01'
        try:
            with fixturewire.fake_provider(correlation,response='complete',reply_bytes=raw) as (wire,observed):
                def broker(expected):
                    fixture={'fixture':'disposable-pg16-openai-a13-stage-positive-review','host':pg.HOST,'port':int(pg.PORT),'database':pg.DB,'password':pg.ROLES[metadata],'canonical_password':pg.ROLES[runtime],'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),
                     'tenant':t,'subject':s,'job':j,'worker_actor':key.worker_actor,'generation':key.lease_generation,'launch_sha':launch,'epoch':ep,'request_sha':req.request_sha256,'payload_sha':payload,'shape_sha':exact_request_shape_sha256(req),'plan_sha':plan,'source_sha':source,'expires':expires,
                     'wire':{'port':wire.port,'certificate_b64':b64encode(wire.certificate_pem).decode(),'certificate_sha':wire.certificate_sha256,'payload_b64':b64encode(body).decode(),'correlation':correlation},'bundle':fixture_bundle(a,req,contract,content)}
                    proc=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).with_name('openai_a13_stage_positive_process_case.py'))],input=json.dumps(fixture),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
                    assert pg.ROLES[metadata] not in proc.stdout+proc.stderr and pg.ROLES[runtime] not in proc.stdout+proc.stderr and 'sk-synthetic-never-sent-a01' not in proc.stdout+proc.stderr
                    try:val=json.loads(proc.stdout)
                    except json.JSONDecodeError:val={'invalid_output':True}
                    packet=val.pop('protected_response',None)
                    if not expected:val.pop('redacted_diagnostic',None)
                    check('stage_A13_positive_actual_OS_'+('observed' if expected else 'restart_denied'),(proc.returncode,val),(0,{'positive_observed':expected,'broker_exit':78,'private_dsns_denied':True,'ip_denied':True,'no_ipc_payload':True}))
                    if expected:assert type(packet) is dict
                    else:check('stage_A13_positive_restart_no_private_output',packet,None)
                    return packet
                packet=broker(True)
                check('stage_A13_positive_single_actual_A13_TLS_POST',observed,[{'path':'/v1/responses','body_sha':payload,'exact_length':True,'credential_ok':True,'correlation':correlation,'tls':True}])
                broker(False);check('stage_A13_positive_restart_no_second_A13_TLS_POST',len(observed),1)
        finally:fixturewire._TEST_KEY=old_key
        check('stage_A13_positive_protected_handoff_kind',packet['kind'],'managed-a13-response-review-v1')
        received=b64decode(packet['raw'],validate=True);check('stage_A13_positive_exact_received_raw',sha256(received).hexdigest(),sha256(raw).hexdigest())
        permit=DispatchPermit(req.request_sha256,payload,a.model,*packet['permit'])
        independent=review_managed_a13_response(req,policy,permit,received);e=independent.evidence
        check('stage_A13_positive_independent_normalization',(packet['request_sha256'],packet['response_sha256'],packet['normalized_sha256']),(req.request_sha256,e.response_sha256,independent.normalized_sha256))
        with admin() as c:
            check('stage_A13_positive_observed_before_review',c.execute("SELECT response_sha,normalized_output_sha FROM snapshot_v1.manifest_stage_a13_response_observed WHERE job_id=%s",(j,)).fetchone(),(e.response_sha256,independent.normalized_sha256))
            check('stage_A13_positive_one_dispatch_one_admission_one_observation_no_receipt',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.manifest_stage_a13_wire_admission WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.manifest_stage_a13_response_observed WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)",(j,)*4).fetchone(),(1,1,1,0))
            check('stage_A13_positive_A01_receipt_unchanged',c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.manifest_broker_response_reviewed x").fetchone()[0],prior)
            check('stage_A13_positive_canonical_output_pending',c.execute("SELECT state,output_sha256 FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone(),('PRESEND',None))
        print(json.dumps({'actual_A01_synthetic_wire_calls':1,'actual_A13_synthetic_wire_calls':1,'actual_external_provider_calls':0,'independent_A13_receipt':False,'A13_output_accepted':False}),flush=True)
    finally:
        with admin() as c:
            c.execute('REVOKE EXECUTE ON FUNCTION '+observer+' FROM role_attempt_runtime')
            for setting in settings:
                if setting in before:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(metadata),sql.Identifier(setting),sql.Literal(before[setting])))
                else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(metadata),sql.Identifier(setting)))
            c.commit()
def install():
    safety()
    from openai_managed_a13_stage_wire_case import install as prior
    prior()
    path=Path(__file__).with_name('openai_managed_a13_stage_wire_case.py')
    raw=path.read_text()
    # Before the metadata request and before canonical admission, after actual owner binds.
    marker="        expires=min(int(time.time())+30,a.lease_until-1);assert expires>time.time()+7"
    extra="        from openai_managed_a13_stage_positive_case import run as continue_wire\n        continue_wire(factory,admin,t,s,j,ep,key,a,req,p,root,launch,plan,source,check)\n        return\n"
    assert raw.count(marker)==1;path.write_text(raw.replace(marker,extra+marker,1))
if __name__=='__main__':install()
