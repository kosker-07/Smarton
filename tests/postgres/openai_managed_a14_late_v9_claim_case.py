"""Disposable V9 actual A14 canonical late claim following all three accepted upstream stages."""
import json,os,subprocess,sys,time
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from psycopg import sql
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
import customer_run_case as customer
from internal.runtime.managed_openai_four_late_v9_a14_claim_worker_rpc import signatures,pin_specs
from internal.runtime.managed_openai_four_late_v8_a02_a13_route_worker_rpc import pin_specs as old_pin_specs
from internal.runtime.a14_claim import A14Claim
from internal.runtime.worker import WorkerScope
from internal.skills.role_attempts import RoleAttemptRepository,AttemptUnavailable
from internal.skills.role_execution import AuditEvent,RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.role_attempts import _digest
from internal.skills.role_execution import AttemptClaim

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A14_LATE_CLAIM_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'

def isolated_claim(factory,admin,t,s,root,key,a,req,base,contract,content,plan,c_ref,prior,check):
    safety();assert a.role=='A14' and a.provider=='openai'
    role='role_attempt_runtime';owner='customer_strategy_limit_admin';settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    migration=Path(__file__).resolve().parents[2]/'internal/db'
    with admin() as c:
        check('v9_late_A14_prior_v4_pins_exact',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.stage_launch_prereqs()").fetchone(),(True,)*6)
        c.execute((migration/'managed_openai_a14_late_current_v9.proposal.sql').read_text(),prepare=False);c.commit()
        pins={}
        for sig in signatures('A14'):
            pins[sig]=c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()[0]
        check('v9_late_A14_fixed_startup_pins',all(fixed is None or pins[sig]==fixed for sig,fixed,_,_,_ in pin_specs('A14')),True)
        check('v9_late_A14_old_v4_pin_refuses',any(fixed is not None and pins.get(sig)!=fixed for sig,fixed,_,_,_ in old_pin_specs('A14')),True)
        check('v9_late_A14_private_current_no_execute',c.execute("SELECT NOT has_function_privilege(%s,'snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','EXECUTE'),NOT has_function_privilege(%s,'snapshot_v1.manifest_a14_late_descriptor(text,text,text,text,jsonb)','EXECUTE')",(role,role)).fetchone(),(True,True))
        before=dict(x.split('=',1) for x in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or []))
        for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(setting)))
        c.commit()
    adapter=A14Claim(factory(role),scope=WorkerScope(t,s,key.worker_actor),job_key=key.job_id,scope_grant_id=a.scope_grant_id,credential_ref=base['credential_ref'],configuration_sha256=base['config_sha'],expected_database=pg.DB)
    def attempt_row():
        with admin() as c:return c.execute("SELECT state,attempt_id,request_sha256,reservation_id,presend_at,output_sha256 FROM snapshot_v1.role_attempt WHERE job_id=%s",(key.job_id,)).fetchall()
    def strict_probe(request_hash=None):
        with factory(role)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true),set_config('smarton.managed_rpc_stage','A14',true),set_config('smarton.managed_rpc_request',%s,true)",(t,key.worker_actor,request_hash or req.request_sha256))
            row=c.execute("SELECT count(*) FROM snapshot_v1.role_attempt_current(%s,%s,%s,%s,%s)",(t,s,key.job_id,key.worker_actor,key.lease_generation)).fetchone()[0];c.rollback();return row
    def invoke(modes):
        end=min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at)
        assert end>time.time()+5,'late A14 fixture lease expired before isolated process'
        inp={'fixture':'disposable-pg16-managed-openai-four-late-v9-a14-claim-worker-rpc','stage':'A14','host':pg.HOST,'port':int(pg.PORT),'database':pg.DB,'password':pg.ROLES[role],
             'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),'static_dir':os.getenv('SMARTON_A14_CLAIM_STATIC'),'key':asdict(key),'role_job':asdict(a.role_job),'authority_sha':_digest(a),'request_sha':req.request_sha256,'pins':pins,'expires':end,'modes':modes}
        r=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).with_name('managed_openai_four_late_v9_a14_claim_worker_rpc_process_case.py'))],input=json.dumps(inp).encode(),capture_output=True,timeout=180)
        assert not r.stderr and inp['password'].encode() not in r.stdout
        values=json.loads(r.stdout);assert r.returncode==0 and set(values)==set(modes),values
        for mode in modes:
            v=values[mode];assert v['broker_exit']==78 and v['worker_exit']==0 and v['broker_hold'],(mode,v)
            check('v9_late_A14_'+mode+'_clean_worker_no_DSN_no_IP',(v['result']['secret_denied'],v['result']['ip_denied']),(True,True))
        return {m:values[m]['result'] for m in modes}
    try:
        check('v9_late_A14_before_no_attempt',attempt_row(),[])
        with factory(owner)() as c:
            check('v9_late_A14_independent_source_revoked',c.execute("SELECT snapshot_v1.revoke_manifest_a14_late_source(%s,%s,%s)",(s,root,key.job_id)).fetchone(),(True,));c.commit()
        try:denied=adapter.claim() is None
        except AttemptUnavailable:denied=True
        check('v9_late_A14_revoked_queue_claim_denied',denied,True)
        with admin() as c:
            check('v9_late_A14_revoked_queue_PLANNED',c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE request_key=%s",(key.job_id,)).fetchone(),('PLANNED',0))
            c.execute("DELETE FROM snapshot_v1.manifest_a14_late_source_revoked WHERE job_id=%s",(key.job_id,));c.commit()
        with factory('a14_history_approver')() as c:
            check('v9_late_A14_independent_campaign_revoked',c.execute("SELECT snapshot_v1.a14_revoke_history(%s,%s,%s)",(t,s,c_ref.id)).fetchone(),(True,));c.commit()
        try:denied=adapter.claim() is None
        except AttemptUnavailable:denied=True
        check('v9_late_A14_revoked_campaign_queue_claim_denied',denied,True)
        with admin() as c:
            check('v9_late_A14_revoked_campaign_queue_PLANNED',c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE request_key=%s",(key.job_id,)).fetchone(),('PLANNED',0))
            c.execute("DELETE FROM snapshot_v1.a14_history_revocation WHERE receipt_id=%s",(c_ref.id,));c.commit()
        decision=adapter.claim()
        check('v9_late_A14_actual_canonical_queue_claim',decision is not None,True)
        repo=RoleAttemptRepository(factory(role),key,lambda _:a.role_job,expected_database=pg.DB,production_mode=True,provider_mode='openai')
        with admin() as c:
            row=c.execute("SELECT state,generation,lease_owner,floor(extract(epoch FROM lease_until))::bigint FROM snapshot_v1.queue_job WHERE request_key=%s",(key.job_id,)).fetchone()
            check('v9_late_A14_exact_queue_lease',row,('RUNNING',1,key.worker_actor,a.lease_until))
        check('v9_late_A14_exact_current_before_audit',strict_probe(),1)
        _,actual=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=repo.current,evidence=plan.current,claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit,enable_role_artifact_v2=True,provider='openai')._prepare(key,a)
        check('v9_late_A14_actual_skill_load_and_request_exact',actual,req)
        event=AuditEvent('PRECLAIM','AUTHORIZED',req.request_sha256)
        with factory(role)() as c:
            c.execute("SET LOCAL search_path=pg_catalog,pg_temp")
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            try:result=c.execute("SELECT snapshot_v1.role_attempt_audit_event(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,key.job_id,key.worker_actor,key.lease_generation,event.stage,event.state,event.request_sha256,event.output_sha256,_digest(event),event.manifest_sha256,event.skill_sha256)).fetchone()
            except Exception as exc:raise AssertionError(('v9_late_A14_raw_audit_denied',type(exc).__name__,getattr(exc,'sqlstate',None),getattr(getattr(exc,'diag',None),'message_primary',None))) from None
            c.rollback();check('v9_late_A14_raw_audit_probe',result,(True,))
        check('v9_late_A14_preclaim_audit',repo.audit(event),True)
        with factory(owner)() as c:
            check('v9_late_A14_source_revoked_after_queue',c.execute("SELECT snapshot_v1.revoke_manifest_a14_late_source(%s,%s,%s)",(s,root,key.job_id)).fetchone(),(True,));c.commit()
        negative=invoke(['revoked'])['revoked']
        check('v9_late_A14_revoked_worker_current_claim_denied',(negative['current'],negative['claim'],negative['terminal']),(False,False,False))
        check('v9_late_A14_revoked_no_attempt',attempt_row(),[])
        with admin() as c:c.execute("DELETE FROM snapshot_v1.manifest_a14_late_source_revoked WHERE job_id=%s",(key.job_id,));c.commit()
        check('v9_late_A14_exact_actual_current_restored',strict_probe(),1)
        check('v9_late_A14_wrong_request_denied',strict_probe('0'*64),0)
        r=invoke(['wrong_stage','forbidden_operation','claim_only','replay'])
        check('v9_late_A14_wrong_stage_denied',(r['wrong_stage']['current'],r['wrong_stage']['claim'],r['wrong_stage']['terminal']),(False,False,False))
        check('v9_late_A14_raw_presend_forbidden',r['forbidden_operation']['wire_denied'],True)
        check('v9_late_A14_actual_isolated_current_claim',(r['claim_only']['current'],r['claim_only']['claim'],r['claim_only']['terminal']),(True,True,False))
        check('v9_late_A14_duplicate_claim_denied',(r['replay']['claim'],r['replay']['terminal']),(False,False))
        row=attempt_row();check('v9_late_A14_exact_single_claimed_state',len(row),1)
        check('v9_late_A14_claim_has_no_output_presend',(row[0][0],row[0][2],row[0][3],row[0][4],row[0][5]),('CLAIMED',req.request_sha256,a.reservation_id,None,None))
        with admin() as c:check('v9_late_A14_held_no_dispatch',c.execute("SELECT (SELECT state FROM snapshot_v1.outbox WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(a.reservation_id,key.job_id,key.job_id)).fetchone(),('HELD',0,0))
        check('v9_late_A14_direct_presend_held',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
        check('v9_late_A14_direct_presend_no_mutation',attempt_row(),row)
        with factory(role)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            try:dispatch=c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,key.job_id,key.worker_actor,key.lease_generation,req.request_sha256,sha256(__import__('internal.skills.openai_transport',fromlist=['_payload'])._payload(req)).hexdigest(),a.model)).fetchall();c.rollback();denied=not dispatch
            except __import__('psycopg').errors.InsufficientPrivilege:c.rollback();denied=True
            check('v9_late_A14_direct_dispatch_denied',denied,True)
        with admin() as c:
            check('v9_late_A14_prior_receipts_unchanged',c.execute("SELECT (SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.production_usage_receipt x),(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM snapshot_v1.artifact_receipt a)").fetchone(),prior)
            check('v9_late_A14_prior_three_stages_accepted',c.execute("SELECT m.stage,q.state FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key) WHERE m.request_key=%s AND m.stage IN ('A01','A02','A13') ORDER BY m.stage",(root,)).fetchall(),[('A01','ACCEPTED'),('A02','ACCEPTED'),('A13','ACCEPTED')])
        print(json.dumps({'actual_A01_synthetic_wire_calls':1,'actual_A02_synthetic_wire_calls':1,'actual_A13_synthetic_wire_calls':1,'actual_A14_synthetic_wire_calls':0,'A01_output_accepted':True,'A02_output_accepted':True,'A13_output_accepted':True,'A14_attempt_claimed':True,'A14_output_accepted':False,'external_provider_calls':0}),flush=True)
        return AttemptClaim(key,req.request_sha256,a.reservation_id,row[0][1])
    finally:
        with admin() as c:
            for setting in settings:
                if setting in before:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(role),sql.Identifier(setting),sql.Literal(before[setting])))
                else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(role),sql.Identifier(setting)))
            c.commit()
            check('v9_late_A14_role_config_restored',dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or [])),before)
            check('v9_late_A14_prior_A01_A02_pins_exact',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.stage_launch_prereqs()").fetchone(),(True,)*5)

def install():
    safety()
    import openai_managed_a14_late_actual_case as late
    late.install()
    p=Path(__file__).with_name('openai_managed_a14_late_actual_case.py')
    s=p.read_text()
    marker="    print(json.dumps({'actual_A14_late_owner_hold':True,'actual_A14_sends':0,'actual_A13_accepted_source':True,'external_provider_calls':0}),flush=True)"
    extra="\n    from openai_managed_a14_late_v9_claim_case import isolated_claim\n    isolated_claim(factory,admin,t,s,root,key,a,req,base,contract,content,plan,c_ref,prior,check)"
    assert s.count(marker)==1
    p.write_text(s.replace(marker,marker+extra,1))
if __name__=='__main__':install()
