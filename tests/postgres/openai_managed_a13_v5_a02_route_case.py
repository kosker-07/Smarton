"""Disposable V5 scoped actual parallel form2 A13 broker-only claim.
A13 is independent of A01/A02 output; existing exact profiles are retained. The clean-exec worker
has no DSN/IP; broker may claim but this fixture deliberately keeps CLAIMED.
"""
import json,os,subprocess,sys,time
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from psycopg import sql
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
import customer_run_case as customer
from internal.runtime.managed_openai_four_late_v5_a02_route_worker_rpc import signatures,pin_specs
from internal.runtime.managed_openai_four_late_attempt_worker_rpc import pin_specs as old_pin_specs
from internal.runtime.a13_claim import A13Claim
from internal.runtime.worker import WorkerScope
from internal.skills.role_attempts import RoleAttemptRepository,AttemptUnavailable
from internal.skills.role_execution import AuditEvent,RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.role_attempts import _digest
from internal.skills.role_execution import AttemptClaim

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A13_LATE_V5_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive' and os.getenv('SMARTON_MANAGED_A13_V5_A02_ROUTE_DISPOSABLE_ONLY')=='yes'

def isolated_claim(factory,admin,t,s,root,key,a,req,base,contract,content,evidence,check):
    safety();assert a.role=='A13' and a.provider=='openai'
    role='role_attempt_runtime';owner='customer_strategy_limit_admin';settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    migration=Path(__file__).resolve().parents[2]/'internal/db'
    with admin() as c:
        check('v5_late_A13_prior_v4_pins_exact',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.stage_launch_prereqs()").fetchone(),(True,)*6)
        c.execute((migration/'managed_openai_a13_late_current_v5_a02_route.proposal.sql').read_text(),prepare=False);c.commit()
        pins={}
        for sig in signatures('A13'):
            pins[sig]=c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()[0]
        check('v5_late_A13_fixed_startup_pins',all(fixed is None or pins[sig]==fixed for sig,fixed,_,_,_ in pin_specs('A13')),True)
        check('v5_late_A13_old_v4_pin_refuses',any(fixed is not None and pins.get(sig)!=fixed for sig,fixed,_,_,_ in old_pin_specs('A13')),True)
        check('v5_late_A13_private_current_no_execute',c.execute("SELECT NOT has_function_privilege(%s,'snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','EXECUTE'),NOT has_function_privilege(%s,'snapshot_v1.manifest_a13_effective_descriptor(text,text,text,text,jsonb)','EXECUTE')",(role,role)).fetchone(),(True,True))
        before=dict(x.split('=',1) for x in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or []))
        for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(setting)))
        c.commit()
    adapter=A13Claim(factory(role),scope=WorkerScope(t,s,key.worker_actor),job_key=key.job_id,scope_grant_id=a.scope_grant_id,credential_ref=base['credential_ref'],configuration_sha256=base['config_sha'],expected_database=pg.DB)
    def attempt_row():
        with admin() as c:return c.execute("SELECT state,attempt_id,request_sha256,reservation_id,presend_at,output_sha256 FROM snapshot_v1.role_attempt WHERE job_id=%s",(key.job_id,)).fetchall()
    def strict_probe(request_hash=None):
        with factory(role)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true),set_config('smarton.managed_rpc_stage','A13',true),set_config('smarton.managed_rpc_request',%s,true)",(t,key.worker_actor,request_hash or req.request_sha256))
            row=c.execute("SELECT count(*) FROM snapshot_v1.role_attempt_current(%s,%s,%s,%s,%s)",(t,s,key.job_id,key.worker_actor,key.lease_generation)).fetchone()[0];c.rollback();return row
    def invoke(modes):
        end=min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at)
        assert end>time.time()+5,'late A13 fixture lease expired before isolated process'
        inp={'fixture':'disposable-pg16-managed-openai-four-late-v5-a02-route-worker-rpc','stage':'A13','host':pg.HOST,'port':int(pg.PORT),'database':pg.DB,'password':pg.ROLES[role],
             'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),'key':asdict(key),'role_job':asdict(a.role_job),'authority_sha':_digest(a),'request_sha':req.request_sha256,'pins':pins,'expires':end,'modes':modes}
        r=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).with_name('managed_openai_four_late_v5_a02_route_worker_rpc_process_case.py'))],input=json.dumps(inp).encode(),capture_output=True,timeout=180)
        assert not r.stderr and inp['password'].encode() not in r.stdout
        values=json.loads(r.stdout);assert r.returncode==0 and set(values)==set(modes),values
        for mode in modes:
            v=values[mode];assert v['broker_exit']==78 and v['worker_exit']==0 and v['broker_hold'],(mode,v)
            check('v5_late_A13_'+mode+'_clean_worker_no_DSN_no_IP',(v['result']['secret_denied'],v['result']['ip_denied']),(True,True))
        return {m:values[m]['result'] for m in modes}
    try:
        check('v5_late_A13_before_no_attempt',attempt_row(),[])
        with factory(owner)() as c:
            check('v5_late_A13_independent_source_revoked',c.execute("SELECT snapshot_v1.revoke_manifest_a13_late_source(%s,%s,%s)",(s,root,key.job_id)).fetchone(),(True,));c.commit()
        try:denied=adapter.claim() is None
        except AttemptUnavailable:denied=True
        check('v5_late_A13_revoked_queue_claim_denied',denied,True)
        with admin() as c:
            check('v5_late_A13_revoked_queue_PLANNED',c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE request_key=%s",(key.job_id,)).fetchone(),('PLANNED',0))
            c.execute("DELETE FROM snapshot_v1.manifest_a13_late_source_revoked WHERE job_id=%s",(key.job_id,));c.commit()
        decision=adapter.claim()
        check('v5_late_A13_actual_canonical_queue_claim',decision is not None,True)
        repo=RoleAttemptRepository(factory(role),key,lambda _:a.role_job,expected_database=pg.DB,production_mode=True,provider_mode='openai')
        with admin() as c:
            row=c.execute("SELECT state,generation,lease_owner,floor(extract(epoch FROM lease_until))::bigint FROM snapshot_v1.queue_job WHERE request_key=%s",(key.job_id,)).fetchone()
            check('v5_late_A13_exact_queue_lease',row,('RUNNING',1,key.worker_actor,a.lease_until))
        check('v5_late_A13_exact_current_before_audit',strict_probe(),1)
        _,actual=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=repo.current,evidence=evidence,claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit,provider='openai')._prepare(key,a)
        check('v5_late_A13_actual_skill_load_and_request_exact',actual,req)
        event=AuditEvent('PRECLAIM','AUTHORIZED',req.request_sha256)
        with factory(role)() as c:
            c.execute("SET LOCAL search_path=pg_catalog,pg_temp")
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            try:result=c.execute("SELECT snapshot_v1.role_attempt_audit_event(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,key.job_id,key.worker_actor,key.lease_generation,event.stage,event.state,event.request_sha256,event.output_sha256,_digest(event),event.manifest_sha256,event.skill_sha256)).fetchone()
            except Exception as exc:raise AssertionError(('v5_late_A13_raw_audit_denied',type(exc).__name__,getattr(exc,'sqlstate',None),getattr(getattr(exc,'diag',None),'message_primary',None))) from None
            c.rollback();check('v5_late_A13_raw_audit_probe',result,(True,))
        check('v5_late_A13_preclaim_audit',repo.audit(event),True)
        with factory(owner)() as c:
            check('v5_late_A13_source_revoked_after_queue',c.execute("SELECT snapshot_v1.revoke_manifest_a13_late_source(%s,%s,%s)",(s,root,key.job_id)).fetchone(),(True,));c.commit()
        negative=invoke(['revoked'])['revoked']
        check('v5_late_A13_revoked_worker_current_claim_denied',(negative['current'],negative['claim'],negative['terminal']),(False,False,False))
        check('v5_late_A13_revoked_no_attempt',attempt_row(),[])
        with admin() as c:c.execute("DELETE FROM snapshot_v1.manifest_a13_late_source_revoked WHERE job_id=%s",(key.job_id,));c.commit()
        check('v5_late_A13_exact_actual_current_restored',strict_probe(),1)
        check('v5_late_A13_wrong_request_denied',strict_probe('0'*64),0)
        r=invoke(['wrong_stage','forbidden_operation','claim_only','replay'])
        check('v5_late_A13_wrong_stage_denied',(r['wrong_stage']['current'],r['wrong_stage']['claim'],r['wrong_stage']['terminal']),(False,False,False))
        check('v5_late_A13_raw_presend_forbidden',r['forbidden_operation']['wire_denied'],True)
        check('v5_late_A13_actual_isolated_current_claim',(r['claim_only']['current'],r['claim_only']['claim'],r['claim_only']['terminal']),(True,True,False))
        check('v5_late_A13_duplicate_claim_denied',(r['replay']['claim'],r['replay']['terminal']),(False,False))
        row=attempt_row();check('v5_late_A13_exact_single_claimed_state',len(row),1)
        check('v5_late_A13_claim_has_no_output_presend',(row[0][0],row[0][2],row[0][3],row[0][4],row[0][5]),('CLAIMED',req.request_sha256,a.reservation_id,None,None))
        with admin() as c:check('v5_late_A13_held_no_dispatch',c.execute("SELECT (SELECT state FROM snapshot_v1.outbox WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(a.reservation_id,key.job_id,key.job_id)).fetchone(),('HELD',0,0))
        check('v5_late_A13_direct_presend_held',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
        check('v5_late_A13_direct_presend_no_mutation',attempt_row(),row)
        with factory(role)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            try:dispatch=c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,key.job_id,key.worker_actor,key.lease_generation,req.request_sha256,sha256(__import__('internal.skills.openai_transport',fromlist=['_payload'])._payload(req)).hexdigest(),a.model)).fetchall();c.rollback();denied=not dispatch
            except __import__('psycopg').errors.InsufficientPrivilege:c.rollback();denied=True
            check('v5_late_A13_direct_dispatch_denied',denied,True)
        return AttemptClaim(key,req.request_sha256,a.reservation_id,row[0][1])
    finally:
        with admin() as c:
            for setting in settings:
                if setting in before:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(role),sql.Identifier(setting),sql.Literal(before[setting])))
                else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(role),sql.Identifier(setting)))
            c.commit()
            check('v5_late_A13_role_config_restored',dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or [])),before)
            check('v5_late_A13_prior_A01_A02_pins_exact',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.stage_launch_prereqs()").fetchone(),(True,)*5)

def post_check(factory,admin,t,s,root,key,a,req,p,check):
    safety()
    from internal.runtime.managed_openai_four_late_v5_attempt_worker_rpc import pin_specs as previous_v5
    with admin() as c:
        check('compose_A13_A02_route_all_exact',c.execute("SELECT snapshot_v1.manifest_transport_catalog(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_launch_prerequisites(),snapshot_v1.broker_metadata_prerequisites(),snapshot_v1.stage_a02_wire_prereqs(),snapshot_v1.stage_broker_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.managed_a01_response_prereqs()").fetchone(),(True,)*9)
        actual={}
        for stage in ('A01','A02','A13','A14'):
            for sig,fixed,_,_,_ in pin_specs(stage):
                actual[sig]=c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()[0]
                check('compose_'+stage+'_fixed_pin_'+sig.split('(')[0].split('.')[-1],fixed is None or fixed==actual[sig],True)
        check('compose_old_V5_A02_pin_denied',any(fixed is not None and actual[sig]!=fixed for sig,fixed,_,_,_ in previous_v5('A02')),True)
        rows=c.execute("SELECT m.stage,q.state,a.state FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key) LEFT JOIN snapshot_v1.role_attempt a ON (m.tenant_id,m.subject,m.job_key)=(a.tenant_id,a.subject,a.job_id) WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s) AND m.stage IN ('A01','A02','A13') ORDER BY m.stage",(t,s,root)).fetchall()
        check('compose_A01_accepted_A02_presend_A13_parallel_claimed',[(r[0],r[1],r[2]) for r in rows], [('A01','ACCEPTED','REVIEW_PENDING'),('A02','RUNNING','PRESEND'),('A13','RUNNING','CLAIMED')])
        check('compose_only_A01_dispatch_no_A02_or_A13_wire',c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s",(t,s)).fetchone(),(1,))
        check('compose_A02_or_A13_admission_zero',c.execute("SELECT count(*) FROM snapshot_v1.manifest_stage_a02_wire_admission").fetchone(),(0,))
        ref,conf=c.execute("SELECT credential_ref,configuration_sha FROM snapshot_v1.manifest_stage_launch_approval WHERE job_id=%s",(key.job_id,)).fetchone()
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
        args=(t,s,key.job_id,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'],a.model)
        check('compose_A02_still_direct_dispatch_denied',c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchall(),[])
        check('compose_A02_still_direct_reverify_denied',c.execute("SELECT * FROM snapshot_v1.reverify_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchall(),[])
        check('compose_A02_still_direct_cipher_denied',c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",args[:5]+(ref,conf)).fetchone(),(0,))

def install():
    safety()
    from openai_managed_a02_dispatch_route_case import install as install_route
    install_route()
    folder=Path(__file__).resolve().parent
    path=folder/'openai_managed_a13_late_source_case.py'
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='3156154a50787fced74150106e4e5582491d30a213454f30b8b688d1487426aa'
    text=raw.decode()
    marker="        check('late_A13_prior_A01_A02_profiles_exact',c.execute(\"SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.stage_launch_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.manifest_a13_runtime_pins()\").fetchone(),(True,)*4)"
    assert text.count(marker)==1
    extra="\n    from openai_managed_a13_v5_a02_route_case import isolated_claim\n    isolated_claim(factory,admin,t,s,root,key,authority,req,base,contract,content,evidence,check)"
    path.write_text(text.replace(marker,marker+extra,1).replace('clock_timestamp()))::bigint+50','clock_timestamp()))::bigint+55',1).replace('ddl,lease,now+60,now+60','ddl,lease,now+65,now+65',1))
    stage=folder/'openai_managed_a02_stage_launch_case.py'
    text=stage.read_text()
    marker="    continue_broker(factory,admin,t,s,root,key,a,req,p,repo,attempt,check)"
    assert text.count(marker)==1
    extra="\n    from openai_managed_a13_late_source_case import run as continue_a13\n    continue_a13(factory,admin,t,s,root,check)\n    from openai_managed_a13_v5_a02_route_case import post_check\n    post_check(factory,admin,t,s,root,key,a,req,p,check)"
    stage.write_text(text.replace(marker,marker+extra,1))
    a01=folder/'customer_strategy_manifest_a01_openai_case.py'
    data=a01.read_text();line=[x for x in data.splitlines() if "env['A02']['source_version_sha']=c.execute" in x];assert len(line)==1
    patch=line[0]+"\n    with admin() as c:env['A13']['source_version_sha']=c.execute(\"SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',%s::text,%s::text,%s::text,'A13')::text,'UTF8')),'hex')\",(tenant,subject,root)).fetchone()[0]"
    a01.write_text(data.replace(line[0],patch,1))
if __name__=='__main__':install()
