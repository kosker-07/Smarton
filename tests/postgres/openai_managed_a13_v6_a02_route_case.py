"""Compose exact A13 V6 stage launch on actual V5+A02 default-off canonical route.
Disposable PG16 only; the V6 process can read current once, never claim/send.
"""
import os,sys,time,json,subprocess
from dataclasses import asdict
from pathlib import Path
from hashlib import sha256
from psycopg import sql
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
from internal.skills.role_attempts import RoleAttemptRepository,_digest
from internal.runtime.managed_openai_four_late_v6_a02_route_worker_rpc import pin_specs

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A13_V6_A02_ROUTE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'

def lean_schema(factory,admin,t,s,root,key,a,req,p,repo,attempt,check):
    # Fresh same-catalog positive path. The full negative route/broker suite
    # already ran separately; do not consume A02 metadata or change its lease.
    safety()
    import customer_run_case as customer
    migration=Path(__file__).resolve().parents[2]/'internal/db'
    with admin() as c:
        old=c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),snapshot_v1.broker_wire_catalog_fingerprint()").fetchone()
        customer._logins(c,('customer_strategy_stage_transport_broker',))
        for filename in ('customer_strategy_manifest_openai_a02_stage_broker.proposal.sql','customer_strategy_manifest_openai_a02_stage_wire_draft.proposal.sql','customer_strategy_manifest_openai_a02_dispatch_route.proposal.sql'):
            c.execute((migration/filename).read_text(),prepare=False);c.commit()
        check('v6_lean_fresh_exact_catalog',c.execute("SELECT snapshot_v1.stage_broker_prereqs(),snapshot_v1.stage_a02_wire_prereqs(),snapshot_v1.manifest_transport_catalog(),snapshot_v1.broker_metadata_prerequisites(),snapshot_v1.managed_a01_response_prereqs()").fetchone(),(True,)*5)
        check('v6_lean_unchanged_A01_history',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),snapshot_v1.broker_wire_catalog_fingerprint()").fetchone(),old)
        check('v6_lean_no_A02_metadata_consumed',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_stage_broker_request),(SELECT count(*) FROM snapshot_v1.manifest_stage_broker_consumed),(SELECT count(*) FROM snapshot_v1.manifest_stage_broker_unknown),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_send_enable),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_wire_admission)").fetchone(),(0,0,0,0,0))
        check('v6_lean_original_approved_A02_lease',c.execute("SELECT lease_until FROM snapshot_v1.role_attempt_grant WHERE job_id=%s",(key.job_id,)).fetchone(),(a.lease_until,))

def current_probe(admin,key,a,req,check):
    safety();stage=a.role;assert stage in ('A02','A13')
    settings=('log_parameter_max_length','log_parameter_max_length_on_error');role='role_attempt_runtime'
    with admin() as c:
        pins={sig:c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()[0] for sig,_,_,_,_ in pin_specs(stage)}
        before=dict(x.split('=',1) for x in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or []))
        for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(setting)))
        c.commit()
    try:
        expires=min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at)
        assert expires>time.time()+5,'existing approved fixture lease expired before V6 current-only'
        inp={'fixture':'disposable-pg16-managed-openai-four-late-v6-a02-route-worker-rpc','stage':stage,'host':pg.HOST,'port':int(pg.PORT),'database':pg.DB,'password':pg.ROLES[role],
             'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),'key':asdict(key),'role_job':asdict(a.role_job),'authority_sha':_digest(a),'request_sha':req.request_sha256,'pins':pins,'expires':expires,'modes':['prior_pin','current_only']}
        r=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).with_name('managed_openai_four_late_v6_a02_route_current_process_case.py'))],input=json.dumps(inp).encode(),capture_output=True,timeout=60)
        assert not r.stderr and inp['password'].encode() not in r.stdout
        v=json.loads(r.stdout);assert r.returncode==0 and set(v)==set(inp['modes']),v
        for mode,x in v.items():
            check('v6_compose_'+stage+'_'+mode+'_actual_HOLD',(x['broker_exit'],x['worker_exit'],x['broker_hold'],x['result']['secret_denied'],x['result']['ip_denied']),(78,0,True,True,True))
        check('v6_compose_'+stage+'_prior_pin_denied',(v['prior_pin']['result']['current'],v['prior_pin']['result']['claim'],v['prior_pin']['result']['terminal']),(False,False,False))
        check('v6_compose_'+stage+'_actual_current_only',(v['current_only']['result']['current'],v['current_only']['result']['claim'],v['current_only']['result']['terminal']),(True,False,False))
    finally:
        with admin() as c:
            for setting in settings:
                if setting in before:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(role),sql.Identifier(setting),sql.Literal(before[setting])))
                else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(role),sql.Identifier(setting)))
            c.commit()
            check('v6_compose_'+stage+'_role_settings_restored',dict(x.split('=',1) for x in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or [])),before)

def direct_denies(factory,admin,t,s,key,a,req,p,check):
    stage=a.role;assert stage in ('A02','A13')
    table='manifest_stage_launch_approval' if stage=='A02' else 'manifest_a13_stage_launch_approval'
    with admin() as c:
        ref,conf=c.execute("SELECT credential_ref,configuration_sha FROM snapshot_v1."+table+" WHERE job_id=%s",(key.job_id,)).fetchone()
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
        args=(t,s,key.job_id,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'],a.model)
        for fn in ('consume_production_dispatch','reverify_production_dispatch'):
            check('v6_compose_'+stage+'_'+fn+'_denied',c.execute("SELECT * FROM snapshot_v1."+fn+"(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchall(),[])
        check('v6_compose_'+stage+'_cipher_denied',c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",args[:5]+(ref,conf)).fetchone(),(0,))
        for presend in (False,True):
            check('v6_compose_'+stage+'_deepseek_'+str(presend)+'_denied',c.execute("SELECT * FROM snapshot_v1.deepseek_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args[:7]+(presend,)).fetchall(),[])

def finish_a13(factory,admin,t,s,root,key,a,req,p,repo,attempt,check):
    safety()
    from openai_managed_a13_stage_launch_case import run
    run(factory,admin,t,s,root,key,a,req,p,repo,attempt,check)
    with admin() as c:
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/managed_openai_four_late_v6_a02_route_current_repin.proposal.sql').read_text(),prepare=False);c.commit()
        check('v6_compose_exact_common_helper_repin',c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)')").fetchone(),('246515941cf25c955d019561b309e35f0b02e59c909875a1d8eff1e6a5c930c1',))
    def deferred_a13_current():
        current_probe(admin,key,a,req,check)
        direct_denies(factory,admin,t,s,key,a,req,p,check)
    return deferred_a13_current

def post_check(factory,admin,t,s,root,key,a,req,p,check):
    safety()
    current_probe(admin,key,a,req,check)
    direct_denies(factory,admin,t,s,key,a,req,p,check)
    with admin() as c:
        check('v6_compose_all_exact_catalogs',c.execute("SELECT snapshot_v1.manifest_transport_catalog(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_launch_prerequisites(),snapshot_v1.broker_metadata_prerequisites(),snapshot_v1.stage_a02_wire_prereqs(),snapshot_v1.stage_broker_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.a13_stage_launch_prereqs()").fetchone(),(True,)*10)
        for stage in ('A01','A02','A13','A14'):
            for sig,fixed,_,_,_ in pin_specs(stage):
                actual=c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()[0]
                check('v6_compose_'+stage+'_fixed_pin_'+sig.split('(')[0].split('.')[-1],fixed is None or actual==fixed,True)
        rows=c.execute("SELECT m.stage,q.state,a.state,o.state FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key) LEFT JOIN snapshot_v1.role_attempt a ON (m.tenant_id,m.subject,m.job_key)=(a.tenant_id,a.subject,a.job_id) LEFT JOIN snapshot_v1.role_attempt_grant g ON (a.tenant_id,a.subject,a.job_id,a.lease_generation)=(g.tenant_id,g.subject,g.job_id,g.lease_generation) LEFT JOIN snapshot_v1.outbox o ON (g.tenant_id,g.reservation_id)=(o.tenant_id,o.request_key) WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s) AND m.stage IN ('A01','A02','A13') ORDER BY m.stage",(t,s,root)).fetchall()
        check('v6_compose_A01_accepted_A02_A13_parallel_PRESEND_HELD',rows,[('A01','ACCEPTED','REVIEW_PENDING','HELD'),('A02','RUNNING','PRESEND','HELD'),('A13','RUNNING','PRESEND','HELD')])
        check('v6_compose_only_A01_dispatch_no_A02_A13_wire',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE tenant_id=%s AND subject=%s),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_wire_admission),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_send_enable)",(t,s,t,s)).fetchone(),(1,0,0,0))
        check('v6_compose_two_distinct_stage_approvals_observed',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_stage_launch_observed),(SELECT count(*) FROM snapshot_v1.manifest_a13_stage_launch_observed),(SELECT count(*) FROM snapshot_v1.manifest_stage_launch_approval),(SELECT count(*) FROM snapshot_v1.manifest_a13_stage_launch_approval)").fetchone(),(1,1,1,1))

def install():
    safety()
    folder=Path(__file__).resolve().parent
    assert sha256((folder.parents[1]/'internal/db/customer_strategy_manifest_openai_a13_stage_launch.proposal.sql').read_bytes()).hexdigest()=='821f3b500873d5ff76faa7c18f3c9e26f7c585879cbfc1e8a34f27d2caebd9d9'
    assert sha256((folder/'openai_managed_a13_stage_launch_case.py').read_bytes()).hexdigest()=='1507b75b85a0a414bf7e8fa545542a7fabb8014a087c52fc7a9b990d2b4d5286'
    prior=folder/'openai_managed_a13_v5_a02_route_case.py'
    assert sha256(prior.read_bytes()).hexdigest()=='b3cc713dcf55e70198e663107885dad0143ded5865f152a68098d79eded1dd21'
    from openai_managed_a13_v5_a02_route_case import install as prior_install
    prior_install()
    late=folder/'openai_managed_a13_late_source_case.py'
    text=late.read_text()
    marker="    isolated_claim(factory,admin,t,s,root,key,authority,req,base,contract,content,evidence,check)"
    extra="    attempt=isolated_claim(factory,admin,t,s,root,key,authority,req,base,contract,content,evidence,check)\n    from internal.skills.role_attempts import RoleAttemptRepository\n    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True,provider_mode='openai')\n    from openai_managed_a13_v6_a02_route_case import finish_a13\n    return lambda:finish_a13(factory,admin,t,s,root,key,authority,req,execution,repo,attempt,check)"
    assert text.count(marker)==1;late.write_text(text.replace(marker,extra,1))
    stage=folder/'openai_managed_a02_stage_launch_case.py'
    text=stage.read_text()
    old_broker="    from openai_managed_a02_stage_broker_case import run as continue_broker\n    continue_broker(factory,admin,t,s,root,key,a,req,p,repo,attempt,check)"
    new_broker="    from openai_managed_a13_v6_a02_route_case import lean_schema\n    lean_schema(factory,admin,t,s,root,key,a,req,p,repo,attempt,check)"
    assert text.count(old_broker)==1;text=text.replace(old_broker,new_broker,1)
    marker="    continue_a13(factory,admin,t,s,root,check)"
    assert text.count(marker)==1;text=text.replace(marker,"    finish_a13=continue_a13(factory,admin,t,s,root,check)",1)
    marker="    post_check(factory,admin,t,s,root,key,a,req,p,check)"
    extra="\n    finish_a13_current=finish_a13()\n    from openai_managed_a13_v6_a02_route_case import post_check as post_v6\n    post_v6(factory,admin,t,s,root,key,a,req,p,check)\n    finish_a13_current()"
    assert text.count(marker)==1;stage.write_text(text.replace(marker,marker+extra,1))
if __name__=='__main__':install()
