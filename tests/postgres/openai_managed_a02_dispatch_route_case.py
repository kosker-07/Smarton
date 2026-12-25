"""Exact canonical A02 route overlay catalog and negative PG16 proof; no A02 wire."""
from hashlib import sha256
from pathlib import Path
from openai_managed_a02_stage_broker_case import safety

def run(factory,admin,t,s,j,ep,key,a,req,p,check):
    safety()
    a01_sig=('snapshot_v1.broker_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','snapshot_v1.manifest_a01_dispatch_stopped()','snapshot_v1.manifest_a01_runtime_pins()','snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)')
    sig='snapshot_v1.manifest_dispatch_scope_current(text,text,text,text,bigint,text,text,text)'
    def history(c):
        return c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),(SELECT count(*) FROM snapshot_v1.manifest_broker_dispatch_scope),(SELECT count(*) FROM snapshot_v1.manifest_broker_wire_admission)").fetchone()
    def pins(c):return c.execute("SELECT snapshot_v1.manifest_transport_catalog(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_launch_prerequisites(),snapshot_v1.stage_a02_wire_prereqs(),snapshot_v1.stage_broker_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone()
    def old_bodies(c):
        return c.execute("SELECT p.oid::regprocedure::text,p.prosrc,p.proacl FROM pg_proc p WHERE p.oid=ANY(ARRAY(SELECT to_regprocedure(x) FROM unnest(%s::text[]) x)) ORDER BY p.oid",(list(a01_sig),)).fetchall()
    with admin() as c:
        before=history(c);old=old_bodies(c)
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a02_dispatch_route.proposal.sql').read_text(),prepare=False);c.commit()
        check('route_exact_composed_catalog',pins(c),(True,)*7)
        check('route_old_A01_scope_and_arm_unchanged',old_bodies(c),old)
        check('route_old_A01_history_unchanged',history(c),before)
        check('route_private_scope_no_runtime_grant',c.execute("SELECT has_function_privilege('role_attempt_runtime',%s,'EXECUTE'),has_function_privilege('customer_strategy_stage_transport_broker',%s,'EXECUTE')",(sig,sig)).fetchone(),(False,False))
        ref,conf=c.execute("SELECT credential_ref,configuration_sha FROM snapshot_v1.manifest_stage_launch_approval WHERE job_id=%s",(j,)).fetchone()
        stage_jobs=c.execute("SELECT stage,job_key FROM snapshot_v1.customer_strategy_run_job WHERE tenant_id=%s AND subject=%s AND request_key=(SELECT request_key FROM snapshot_v1.customer_strategy_run_job WHERE tenant_id=%s AND subject=%s AND job_key=%s)",(t,s,t,s,j)).fetchall()
        check('route_five_stage_map_exact',sorted(x[0] for x in stage_jobs),['A01','A02','A13','A14','GM'])
        c.execute('GRANT EXECUTE ON FUNCTION '+sig+' TO role_attempt_runtime');c.commit()
        check('route_scope_grant_drift_denied',pins(c),(False,True,False,False,False,False,False))
        c.execute('REVOKE EXECUTE ON FUNCTION '+sig+' FROM role_attempt_runtime');c.commit()
        check('route_scope_grant_restored',pins(c),(True,)*7)
    for stage,job in stage_jobs:
        with factory('role_attempt_runtime')() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            args=(t,s,job,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'],a.model)
            check('route_'+stage+'_direct_dispatch_denied',c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchall(),[])
            check('route_'+stage+'_direct_reverify_denied',c.execute("SELECT * FROM snapshot_v1.reverify_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchall(),[])
            check('route_'+stage+'_direct_cipher_denied',c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",args[:5]+(ref,conf)).fetchone(),(0,))
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true),set_config('smarton.stage_broker_job',%s,true),set_config('smarton.stage_broker_epoch',%s,true)",(t,key.worker_actor,j,str(ep)))
        args=(t,s,j,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'],a.model)
        for label,changed in [('fake_GUC',args),('null_request',args[:5]+(None,)+args[6:]),('wrong_payload',args[:6]+('0'*64,)+args[7:]),('wrong_model',args[:7]+('deepseek-flash',))]:
            check('route_A02_'+label+'_denied',c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",changed).fetchall(),[])
    with admin() as c:
        check('route_A02_zero_send_no_enable',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_stage_a02_send_enable),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_dispatch_scope),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_wire_admission),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)",(j,)).fetchone(),(0,0,0,0))
        check('route_final_A01_history_preserved',history(c),before)

def install():
    safety()
    path=Path(__file__).with_name('openai_managed_a02_stage_wire_draft_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='199adb90f50e0f27e40eb93a15042ead73b9592954f02bca67bb3180b56b1a2a'
    marker='\ndef install():'
    extra='\n    from openai_managed_a02_dispatch_route_case import run as route\n    route(factory,admin,t,s,j,ep,key,a,req,p,check)\n'
    text=raw.decode();assert text.count(marker)==1;path.write_text(text.replace(marker,extra+marker,1))
    from openai_managed_a02_stage_wire_draft_case import install as prior
    prior()
if __name__=='__main__':install()
