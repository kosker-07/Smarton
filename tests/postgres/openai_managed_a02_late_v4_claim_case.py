"""Disposable V4 exact late-source A02 broker-only claim, followed by stage launch.
A real accepted managed A01 feeds the new A02 plan. The clean-exec worker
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
from internal.runtime.managed_openai_four_late_attempt_worker_rpc import signatures,pin_specs
from internal.runtime.managed_openai_four_attempt_worker_rpc import pin_specs as old_pin_specs
from internal.skills.role_attempts import _digest
from internal.skills.role_execution import AttemptClaim

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_OPENAI_FOUR_LATE_RPC_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'

def isolated_claim(factory,admin,t,s,root,key,a,req,check):
    safety();assert a.role=='A02' and a.provider=='openai'
    role='role_attempt_runtime';owner='customer_strategy_limit_admin';settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    migration=Path(__file__).resolve().parents[2]/'internal/db'
    with admin() as c:
        customer._logins(c,('customer_strategy_manifest_a14_gate',))
        for name in ('customer_strategy_manifest_a14_openai_hold_bridge.proposal.sql','customer_strategy_manifest_a14_form2.proposal.sql','customer_strategy_manifest_a14_openai_derivation.proposal.sql'):
            c.execute((migration/name).read_text(),prepare=False);c.commit()
        check('v4_late_A02_all_four_stage_exact_pins',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams(),snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams()").fetchone(),(True,)*8)
        c.execute((migration/'managed_openai_four_late_attempt_worker_current_v4.proposal.sql').read_text(),prepare=False);c.commit()
        pins={}
        for sig in signatures('A02'):
            pins[sig]=c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()[0]
        check('v4_late_A02_fixed_startup_pins',all(fixed is None or pins[sig]==fixed for sig,fixed,_,_,_ in pin_specs('A02')),True)
        check('v4_late_A02_old_v3_pin_refuses',any(fixed is not None and pins.get(sig)!=fixed for sig,fixed,_,_,_ in old_pin_specs('A02')),True)
        check('v4_late_A02_private_current_no_execute',c.execute("SELECT NOT has_function_privilege(%s,'snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','EXECUTE'),NOT has_function_privilege(%s,'snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb)','EXECUTE')",(role,role)).fetchone(),(True,True))
        before=dict(x.split('=',1) for x in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or []))
        for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(setting)))
        c.commit()
    def attempt_row():
        with admin() as c:return c.execute("SELECT state,attempt_id,request_sha256,reservation_id,presend_at,output_sha256 FROM snapshot_v1.role_attempt WHERE job_id=%s",(key.job_id,)).fetchall()
    def strict_probe(request_hash=None):
        with factory(role)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true),set_config('smarton.managed_rpc_stage','A02',true),set_config('smarton.managed_rpc_request',%s,true)",(t,key.worker_actor,request_hash or req.request_sha256))
            row=c.execute("SELECT count(*) FROM snapshot_v1.role_attempt_current(%s,%s,%s,%s,%s)",(t,s,key.job_id,key.worker_actor,key.lease_generation)).fetchone()[0];c.rollback();return row
    def invoke(modes):
        end=min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at)
        assert end>time.time()+5,'late A02 fixture lease expired before isolated process'
        inp={'fixture':'disposable-pg16-managed-openai-four-late-attempt-worker-rpc','stage':'A02','host':pg.HOST,'port':int(pg.PORT),'database':pg.DB,'password':pg.ROLES[role],
             'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),'key':asdict(key),'role_job':asdict(a.role_job),'authority_sha':_digest(a),'request_sha':req.request_sha256,'pins':pins,'expires':end,'modes':modes}
        r=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).with_name('managed_openai_four_late_attempt_worker_rpc_process_case.py'))],input=json.dumps(inp).encode(),capture_output=True,timeout=180)
        assert not r.stderr and inp['password'].encode() not in r.stdout
        values=json.loads(r.stdout);assert r.returncode==0 and set(values)==set(modes),values
        for mode in modes:
            v=values[mode];assert v['broker_exit']==78 and v['worker_exit']==0 and v['broker_hold'],(mode,v)
            check('v4_late_A02_'+mode+'_clean_worker_no_DSN_no_IP',(v['result']['secret_denied'],v['result']['ip_denied']),(True,True))
        return {m:values[m]['result'] for m in modes}
    try:
        check('v4_late_A02_before_no_attempt',attempt_row(),[])
        with factory(owner)() as c:
            check('v4_late_A02_independent_source_revoked',c.execute("SELECT snapshot_v1.revoke_manifest_a02_late_source(%s,%s,%s)",(s,root,key.job_id)).fetchone(),(True,));c.commit()
        negative=invoke(['revoked'])['revoked']
        check('v4_late_A02_revoked_worker_current_claim_denied',(negative['current'],negative['claim'],negative['terminal']),(False,False,False))
        check('v4_late_A02_revoked_no_attempt',attempt_row(),[])
        with admin() as c:c.execute("DELETE FROM snapshot_v1.manifest_a02_late_source_revoked WHERE job_id=%s",(key.job_id,));c.commit()
        check('v4_late_A02_exact_actual_current_restored',strict_probe(),1)
        check('v4_late_A02_wrong_request_denied',strict_probe('0'*64),0)
        r=invoke(['wrong_stage','forbidden_operation','claim_only','replay'])
        check('v4_late_A02_wrong_stage_denied',(r['wrong_stage']['current'],r['wrong_stage']['claim'],r['wrong_stage']['terminal']),(False,False,False))
        check('v4_late_A02_raw_presend_forbidden',r['forbidden_operation']['wire_denied'],True)
        check('v4_late_A02_actual_isolated_current_claim',(r['claim_only']['current'],r['claim_only']['claim'],r['claim_only']['terminal']),(True,True,False))
        check('v4_late_A02_duplicate_claim_denied',(r['replay']['claim'],r['replay']['terminal']),(False,False))
        row=attempt_row();check('v4_late_A02_exact_single_claimed_state',len(row),1)
        check('v4_late_A02_claim_has_no_output_presend',(row[0][0],row[0][2],row[0][3],row[0][4],row[0][5]),('CLAIMED',req.request_sha256,a.reservation_id,None,None))
        with admin() as c:check('v4_late_A02_held_no_dispatch',c.execute("SELECT (SELECT state FROM snapshot_v1.outbox WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(a.reservation_id,key.job_id,key.job_id)).fetchone(),('HELD',0,0))
        return AttemptClaim(key,req.request_sha256,a.reservation_id,row[0][1])
    finally:
        with admin() as c:
            for setting in settings:
                if setting in before:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(role),sql.Identifier(setting),sql.Literal(before[setting])))
                else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(role),sql.Identifier(setting)))
            c.commit()
            check('v4_late_A02_role_config_restored',dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or [])),before)

def install():
    safety()
    # Stage-launch installer binds to exact original late-current fixture first.
    import openai_managed_a02_stage_launch_case as stage
    stage.install()
    path=Path(__file__).with_name('openai_managed_a02_late_current_case.py')
    data=path.read_text();marker="    attempt=repo.claim(AttemptBinding(a,req.request_sha256));check('late_A02_current_actual_durable_attempt',attempt is not None,True)"
    replacement="    from openai_managed_a02_late_v4_claim_case import isolated_claim\n    attempt=isolated_claim(factory,admin,t,s,root,key,a,req,check);check('late_A02_current_actual_durable_attempt',attempt is not None,True)"
    assert data.count(marker)==1;path.write_text(data.replace(marker,replacement,1))
    # Bounded disposable lease headroom for four independent clean-exec processes.
    # Still under the canonical 60-second lease ceiling; authority/request are
    # generated only after this fixture timing change, never patched after approval.
    late=Path(__file__).with_name('openai_managed_a02_late_source_case.py');text=late.read_text()
    assert text.count('clock_timestamp()))::bigint+45')==1 and text.count('ddl,lease,now+50,now+50')==1
    late.write_text(text.replace('clock_timestamp()))::bigint+45','clock_timestamp()))::bigint+55',1).replace('ddl,lease,now+50,now+50','ddl,lease,now+65,now+65',1))
if __name__=='__main__':install()
