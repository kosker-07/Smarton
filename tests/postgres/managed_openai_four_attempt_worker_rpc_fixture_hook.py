"""Additive disposable hook for exact managed stage cases.

The checked stage fixture performs canonical approved hold and queue claim,
then records independently reviewed PRECLAIM before this hook. Only the
remaining durable attempt current/claim/UNKNOWN terminal use broker RPC.
"""
import json,os,subprocess,sys,time
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from psycopg import sql
import w07_service_harness as pg
from internal.runtime.managed_openai_four_attempt_worker_rpc import signatures
from internal.skills.role_attempts import _digest

MARKERS={
'A01':("    check('actual_durable_attempt_created',repository.claim(AttemptBinding(a,request.request_sha256)) is not None,True)","tenant,subject,key,a,request,'customer_strategy_limit_admin',root"),
'A02':("    check('durable_attempt',repo.claim(AttemptBinding(a,req.request_sha256)) is not None,True)","t,s,key,a,req,owner,root"),
'A13':("    check('actual_attempt',repo.claim(AttemptBinding(authority,actual.request_sha256)) is not None)","tenant,subject,key,authority,actual,'customer_strategy_limit_admin',root"),
'A14':("        check('durable_canonical_attempt',repo.claim(AttemptBinding(a,req.request_sha256)) is not None,True)","t,s,key,a,req,owner,root"),
}

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_OPENAI_FOUR_RPC_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')

def run_case(stage,factory,admin,t,s,key,a,req,owner,root_key,check):
    safety()
    assert a.role==stage and a.provider=='openai'
    migration=Path(__file__).resolve().parents[2]/'internal/db/managed_openai_four_attempt_worker_current_v3.proposal.sql'
    settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    role='role_attempt_runtime'
    with admin() as c:
        if stage!='A14':
            # Empty alternate fourth-stage profile preserves every earlier
            # canonical stage. No A14 authority is fabricated in these cases.
            import customer_run_case as customer
            customer._logins(c,('customer_strategy_manifest_a14_gate',))
            for name in ('customer_strategy_manifest_a14_openai_hold_bridge.proposal.sql','customer_strategy_manifest_a14_form2.proposal.sql','customer_strategy_manifest_a14_openai_derivation.proposal.sql'):
                c.execute((migration.parent/name).read_text(),prepare=False);c.commit()
        check('managed_rpc_four_exact_pins',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams(),snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams()").fetchone(),(True,)*8)
        c.execute(migration.read_text(),prepare=False);c.commit()
        pins={}
        for sig in signatures(stage):
            row=c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()
            assert row is not None,('exact managed RPC catalog function absent',sig)
            pins[sig]=row[0]
        check('managed_rpc_no_private_current_grant',c.execute("SELECT NOT has_function_privilege(%s,'snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','EXECUTE')",(role,)).fetchone(),(True,))
        before=dict(x.split('=',1) for x in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or []))
        for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(setting)))
        c.commit()
    def attempt_row():
        with admin() as c:return c.execute("SELECT state,request_sha256,output_sha256,raw_reply_sha256,input_tokens,output_tokens,cost_microusd,presend_at FROM snapshot_v1.role_attempt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(t,s,key.job_id)).fetchall()
    def strict_probe(request_hash=None):
        # Read-only exact canonical query under the runtime session, before
        # the test worker process. No ACL/grant or provider path added.
        with factory(role)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true),set_config('smarton.managed_rpc_stage',%s,true),set_config('smarton.managed_rpc_request',%s,true)",(t,key.worker_actor,stage,request_hash or req.request_sha256))
            row=c.execute("SELECT count(*) FROM snapshot_v1.role_attempt_current(%s,%s,%s,%s,%s)",(t,s,key.job_id,key.worker_actor,key.lease_generation)).fetchone()
            c.rollback()
        return row[0]
    def invoke(modes):
        end=min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at)
        assert end>time.time()+5, 'fixture lease expired before isolated subprocess'
        print(json.dumps({'managed_rpc_fixture_stage':stage,'remaining_seconds':round(end-time.time(),2),'strict_current_rows':strict_probe(),'modes':modes}),flush=True)
        inp={'fixture':'disposable-pg16-managed-openai-four-attempt-worker-rpc','stage':stage,'host':pg.HOST,
             'port':int(pg.PORT),'database':pg.DB,'password':pg.ROLES[role],
             'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),'key':asdict(key),'role_job':asdict(a.role_job),
             'authority_sha':_digest(a),'request_sha':req.request_sha256,'pins':pins,'expires':end,'modes':modes}
        r=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).with_name('managed_openai_four_attempt_worker_rpc_process_case.py'))],
                         input=json.dumps(inp).encode(),capture_output=True,timeout=180)
        assert not r.stderr and inp['password'].encode() not in r.stdout
        result=json.loads(r.stdout)
        assert r.returncode==0 and set(result)==set(modes),result
        for mode in modes:
            v=result[mode];assert v['broker_exit']==78 and v['worker_exit']==0 and v['broker_hold'],(mode,v)
            check('managed_rpc_'+mode+'_actual_clean_exec_no_DSN_no_IP',(v['result']['secret_denied'],v['result']['ip_denied']),(True,True))
        return {mode:result[mode]['result'] for mode in modes}
    try:
        check('managed_rpc_before_no_attempt',attempt_row(),[])
        with factory(owner)() as c:
            check('managed_rpc_independent_manifest_revoked',c.execute('SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(s,root_key)).fetchone(),(True,));c.commit()
        revoked=invoke(['revoked'])['revoked']
        check('managed_rpc_current_revoked',(revoked['current'],revoked['claim'],revoked['terminal']),(False,False,False))
        check('managed_rpc_revoked_no_attempt',attempt_row(),[])
        with admin() as c:
            c.execute("SET session_replication_role=replica")
            c.execute("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root_key));c.commit()
        check('managed_rpc_exact_running_DB_current',strict_probe(),1)
        check('managed_rpc_wrong_independent_request_DB_denied',strict_probe('0'*64),0)
        if stage=='A14':
            # Disposable restoration only. Immutable manifest still exists;
            # deterministic stage identity cannot become a legacy fallthrough
            # when the mutable mapping and owner-plan row are both missing.
            with admin() as c:
                c.execute("SET session_replication_role=replica")
                c.execute("CREATE TEMP TABLE kept_rpc_a14_mapping AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE tenant_id=%s AND subject=%s AND job_key=%s",(t,s,key.job_id))
                c.execute("CREATE TEMP TABLE kept_rpc_a14_plan AS SELECT * FROM snapshot_v1.customer_strategy_manifest_a14_plan WHERE tenant_id=%s AND subject=%s AND job_id=%s",(t,s,key.job_id))
                assert c.execute("SELECT (SELECT count(*) FROM kept_rpc_a14_mapping),(SELECT count(*) FROM kept_rpc_a14_plan)").fetchone()==(1,1)
                c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE tenant_id=%s AND subject=%s AND job_key=%s",(t,s,key.job_id));c.commit()
                check('A14_rpc_missing_mapping_denied',strict_probe(),0)
                c.execute("DELETE FROM snapshot_v1.customer_strategy_manifest_a14_plan WHERE tenant_id=%s AND subject=%s AND job_id=%s",(t,s,key.job_id));c.commit()
                check('A14_rpc_missing_mapping_and_plan_denied',strict_probe(),0)
                with factory(role)() as legacy:
                    legacy.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
                    check('A14_rpc_no_strict_legacy_fallthrough',legacy.execute("SELECT count(*) FROM snapshot_v1.role_attempt_current(%s,%s,%s,%s,%s)",(t,s,key.job_id,key.worker_actor,key.lease_generation)).fetchone(),(0,))
                c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM kept_rpc_a14_mapping")
                c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_a14_plan SELECT * FROM kept_rpc_a14_plan");c.commit()
            check('A14_rpc_exact_restored_current',strict_probe(),1)

        rows=invoke(['wrong_stage','forbidden_operation','valid','replay'])
        check('managed_rpc_wrong_stage_denied',(rows['wrong_stage']['current'],rows['wrong_stage']['claim'],rows['wrong_stage']['terminal']),(False,False,False))
        check('managed_rpc_raw_presend_rpc_forbidden',rows['forbidden_operation']['wire_denied'],True)
        print(json.dumps({'managed_rpc_fixture_stage':stage,'valid_diagnostics':rows['valid'],'remaining_seconds':round(min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at)-time.time(),2)}),flush=True)
        check('managed_rpc_exact_current_claim_terminal',(rows['valid']['current'],rows['valid']['claim'],rows['valid']['terminal']),(True,True,True))
        check('managed_rpc_terminal_replay_denied',(rows['replay']['claim'],rows['replay']['terminal']),(False,False))
        check('managed_rpc_terminal_no_presend_output_usage',attempt_row(),[('UNKNOWN_EXTERNAL',req.request_sha256,None,None,None,None,None,None)])
        with admin() as c:check('managed_rpc_durable_unknown_no_dispatch',c.execute("SELECT (SELECT state FROM snapshot_v1.outbox WHERE tenant_id=%s AND request_key=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(t,a.reservation_id,key.job_id,key.job_id)).fetchone(),('UNKNOWN_EXTERNAL',0,0))
    finally:
        with admin() as c:
            for setting in settings:
                if setting in before:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(role),sql.Identifier(setting),sql.Literal(before[setting])))
                else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(role),sql.Identifier(setting)))
            c.commit()
            check('managed_rpc_role_config_restored',dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or [])),before)

def install(stage):
    safety();assert stage in MARKERS
    path=Path(__file__).with_name('customer_strategy_manifest_'+stage.lower()+'_openai_case.py')
    raw=path.read_bytes()
    assert sha256(raw).hexdigest()==PINS[stage]
    mark,args=MARKERS[stage]
    indent='        ' if stage=='A14' else '    '
    names='checks' if stage=='A13' else 'tests'
    code=indent+"from managed_openai_four_attempt_worker_rpc_fixture_hook import run_case as run_managed_rpc\n"+indent+"run_managed_rpc("+repr(stage)+",factory,admin,"+args+",check)\n"+indent+"print(json.dumps(dict(managed_attempt_worker_rpc_pg16=True,stage="+repr(stage)+",passed=len("+names+"),checks="+names+",provider_calls=0,dispatch_rows=0,presend_rows=0,execution_authorized=False)),flush=True)\n"+indent+"return"
    text=raw.decode();assert text.count(mark)==1
    path.write_text(text.replace(mark,code,1))

PINS={"A01":"dc64c8957ce8a3e6c7f152cf5ee6d4f829730f5ed6e59bc8bf738e6e968fe449","A02":"1a567462a2a6cf4cabefd844b049d5f5d027a8b76bec4a8f727f9b2dc3aeaaea","A13":"1ec4dc952455d589a6d24ca0ca4d80ca2222189a1d6367debeff5dfeaaae8bfd","A14":"5a0d4b9193c7bbcb4261852cbe37e6c70785a6128f85d0a6dd6e686f2ccead9d"}

if __name__=='__main__':install(sys.argv[1])
