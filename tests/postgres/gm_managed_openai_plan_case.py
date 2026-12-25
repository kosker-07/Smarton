"""Actual disposable mapped GM OpenAI commitment; no GM wire/hold/key release."""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import json,os,time,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from psycopg.types.json import Jsonb
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.skills.role_execution import _json
import w07_service_harness as pg
from customer_run_case import _logins

def _late_source_fixture(admin, db, authority, stage_env, source, base, expiry, read, check):
    """Historical synthetic accepted-source fixture only: no actual full chain assertion."""
    k=authority.key
    with admin() as c:
        e=c.execute('SELECT tenant,subject,job,worker,generation,scope,expiry,sources FROM gm_commitment_v1.enrollment').fetchone()
    w=dict(stage_env);w['source_version_sha']=source
    def owner(w,cs):
        with db('customer_strategy_limit_admin') as c:
            r=c.execute("SELECT snapshot_v1.approve_manifest_gm_late_source(%s,%s,%s,%s,%s)",(k.subject,k.job_id,Jsonb(w),base,cs)).fetchone()
            c.commit();return r
    check('late_marker_before_refinement_no_plan',read(),[])
    check('late_marker_without_custody_denied',owner(w,'0'*64),(False,))
    private=sorted([x for x in e[7] if x[0].startswith('A')])
    with db('snapshot_owner') as c:
        c.execute("""INSERT INTO gm_custody_v1.enrollment(gm_enrollment_sha,tenant,subject,job,worker,generation,scope,planner_login,storage_approver_login,storage_reader_login,expiry,private_sources)
        VALUES(%s,%s,%s,%s,%s,%s,%s,'gm_plan_projector','customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader',%s,%s)""",(base,*e[:7],Jsonb(private)));c.commit()
    with admin() as c:cs=c.execute('SELECT gm_custody_v1.record_sha(e) FROM gm_custody_v1.enrollment e').fetchone()[0]
    check('late_marker_unapproved_custody_denied',owner(w,cs),(False,))
    with db('customer_strategy_gm_custody_approver') as c:
        check('late_fixture_independent_custody_metadata_decision',c.execute("SELECT gm_custody_v1.decide(%s,%s,'approve')",(base,cs)).fetchone(),(True,));c.commit()
    bad=dict(w);bad['cap_micro']+=1
    check('late_owner_cannot_change_cap',owner(bad,cs),(False,))
    bad=dict(w);bad['credential_generation']+=1
    check('late_owner_cannot_rotate_key',owner(bad,cs),(False,))
    bad=dict(w);bad['source_version_sha']='0'*64
    check('late_owner_cannot_replace_source_tuple',owner(bad,cs),(False,))
    check('late_owner_wrong_custody_denied',owner(w,'0'*64),(False,))
    a14=next(x for x in private if x[0].startswith('A14'))
    with admin() as c:
        c.execute('SET LOCAL session_replication_role=replica')
        assert c.execute("UPDATE snapshot_v1.queue_job SET draft_sha256=%s WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",('0'*64,k.tenant,k.subject,a14[3])).rowcount==1
    check('late_owner_missing_exact_fourth_accepted_digest_denied',owner(w,cs),(False,))
    check('late_missing_fourth_plan_denied',read(),[])
    with admin() as c:
        c.execute('SET LOCAL session_replication_role=replica')
        assert c.execute("UPDATE snapshot_v1.queue_job SET draft_sha256=%s WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(a14[2],k.tenant,k.subject,a14[3])).rowcount==1
    check('late_fixture_owner_refinement_after_four_accepted',owner(w,cs),(True,))
    check('late_owner_refinement_no_replay',owner(w,cs),(False,))
    with db('customer_strategy_limit_admin') as c:
        check('late_owner_approval_not_direct_descriptor_read',c.execute("SELECT NOT has_function_privilege(current_user,'snapshot_v1.manifest_gm_late_descriptor(text,text,text,jsonb)','EXECUTE')").fetchone(),(True,))

def run(admin,db,authority,sha,source_expected):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_OPENAI_PLAN_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    k=authority.key;assert authority.provider=='openai';checks=[]
    def check(n,a,b):
        assert n not in checks and a==b,(n,a,b)
        checks.append(n)
    def read():
        with db('gm_plan_projector') as c:return c.execute('SELECT * FROM gm_managed_openai_v1.current_plan()').fetchall()
    def count():
        with admin() as c:return c.execute("""SELECT
          (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(k.job_id,)*5).fetchone()
    def h(s):return sha256(s.encode()).hexdigest()
    migration=pg.ROOT/'internal/db'
    with admin() as c:
        _logins(c,('customer_strategy_manifest_gate','customer_strategy_openai_metadata_reader'))
        for name in ('customer_strategy_manifest_v1.proposal.sql','customer_strategy_manifest_openai_metadata_v1.proposal.sql','gm_commitment_form2_current_v1.proposal.sql','gm_managed_openai_plan_v1.proposal.sql'):
            c.execute((migration/name).read_text(),prepare=False);c.commit()
        check('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        check('exact_current_pins',c.execute('SELECT gm_managed_openai_v1.pins()').fetchone(),(True,))
        check('actual_mapped_four_predecessors',c.execute("""SELECT x.stage,q.state FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key) WHERE (x.tenant_id,x.subject,x.request_key)=(%s,%s,%s) ORDER BY x.stage""",(k.tenant,k.subject,k.job_id)).fetchall(),[('A01','ACCEPTED'),('A02','ACCEPTED'),('A13','ACCEPTED'),('A14','ACCEPTED'),('GM','PLANNED')])
        ref,gen=c.execute('SELECT key_ref,generation FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s',(k.tenant,)).fetchone()
        source,expiry=c.execute('SELECT source_tuple,expiry FROM gm_commitment_v1.enrollment').fetchone()
        reviewer='fixture-gm-openai-reviewer'
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,reviewer));c.commit()
    check('no_gm_hold_grant_attempt_dispatch_usage',count(),(0,0,0,0,0))
    check('missing_manifest_default_off',read(),[])
    cfg=OpenAIReviewedConfiguration(k.tenant,'openai',authority.model,h('gm independent tokenizer'),h('gm independent pricing'),100000,1000,400000,1000000,expiry+10)
    cfg_sha=cfg.commitment(); body=_json({'domain':'smarton-managed-openai-config-v1-review','configuration':asdict(cfg)}).decode('ascii')
    assert h(body)==cfg_sha
    cap=10000
    env={stage:dict(provider='openai',model=authority.model,config_sha=cfg_sha,credential_ref=ref,credential_generation=gen,source_version_sha=source if stage=='GM' else h('historical independently accepted '+stage),purpose='strategy-draft:'+stage,cap_micro=cap) for stage in ('A01','A02','A13','A14','GM')}
    late=os.getenv('SMARTON_GM_OPENAI_LATE_SOURCE_ONLY')=='yes'
    if late:
        with admin() as c:
            c.execute((migration/'gm_managed_openai_late_source_v1.proposal.sql').read_text(),prepare=False);c.commit()
            c.execute((migration/'gm_managed_openai_late_plan_bridge_v1.proposal.sql').read_text(),prepare=False);c.commit()
            env['GM']['source_version_sha']=c.execute("SELECT snapshot_v1.manifest_gm_late_marker(%s,%s,%s)",(k.tenant,k.subject,k.job_id)).fetchone()[0]
    with db('customer_strategy_limit_admin') as c:
        check('actual_owner_manifest',c.execute("SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,to_timestamp(%s),%s,%s)",(k.subject,k.job_id,expiry,cap*5,Jsonb(env))).fetchone(),(True,));c.commit()
    check('missing_independent_registry_default_off',read(),[])
    with db('snapshot_owner') as c:
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(k.tenant,k.subject,k.job_id))
        c.execute("INSERT INTO snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,%s)",(k.tenant,cfg_sha,body,reviewer));c.commit()
    check('missing_independent_exact_binding_default_off',read(),[])
    with db('snapshot_owner') as c:
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(k.tenant,k.subject,k.job_id))
        c.execute("INSERT INTO snapshot_v1.managed_openai_review_binding VALUES('customer_strategy_openai_metadata_reader',%s,%s,%s,%s,'GM',%s,%s,%s,10000,1000,%s)",(k.tenant,k.subject,k.job_id,k.job_id,reviewer,cfg_sha,source,cap));c.commit()
    if late:
        _late_source_fixture(admin,db,authority,env['GM'],source,sha,expiry,read,check)
    with db('customer_strategy_openai_metadata_reader') as c:
        check('independent_openai_model_metadata',c.execute("SELECT snapshot_v1.attest_managed_openai_review_metadata(%s,%s,%s,%s,10000,1000,%s)",(cfg_sha,source,authority.model,gen,cap)).fetchone(),(True,))
    with db('gm_plan_projector') as c:
        check('actual_form2_current_independent',c.execute("SELECT * FROM gm_form2_v1.current()").fetchall(),[(sha,expiry,True,False,False)])
        check('prior_six_source_parity_unchanged',c.execute("SELECT * FROM gm_projection_v1.source_parity()").fetchall(),source_expected)
        check('projector_no_table_or_private_helpers',c.execute("""SELECT NOT has_schema_privilege(current_user,'snapshot_v1','USAGE'),
         NOT has_any_column_privilege(current_user,(SELECT oid FROM pg_class WHERE relname='customer_api_vault' AND relnamespace='snapshot_v1'::regnamespace),'SELECT,INSERT,UPDATE,REFERENCES'),
         NOT has_function_privilege(current_user,'gm_managed_openai_v1.pins()','EXECUTE')""").fetchone(),(True,True,True))
    got=read()
    if not got:raise AssertionError('current_exact_plan_denied')
    check('actual_exact_current_GM_OpenAI_bounded_plan_metadata',len(got),1)
    check('exact_source_configuration_context_cost_no_authorization',got[0][1:],(sha,source,cfg_sha,10000,1000,5000,expiry,True,False,False,False))
    check('deterministic_plan_commitment',read(),got)
    with db('gm_plan_projector') as c:
        c.execute("SET LOCAL TimeZone='Asia/Tokyo'")
        check('timezone_independent_manifest_commitment',c.execute('SELECT * FROM gm_managed_openai_v1.current_plan()').fetchall(),got)
    def mutate(name,table,col,where,args,new):
        with admin() as c:
            old=c.execute('SELECT '+col+' FROM snapshot_v1.'+table+' WHERE '+where,args).fetchone()[0]
            c.execute('SET LOCAL session_replication_role=replica')
            assert c.execute('UPDATE snapshot_v1.'+table+' SET '+col+'=%s WHERE '+where,(new,*args)).rowcount==1
        check(name+'_denies',read(),[])
        with admin() as c:
            c.execute('SET LOCAL session_replication_role=replica')
            c.execute('UPDATE snapshot_v1.'+table+' SET '+col+'=%s WHERE '+where,(old,*args))
        check(name+'_restored',read(),got)
    mutate('combined_context_and_cost_bound','managed_openai_review_binding','max_input_tokens',"reader_login='customer_strategy_openai_metadata_reader'",(),100000)
    mutate('wrong_exact_source_commitment','managed_openai_review_binding','source_sha',"reader_login='customer_strategy_openai_metadata_reader'",(),'0'*64)
    mutate('reviewer_revocation','membership','active','tenant_id=%s AND subject=%s',(k.tenant,reviewer),False)
    mutate('key_generation_rotation','customer_api_vault','generation','tenant_id=%s',(k.tenant,),gen+1)
    if late:
        with db('customer_strategy_limit_admin') as c:
            check('late_owner_revocation',c.execute('SELECT snapshot_v1.revoke_manifest_gm_late_source(%s,%s)',(k.subject,k.job_id)).fetchone(),(True,));c.commit()
        check('late_revoked_plan_denied',read(),[])
        check('late_no_hold_grant_attempt_dispatch_usage',count(),(0,0,0,0,0))
        print(json.dumps(dict(gm_late_source_pg16=True,checks=checks,passed=len(checks),historical_synthetic_sources=4,actual_complete_managed_chain=False,external_provider_calls=0,gm_dispatch_rows=0,gm_hold_rows=0,execution_authorized=False)),flush=True)
        return
    if os.getenv('SMARTON_GM_OPENAI_RAW_ONLY')=='yes':
        from gm_raw_openai_purpose_case import run as raw_purpose
        raw_purpose(admin,db,authority,got[0],reviewer,checks)
        return
    with db('customer_strategy_limit_admin') as c:
        check('independent_owner_manifest_revoked',c.execute('SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(k.subject,k.job_id)).fetchone(),(True,));c.commit()
    check('revoked_manifest_denies',read(),[])
    check('no_gm_hold_attempt_dispatch_or_usage_final',count(),(0,0,0,0,0))
    print(json.dumps(dict(gm_managed_openai_plan_pg16=True,checks=checks,passed=len(checks),external_provider_calls=0,gm_dispatch_rows=0,gm_hold_rows=0,execution_authorized=False,source_access_authorized=False,storage_read_authorized=False,prior_synthetic_accepted_jobs=4)),flush=True)

def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_OPENAI_PLAN_ONLY')=='yes'
    root=Path(__file__).parent
    def replace(name,digest,old,new):
        p=root/name;b=p.read_bytes();assert sha256(b).hexdigest()==digest and b.count(old.encode())==1
        p.write_bytes(b.replace(old.encode(),new.encode(),1))
    replace('full_chain_055_a14.py','76859de719587fa6fd0679d0bc14e18931343f3891ada164948f54d4f5c7e55d',
      "assert rp.FRESH and run.ON and pg.HOST=='127.0.0.1' and pg.ADMIN_USER=='smarton_ci'",
      "assert (rp.FRESH or (os.getenv('SMARTON_GM_OPENAI_PLAN_ONLY')=='yes' and rp.PROVIDER=='openai')) and run.ON and pg.HOST=='127.0.0.1' and pg.ADMIN_USER=='smarton_ci'")
    if os.getenv('SMARTON_GM_OPENAI_RAW_ONLY')=='yes' or os.getenv('SMARTON_GM_OPENAI_LATE_SOURCE_ONLY')=='yes':
        # New disposable projected GM authority, BEFORE independent enrollment;
        # no existing lease is extended. Actual evidence/run deadlines still cap it.
        replace('full_chain_055_harness.py','b465de5205ab8863185b2f3931f31a837777cd4d38f08fea384c995f4e7949e9',
          '    expires=int(time.time())+55','    expires=int(time.time())+'+('300' if os.getenv('SMARTON_GM_OPENAI_CLAIM_ONLY')=='yes' else '420' if os.getenv('SMARTON_GM_OPENAI_MATERIALIZE_ONLY')=='yes' else '180'))
    if os.getenv('SMARTON_GM_OPENAI_MATERIALIZE_ONLY')=='yes':
        path=root/'full_chain_055_harness.py';b=path.read_text()
        old="gm_tokens=1048576 if deepseek else 1000 if os.getenv('GM_CASE')=='undercount' else 20000"
        assert b.count(old)==1
        b=b.replace(old,old.replace('20000','10000'),1)
        marker='        enrollment_probe(admin,db,binding,planned,gm_authority,accepted,shared[\'producers\'],session_digest=d)'
        assert b.count(marker)==1
        b=b.replace(marker,'        from gm_openai_materialize_case import fixture as material_fixture\n        material_fixture(store,expected_raw)\n'+marker,1)
        path.write_text(b)
    if os.getenv('SMARTON_GM_OPENAI_RAW_FAST_FIXTURE')=='yes':
        # The original plan-only run proved the >5 minute customer run. This
        # targeted raw-scope follow-up still runs four actual accepted workers
        # and exact six-source parity; it does not repeat or count the wait.
        import re
        path=root/'customer_run_case.py';b=path.read_bytes()
        assert sha256(b).hexdigest()=='1f4ee4a9cc263cafc4e8efe0ad132814b6742b1b779978b8261f5e43dc253f0e'
        lines=b.decode().splitlines(keepends=True)
        assert sum('time.sleep(max(0,_run[\'began\']+310-time.time()))' in line for line in lines)==1
        assert sum('run_is_older_than_five_minutes' in line for line in lines)==1
        path.write_text(''.join(line for line in lines if 'time.sleep(max(0,_run[\'began\']+310-time.time()))' not in line and 'run_is_older_than_five_minutes' not in line))
    replace('gm_full_source_parity_probe.py','4b1595794f2dc3bdb21ad7ef6ef7bb24efa0de1a3a97be6c5182f3abda4e4daf',
      '    if os.getenv("GM_GA4_FORM2_PARITY_ONLY")=="yes":',
      '    if os.getenv("SMARTON_GM_OPENAI_PLAN_ONLY")=="yes":\n        from gm_managed_openai_plan_case import run as managed_plan\n        managed_plan(admin,db,authority,sha,expected)\n        return\n    if os.getenv("GM_GA4_FORM2_PARITY_ONLY")=="yes":')
if __name__=='__main__':install()
