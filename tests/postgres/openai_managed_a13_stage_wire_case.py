"""Actual composed A01/A02 route + independent A13 form2/V6/V7 admission.
One-shot canonical dispatch and MAY_HAVE_SENT are persisted before any bytes.
No A13 wire, provider, receipt, or cost. Disposable PostgreSQL16 only.
"""
import os,time,sys
from hashlib import sha256
from pathlib import Path
from psycopg import sql
import psycopg
import w07_service_harness as pg
import customer_run_case as customer
from internal.runtime.managed_openai_four_late_v8_a02_a13_route_worker_rpc import pin_specs

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A13_STAGE_WIRE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'

def run(factory,admin,t,s,root,key,a,req,p,repo,attempt,check):
    safety();j=key.job_id;ep=2;broker='customer_strategy_a13_stage_transport_broker';runtime='role_attempt_runtime';actor='fixture-a13-wire-broker';reviewer='customer_strategy_a13_stage_launch_reviewer'
    challenge=b'W'*32;h=sha256(challenge).hexdigest();request=req.request_sha256;payload=p['provider']['payload_sha256'];model=a.model
    migration=Path(__file__).resolve().parents[2]/'internal/db'
    sigs=tuple('snapshot_v1.stage_a13_'+n+'(text,text,text,text,bigint,bigint,bytea,text,text,text)' for n in ('arm_dispatch','admit_wire','committed_wire_current','finish_wire_unknown'))
    settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    def prior(c):
        names=('manifest_launch_binding','manifest_launch_approval','manifest_launch_observed','manifest_broker_binding','manifest_broker_request','manifest_broker_consumed','manifest_broker_wire_admission','manifest_broker_response_observed','manifest_broker_response_reviewed','manifest_stage_launch_binding','manifest_stage_launch_approval','manifest_stage_launch_revoked','manifest_stage_launch_observed','manifest_stage_broker_binding','manifest_stage_broker_request','manifest_stage_broker_consumed','manifest_stage_broker_unknown','manifest_stage_a02_send_enable','manifest_stage_a02_dispatch_scope','manifest_stage_a02_wire_admission')
        return tuple(c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1."+name+" x").fetchone()[0] for name in names)
    def ledger(c):
        return c.execute("""SELECT r.amount,b.held,b.settled,(SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key)
          FROM snapshot_v1.reservation r JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key=%s""",(t,a.reservation_id)).fetchone()
    def counts(c):
        return c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_a13_stage_broker_request WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.manifest_a13_stage_broker_consumed WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.manifest_stage_a13_dispatch_scope WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.manifest_stage_a13_wire_admission WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(j,)*6).fetchone()
    with admin() as c:
        old=prior(c);wirefp=c.execute("SELECT snapshot_v1.broker_wire_catalog_fingerprint(),snapshot_v1.stage_a02_wire_catalog_fingerprint()").fetchone()
        customer._logins(c,(broker,))
        for name in ('customer_strategy_manifest_openai_a13_stage_broker.proposal.sql','customer_strategy_manifest_openai_a13_stage_wire_draft.proposal.sql','customer_strategy_manifest_openai_a13_dispatch_route.proposal.sql'):
            c.execute((migration/name).read_text(),prepare=False);c.commit()
        check('a13_wire_exact_composed_prereqs',c.execute("SELECT snapshot_v1.stage_a13_wire_prereqs(),snapshot_v1.a13_stage_broker_prereqs(),snapshot_v1.stage_a02_wire_prereqs(),snapshot_v1.stage_broker_prereqs(),snapshot_v1.manifest_transport_catalog(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone(),(True,)*9)
        check('a13_wire_ungranted_defaults',c.execute("SELECT count(*) FROM pg_proc p WHERE p.oid=ANY(ARRAY(SELECT to_regprocedure(x) FROM unnest(%s::text[]) x)) AND (has_function_privilege(%s,p.oid,'EXECUTE') OR has_function_privilege(%s,p.oid,'EXECUTE'))",(list(sigs),runtime,broker)).fetchone(),(0,))
        check('a13_wire_initial_empty_no_dispatch',counts(c),(0,0,0,0,0,0))
        for stage in ('A01','A02','A13','A14'):
            for sig,fixed,_,_,_ in pin_specs(stage):
                actual=c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()[0]
                check('a13_wire_v8_'+stage+'_'+sig.split('(')[0].split('.')[-1],fixed is None or actual==fixed,True)
        c.execute((migration/'customer_strategy_manifest_openai_a13_stage_wire_private_grants.proposal.sql').read_text(),prepare=False);c.commit()
        check('a13_wire_private_isolated_callbacks_exact',c.execute("SELECT snapshot_v1.stage_a13_wire_prereqs()").fetchone(),(True,))
        launch,plan,source,ref,conf=c.execute("SELECT encode(sha256(convert_to(to_jsonb(x)::text,'UTF8')),'hex'),plan_sha,source_sha,credential_ref,configuration_sha FROM snapshot_v1.manifest_a13_stage_launch_approval x WHERE job_id=%s",(j,)).fetchone()
        check('a13_wire_actual_PRESEND_form2',c.execute("SELECT state,attempt_id,request_sha256 FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone(),('PRESEND',attempt.attempt_id,request))
        before=dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(runtime,)).fetchone()[0] or []))
        for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(runtime),sql.Identifier(setting)))
        c.commit()
    def call(role,q,args):
        with factory(role)() as c:
            v=c.execute(q,args).fetchone()[0];c.commit();return v
    def bind_runtime(c):
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
    def bind_owner(c):
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.a13_stage_broker_job',%s,true),set_config('smarton.a13_stage_broker_epoch',%s,true)",(t,s,j,str(ep)))
    def args(ch=challenge,r=request,pa=payload,mo=model,epoch=ep):
        return t,s,j,key.worker_actor,1,epoch,ch,r,pa,mo
    def rpc(name,params=None):
        with factory(runtime)() as c:
            bind_runtime(c)
            try:v=c.execute("SELECT snapshot_v1.stage_a13_"+name+"("+','.join(['%s']*10)+")",params or args()).fetchone()[0]
            except psycopg.errors.InsufficientPrivilege:c.rollback();return False
            c.commit();return v
    def owner_enable(expires):
        with factory('snapshot_owner')() as c:
            bind_owner(c);c.execute("INSERT INTO snapshot_v1.manifest_stage_a13_send_enable VALUES(%s,%s,%s,%s,%s,to_timestamp(%s))",(t,s,j,ep,launch,expires));c.commit()
    def no_route(label):
        with factory(runtime)() as c:
            bind_runtime(c)
            a8=(t,s,j,key.worker_actor,1,request,payload,model)
            check(label+'_dispatch',c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",a8).fetchall(),[])
            check(label+'_reverify',c.execute("SELECT * FROM snapshot_v1.reverify_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",a8).fetchall(),[])
            check(label+'_cipher',c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",a8[:5]+(ref,conf)).fetchone(),(0,))
    try:
        with factory('snapshot_seed')() as c:
            pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'customer_strategy_transport_broker',true)",(t,actor));c.commit()
        with factory('snapshot_owner')() as c:
            bind_owner(c);c.execute("INSERT INTO snapshot_v1.manifest_a13_stage_broker_binding VALUES(%s,%s,%s,%s,'A13',%s,%s)",(t,s,j,ep,broker,actor));c.commit()
        expires=min(int(time.time())+30,a.lease_until-1);assert expires>time.time()+7
        check('a13_wire_actual_independent_request',call(broker,"SELECT snapshot_v1.request_stage_a13_broker(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))",(t,s,j,ep,launch,plan,source,request,payload,h,expires)),True)
        no_route('a13_wire_default_off')
        check('a13_wire_no_owner_enable_arm_denied',rpc('arm_dispatch'),False)
        with admin() as c:check('a13_wire_no_owner_no_burn',counts(c),(1,0,0,0,0,0))
        owner_enable(expires-1)
        check('a13_wire_wrong_challenge_arm_denied',rpc('arm_dispatch',args(ch=b'X'*32)),False)
        check('a13_wire_wrong_payload_arm_denied',rpc('arm_dispatch',args(pa='0'*64)),False)
        check('a13_wire_wrong_model_arm_denied',rpc('arm_dispatch',args(mo='wrong-model')),False)
        check('a13_wire_admit_without_same_XID_scope_denied',rpc('admit_wire'),False)
        with admin() as c:check('a13_wire_wrong_scope_no_burn',counts(c),(1,0,0,0,0,0))
        with factory(runtime)() as c:
            bind_runtime(c)
            q="SELECT snapshot_v1.stage_a13_"
            marks='('+','.join(['%s']*10)+')'
            check('a13_wire_actual_one_shot_arm',c.execute(q+'arm_dispatch'+marks,args()).fetchone(),(True,))
            a8=(t,s,j,key.worker_actor,1,request,payload,model)
            dispatch=c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",a8).fetchall()
            check('a13_wire_actual_same_XID_dispatch_exact',len(dispatch)==1 and dispatch[0][0:2]==(ref,conf),True)
            check('a13_wire_actual_same_XID_reverify',c.execute("SELECT * FROM snapshot_v1.reverify_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",a8).fetchall(),dispatch)
            check('a13_wire_actual_same_XID_cipher_presence_only',c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",a8[:5]+(ref,conf)).fetchone(),(1,))
            check('a13_wire_actual_durable_admission',c.execute(q+'admit_wire'+marks,args()).fetchone(),(True,))
            check('a13_wire_uncommitted_witness_denied',c.execute(q+'committed_wire_current'+marks,args()).fetchone(),(False,))
            c.commit()
        with admin() as c:
            check('a13_wire_actual_one_dispatch_admission_no_receipt',counts(c),(1,1,1,1,1,0))
            row=c.execute("""SELECT z.state,z.transaction_id=x.transaction_id,z.challenge_sha,z.attempt_id,z.request_sha,z.payload_sha,z.configuration_sha,z.credential_ref,z.credential_generation,z.correlation FROM snapshot_v1.manifest_stage_a13_wire_admission z JOIN snapshot_v1.manifest_stage_a13_dispatch_scope x USING(tenant_id,subject,job_id,epoch) WHERE z.job_id=%s""",(j,)).fetchone()
            corr='smarton-review-'+sha256(b'openai-loopback-review-v1\0'+bytes.fromhex(request)).hexdigest()
            check('a13_wire_exact_MAY_HAVE_SENT_lineage',row[:8],('MAY_HAVE_SENT',True,h,attempt.attempt_id,request,payload,conf,ref))
            check('a13_wire_exact_correlation',row[9],corr)
        check('a13_wire_committed_current_actual',rpc('committed_wire_current'),True)
        check('a13_wire_replay_arm_denied',rpc('arm_dispatch'),False)
        check('a13_wire_replay_admit_denied',rpc('admit_wire'),False)
        no_route('a13_wire_postcommit_direct')
        check('a13_wire_wrong_challenge_postcommit_denied',rpc('committed_wire_current',args(ch=b'X'*32)),False)
        with factory('ga4_binding_approver')() as c:
            pg.bind(c,t);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(s,))
            c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,'fixture-a13-late-current',1,1,'222','333',2,%s,true,clock_timestamp()+interval '1 hour')",(t,s,sha256(b'fixture A13 wire rotation').digest()));c.commit()
        check('a13_wire_postcommit_GA4_rotation_denial',rpc('committed_wire_current'),False)
        with admin() as c:c.execute("DELETE FROM snapshot_v1.ga4_live_credential WHERE tenant_id=%s AND subject=%s AND account='fixture-a13-late-current' AND credential_generation=2",(t,s));c.commit()
        check('a13_wire_postcommit_owner_revocation',call('customer_strategy_limit_admin','SELECT snapshot_v1.revoke_manifest_a13_late_source(%s,%s,%s)',(s,root,j)),True)
        check('a13_wire_postcommit_owner_revoked_denial',rpc('committed_wire_current'),False)
        with admin() as c:c.execute("DELETE FROM snapshot_v1.manifest_a13_late_source_revoked WHERE job_id=%s",(j,));c.commit()
        check('a13_wire_postcommit_reviewer_revocation',call(reviewer,'SELECT snapshot_v1.revoke_stage_a13_launch(%s,%s,%s,%s)',(t,s,j,ep)),True)
        check('a13_wire_postcommit_reviewer_revoked_denial',rpc('committed_wire_current'),False)
        with admin() as c:c.execute("DELETE FROM snapshot_v1.manifest_a13_stage_launch_revoked WHERE job_id=%s",(j,));c.commit()
        check('a13_wire_postcommit_restored_current',rpc('committed_wire_current'),True)
        check('a13_wire_wrong_challenge_unknown_denied',rpc('finish_wire_unknown',args(ch=b'X'*32)),False)
        with admin() as c:before_terminal=ledger(c)
        check('a13_wire_exact_reservation_held_without_budget_receipt',before_terminal is not None and before_terminal[0]>0 and before_terminal[1]>=before_terminal[0] and before_terminal[3]==0,True)
        if os.getenv('A13_STAGE_WIRE_CASE')=='unknown':
            check('a13_wire_conservative_UNKNOWN_after_admission',rpc('finish_wire_unknown'),True)
            check('a13_wire_unknown_replay_denied',rpc('finish_wire_unknown'),False)
            check('a13_wire_unknown_current_denied',rpc('committed_wire_current'),False)
        is_unknown=os.getenv('A13_STAGE_WIRE_CASE')=='unknown'
        expected='UNKNOWN_EXTERNAL' if is_unknown else 'PRESEND'
        expected_outbox='UNKNOWN_EXTERNAL' if is_unknown else 'HELD'
        with admin() as c:
            check('a13_wire_final_exact_attempt_outbox_no_receipt',c.execute("""SELECT a.state,o.state,a.output_sha256,a.cost_microusd FROM snapshot_v1.role_attempt a JOIN snapshot_v1.role_attempt_grant g USING(tenant_id,subject,job_id,lease_generation) JOIN snapshot_v1.outbox o ON (g.tenant_id,g.reservation_id)=(o.tenant_id,o.request_key) WHERE a.job_id=%s""",(j,)).fetchone(),(expected,expected_outbox,None,None))
            check('a13_wire_terminal_exact_budget_no_release_or_charge',ledger(c),before_terminal)
            check('a13_wire_final_one_admission_no_receipt',counts(c),(1,1,1,1,1,0))
            check('a13_wire_A01_A02_history_exact',prior(c),old)
            check('a13_wire_A01_A02_catalogs_exact',c.execute("SELECT snapshot_v1.broker_wire_catalog_fingerprint(),snapshot_v1.stage_a02_wire_catalog_fingerprint()").fetchone(),wirefp)
            check('a13_wire_final_composed_prereqs',c.execute("SELECT snapshot_v1.stage_a13_wire_prereqs(),snapshot_v1.stage_a02_wire_prereqs(),snapshot_v1.manifest_transport_catalog(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone(),(True,)*5)
    finally:
        with admin() as c:
            for setting in settings:
                if setting in before:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(runtime),sql.Identifier(setting),sql.Literal(before[setting])))
                else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(runtime),sql.Identifier(setting)))
            c.commit()
            check('a13_wire_runtime_settings_restored',dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(runtime,)).fetchone()[0] or [])),before)

def install():
    safety()
    import openai_managed_a13_v5_a02_route_case as prior
    prior.install()
    folder=Path(__file__).resolve().parent
    p=folder/'openai_managed_a13_late_source_case.py'
    s=p.read_text()
    marker="    isolated_claim(factory,admin,t,s,root,key,authority,req,base,contract,content,evidence,check)"
    repl="    attempt=isolated_claim(factory,admin,t,s,root,key,authority,req,base,contract,content,evidence,check)\n    from openai_managed_a13_stage_launch_case import run as stage_launch\n    from internal.skills.role_attempts import RoleAttemptRepository\n    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True,provider_mode='openai')\n    stage_launch(factory,admin,t,s,root,key,authority,req,execution,repo,attempt,check)"
    assert s.count(marker)==1;p.write_text(s.replace(marker,repl,1))
    p=folder/'openai_managed_a13_stage_launch_case.py';s=p.read_text()
    marker="        check('stage_A13_A01_receipt_release_exact',c.execute(\"SELECT snapshot_v1.a13_stage_launch_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()\").fetchone(),(True,)*3)"
    extra="\n    from openai_managed_a13_stage_wire_case import run as wire\n    wire(factory,admin,t,s,root,key,a,req,p,repo,attempt,check)"
    assert s.count(marker)==1;p.write_text(s.replace(marker,marker+extra,1))
    stage=folder/'openai_managed_a02_stage_launch_case.py';s=stage.read_text()
    marker="    from openai_managed_a13_v5_a02_route_case import post_check\n    post_check(factory,admin,t,s,root,key,a,req,p,check)"
    assert s.count(marker)==1;stage.write_text(s.replace(marker,"",1))
if __name__=='__main__':install()
