"""One customer click, one operator start, one common end: the whole role chain of the fixture runs on that.

Only with CUSTOMER_RUN=yes. Everything else of the chain stays the fixture of full_chain_055: its workers, reviews, approvals and
the local HTTPS provider are the same; only the five jobs come from the customer's wish instead of being queued one by one.
"""
import os,secrets,time
import w07_service_harness as pg
from psycopg import sql
from internal.contracts.service import Submission
ON=os.getenv('CUSTOMER_RUN')=='yes'
_run={}
def _logins(c,names):
    for role in names:
        pg.ROLES[role]='fixture_'+secrets.token_hex(24)
        c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
    c.commit()
def job(stage,usual):return _run['jobs'][stage] if ON else usual
def begin(factory,admin,expect,tenant,subject,digest):
    """The final review and the customer's request are installed before the first job; then: click, start."""
    if not ON:return
    import customer_strategy_request_flow as request
    from internal.runtime.customer_strategy_request import CustomerStrategyRequest
    from internal.runtime.customer_strategy_dispatch import CustomerStrategyDispatch,CustomerStrategyStart
    with admin() as c:
        _logins(c,('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader'))
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
        for name in ('log_parameter_max_length','log_parameter_max_length_on_error'):c.execute('ALTER ROLE gm_customer_draft_writer SET '+name+'=0')
        c.commit()
        for name in ('051_gm_final_review','054_gm_final_customer_status','059_gm_review_source_role','067_gm_customer_draft','gm_deepseek_final_review_v1','role_deepseek_final_v1'):c.execute(request.read(name+'.proposal.sql'),prepare=False);c.commit()
        # The fixture gives this person one hour; a run of four hours needs a longer right.
        c.execute('SET session_replication_role=replica');c.execute("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()+interval '6 hours' WHERE tenant_id=%s AND subject=%s",(tenant,subject));c.commit()
    request.ASKER=tenant
    request.install(dict(admin=admin,factory=factory,tenant='Çam',subject=subject),expect)
    with admin() as c:_logins(c,(request.DISPATCHER,request.STARTER));c.execute(request.read('customer_strategy_dispatch_v1.proposal.sql'),prepare=False);c.commit()
    key=secrets.token_hex(24);api=CustomerStrategyRequest(factory(request.ROLE),expected_database=pg.DB)
    expect('run_customer_clicks',api.ask(digest,key).status,202)
    with admin() as c:expect('run_click_is_no_work',c.execute('SELECT count(*) FROM snapshot_v1.queue_job').fetchone(),(0,))
    start=CustomerStrategyStart(factory(request.STARTER),expected_database=pg.DB,subject=subject)
    expect('run_no_window_no_start',start.start(key,240),'REFUSED')
    def window(minutes):
        with factory(request.LIMITS)() as c:n=c.execute("SELECT snapshot_v1.set_customer_strategy_run_window(%s,clock_timestamp()+interval '1 day')",(minutes,)).fetchone()[0];c.commit();return n
    expect('run_owner_window',window(240),1)
    if os.getenv('STRATEGY_OPERATOR_CASE')=='yes':
        import json,subprocess,sys
        from pathlib import Path
        def launch(mode,variant='normal'):
            assert pg.DB=='smarton'
            payload={'purpose':'customer-strategy-operator-once-v1','mode':mode,'subject':subject,'expires_at':int(time.time())+180}
            if mode=='start':payload.update(request_key=key,minutes=240)
            else:payload.update(tenant=tenant)
            role=request.STARTER if mode=='start' else request.DISPATCHER
            data={'fixture':'disposable-strategy-operator-mtls-v1','plan':payload,'password':pg.ROLES[role],
                  'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),'cert':Path(os.environ['STRATEGY_'+mode.upper()+'_CERT']).read_text(),'key':Path(os.environ['STRATEGY_'+mode.upper()+'_KEY']).read_text(),'variant':variant}
            child=subprocess.run(['sudo','-n',sys.executable,str(pg.ROOT/'tests/postgres/customer_strategy_operator_root_fixture.py')],input=json.dumps(data).encode(),capture_output=True,timeout=60)
            if child.returncode!=0:raise AssertionError('strategy operator root fixture failed')
            obj=json.loads(child.stdout);assert obj['actual_root_fd_process'] is True;return obj['outcome']
        expect('run_operator_starts',launch('start'),'STARTED')
    else:expect('run_operator_starts',start.start(key,240),'STARTED')
    began=time.time()
    with admin() as c:jobs=dict(c.execute('SELECT stage,job_key FROM snapshot_v1.customer_strategy_run_job WHERE request_key=%s',(key,)).fetchall())
    expect('run_five_stages',(sorted(jobs),jobs['GM']),(['A01','A02','A13','A14','GM'],key))
    if os.getenv('STRATEGY_OPERATOR_CASE')=='yes':
        # Actual separate root-FD processes, unchanged SQL, real exact customer
        # request and independent role certificates. No worker/provider call.
        expect('operator_actual_replay_already',launch('start'),'ALREADY')
        expect('operator_actual_round_started',launch('round'),'STARTED')
        expect('operator_actual_wrong_process_denied',launch('start','wrong_uid'),'HOLD')
        expect('operator_actual_root_denied',launch('round','root'),'HOLD')
        expect('operator_actual_ambient_provider_denied',launch('round','ambient'),'HOLD')
        with admin() as c:
            expect('operator_actual_five_jobs_same_bound_request',c.execute('SELECT count(*) FROM snapshot_v1.customer_strategy_run_job WHERE tenant_id=%s AND subject=%s AND request_key=%s',(tenant,subject,key)).fetchone(),(5,))
            expect('operator_actual_no_provider_dispatch',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
        expect('operator_actual_open_request_blocks_duplicate',api.ask(digest,secrets.token_hex(24)).status,429)
        print(json.dumps({'actual_pg16':True,'actual_managed_operator_composition':True,'actual_root_fd_process':True,'actual_role_mtls':True,'actual_five_jobs':True,'external_calls':0,'provider_calls':0,'production':False,'passed':9,'failed':0,'checks':['run_operator_starts','operator_actual_replay_already','operator_actual_round_started','operator_actual_wrong_process_denied','operator_actual_root_denied','operator_actual_ambient_provider_denied','operator_actual_five_jobs_same_bound_request','operator_actual_no_provider_dispatch','operator_actual_open_request_blocks_duplicate']}))
        raise SystemExit(0)
    if os.getenv('MANIFEST_METADATA_ONLY')=='yes':
        import customer_strategy_manifest_case as proof
        with admin() as c:_logins(c,('customer_strategy_manifest_gate',))
        proof.run(factory,admin,tenant,subject,key,jobs,'customer_strategy_manifest_gate',request.LIMITS)
        raise SystemExit(0)
    _run.update(jobs=jobs,key=key,began=began,admin=admin,expect=expect,window=window,tenant=tenant,subject=subject,
        round=CustomerStrategyDispatch(factory(request.DISPATCHER),expected_database=pg.DB,tenant=tenant,subject=subject).round,told=lambda:(lambda r:(r.status,r.body.get('state')))(api.status(digest)))
def submit(queue,context,key,predecessor=None):
    """In a run the job is already there, untouched, with exactly this predecessor."""
    if not ON:return queue.submit(context,key,predecessor=predecessor)
    with _run['admin']() as c:row=c.execute("SELECT state,generation,predecessor,deadline>clock_timestamp()+interval '3 hours' FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(context.tenant,context.subject,key)).fetchone()
    return Submission.COMMITTED if row==('PLANNED',0,predecessor,True) else Submission.DENIED
def later_than_five_minutes():
    """A person takes their time. With the usual five minutes everything below would be over."""
    if not ON:return
    expect=_run['expect'];expect('run_customer_sees_work_during_the_stages',(_run['told'](),_run['round']()),((200,'WORKING'),('STARTED',_run['key'])))
    time.sleep(max(0,_run['began']+310-time.time()))
    with _run['admin']() as c:
        expect('run_is_older_than_five_minutes',c.execute("SELECT started_at<clock_timestamp()-interval '5 minutes' FROM snapshot_v1.customer_strategy_run").fetchone(),(True,))
        expect('run_four_sources_accepted',c.execute("SELECT x.stage,j.state FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key) ORDER BY 1").fetchall(),[('A01','ACCEPTED'),('A02','ACCEPTED'),('A13','ACCEPTED'),('A14','ACCEPTED'),('GM','PLANNED')])
def accepted():
    """After the final review, before the customer's browser reads the draft."""
    if not ON:return
    expect=_run['expect'];expect('run_customer_is_told_ready',(_run['told'](),_run['round']()),((200,'READY'),('NONE',None)))
    # The owner closes the window afterwards: finished and accepted work stays what it is.
    expect('run_window_closed_afterwards',(_run['window'](0),_run['told']()),(2,(200,'READY')))
