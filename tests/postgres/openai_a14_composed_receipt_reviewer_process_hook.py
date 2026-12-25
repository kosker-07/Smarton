"""Disposable adapter for the exact managed A14 positive TLS fixture.

Consumes the exact protected raw response and reviewed request supplied by
separate root broker fixture. No canonical transport or receipt mutation
outside the independent reviewer process itself.
"""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import base64,json,os,subprocess,sys,time
from psycopg import sql
import w07_service_harness as pg
from internal.runtime.provider_broker_process_proposal import _wire
from internal.runtime.provider_openai_managed_downstream_response_review import review_managed_a14_response

ROLE='production_usage_reviewer'
REVIEWER_UID=61241

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A14_COMPOSED_REVIEWER_PROCESS_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')

def exercise(admin,a,req,policy,permit,raw,response,check,expect_positive=True):
    assert type(expect_positive) is bool
    safety()
    exact=review_managed_a14_response(req,policy,permit,raw)
    check('stage_A14_reviewer_process_parent_expected_only',exact,response)
    permit_dict={k:getattr(permit,k) for k in ('configuration_sha256','deadline','approved_input_tokens',
         'input_rate_microusd_per_million','output_rate_microusd_per_million','owner_cap_microusd')}
    # No credential reference, challenge, broker credential, worker private
    # draft bytes/path, raw model key or ciphertext in the supervisor packet.
    plan={'purpose':'disposable-managed-openai-a14-independent-receipt-v1','database':pg.DB,
          'expires_at':min(int(time.time())+40,permit.deadline-1),
          'authority':asdict(a),'authority_sha':sha256(_wire(asdict(a))).hexdigest(),
          'request_sha':req.request_sha256,'payload_sha':permit.payload_sha256,'response_sha':sha256(raw).hexdigest(),
          'permit':permit_dict,'evidence':[{'id':ev.artifact_id,'sha256':ev.sha256,'content_b64':base64.b64encode(ev.content).decode()} for ev in req.evidence]}
    assert plan['expires_at']>time.time()+8
    inp={'fixture':'disposable-smarton-managed-a14-independent-reviewer','reviewer_password':pg.ROLES[ROLE],
         'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),'plan':plan,'raw_b64':base64.b64encode(raw).decode()}
    data=_wire(inp)
    check('stage_A14_reviewer_process_no_broker_key_dsn_or_credential_reference',all(x not in data for x in
          (pg.ROLES['role_attempt_runtime'].encode(),pg.ROLES['customer_strategy_a14_stage_transport_broker'].encode(),
           b'sk-synthetic-never-sent-a01',b'sk-synthetic-never-sent-a02',b'sk-synthetic-never-sent-a13',b'sk-synthetic-never-sent-a14',permit.credential_ref.encode(),b'smarton-vault-key')),True)
    settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    from internal.runtime.provider_openai_a14_composed_receipt_reviewer_process import A01_CONFIRM,A02_CONFIRM,A13_CONFIRM,A14_CONFIRM
    with admin() as c:
        old=dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(ROLE,)).fetchone()[0] or []))
        grants={sig:c.execute('SELECT has_function_privilege(%s,%s,\'EXECUTE\')',(ROLE,sig)).fetchone()[0] for sig in (A01_CONFIRM,A02_CONFIRM,A13_CONFIRM,A14_CONFIRM)}
        for sig,present in grants.items():
            if not present:c.execute(sql.SQL('GRANT EXECUTE ON FUNCTION '+sig+' TO {}').format(sql.Identifier(ROLE)))
        for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(ROLE),sql.Identifier(setting)))
        c.commit()
    positive_only=os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert not positive_only or expect_positive
    try:
        result=subprocess.run(['sudo','-n','env','GITHUB_ACTIONS=true','SMARTON_A14_COMPOSED_REVIEWER_PROCESS_DISPOSABLE_ONLY=yes',
             'SMARTON_A14_REVIEWER_STATIC='+os.getenv('SMARTON_A14_REVIEWER_STATIC',''),'SMARTON_A14_REVIEWER_POSITIVE_ONLY='+('yes' if positive_only else 'no'),sys.executable,str(Path(__file__).with_name('openai_a14_composed_receipt_reviewer_process_case.py'))],
            input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=35)
        check('stage_A14_reviewer_process_supervisor_exit',(result.returncode,result.stderr),(0,b''))
        replies=json.loads(result.stdout)
        if positive_only:
            check('stage_A14_reviewer_process_single_actual_positive_case',[x['kind'] for x in replies],['positive'])
            check('stage_A14_reviewer_process_distinct_actual_pids',len({x['actual_pid'] for x in replies}),1)
            check('stage_A14_reviewer_process_all_private_path_access_denied',[x['private_paths_denied'] for x in replies],[True])
            positive=replies[0];e=exact.evidence
        else:
            kinds=['wrong_uid','wrong_raw','wrong_request','wrong_payload','wrong_policy','wrong_campaign_receipt','missing_unknown','extra_mount','positive','replay']
            check('stage_A14_reviewer_process_all_ten_actual_cases',[x['kind'] for x in replies],kinds)
            check('stage_A14_reviewer_process_distinct_actual_pids',len({x['actual_pid'] for x in replies}),10)
            check('stage_A14_reviewer_process_all_private_path_access_denied',[x['private_paths_denied'] for x in replies],[True]*10)
            for item,stage in zip(replies[:8],('review','review','review','review','review','review','review','mount')):
                check('stage_A14_reviewer_process_'+item['kind']+'_fail_closed',(item['code'],item['result']['status'],item['result']['stage']),(78,'HOLD',stage))
            if not expect_positive:
                check('stage_A14_reviewer_process_no_observation_confirm_denied',(replies[8]['code'],replies[8]['result']['status'],replies[8]['result']['stage']),(78,'HOLD','confirm'))
                check('stage_A14_reviewer_process_no_observation_replay_denied',(replies[9]['code'],replies[9]['result']['status'],replies[9]['result']['stage']),(78,'HOLD','confirm'))
                with admin() as c:
                    check('stage_A14_reviewer_process_no_false_confirmation_receipt',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_stage_a14_response_reviewed WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)",(a.key.job_id,a.key.job_id)).fetchone(),(0,0))
                return exact
            positive=replies[8];e=exact.evidence
        check('stage_A14_reviewer_process_actual_nonroot_receipt',(positive['code'],positive['result']),
            (0,{'status':'RECEIPT_COMMITTED','pid':positive['actual_pid'],'uid':REVIEWER_UID,
            'request_sha':e.request_sha256,'payload_sha':e.payload_sha256,'response_sha':e.response_sha256,
            'reply_sha':e.reply_sha256,'normalized_sha':exact.normalized_sha256,'usage':asdict(exact.usage),
            'exact_acl':True,'protected_mount':True}))
        if not positive_only:check('stage_A14_reviewer_process_fresh_replay_denied_before_receipt',(replies[9]['code'],replies[9]['result']['status'],replies[9]['result']['stage']),(78,'HOLD','confirm'))
        check('stage_A14_reviewer_process_no_raw_response_or_key_stdout',raw not in result.stdout and b'sk-synthetic-never-sent-a14' not in result.stdout and pg.ROLES[ROLE].encode() not in result.stdout,True)
        with admin() as c:
            check('stage_A14_reviewer_process_exact_durable_confirmation',c.execute("""SELECT normalized_output_sha,response_sha,reviewer_login FROM snapshot_v1.manifest_stage_a14_response_reviewed WHERE job_id=%s""",(a.key.job_id,)).fetchone(),
                  (exact.normalized_sha256,e.response_sha256,ROLE))
            check('stage_A14_reviewer_process_exact_independent_receipt',c.execute("""SELECT request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd,provider
             FROM snapshot_v1.production_usage_receipt WHERE job_id=%s""",(a.key.job_id,)).fetchone(),
             (e.request_sha256,e.payload_sha256,e.configuration_sha256,e.response_id_sha256,e.response_sha256,e.reply_sha256,
              exact.usage.input_tokens,exact.usage.output_tokens,exact.usage.cost_microusd,'openai'))
            check('stage_A14_reviewer_process_one_confirmation_one_receipt',c.execute("""SELECT
              (SELECT count(*) FROM snapshot_v1.manifest_stage_a14_response_reviewed WHERE job_id=%s),
              (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(a.key.job_id,a.key.job_id)).fetchone(),(1,1))
        return exact
    finally:
        with admin() as c:
            for sig,present in grants.items():
                if not present:c.execute(sql.SQL('REVOKE EXECUTE ON FUNCTION '+sig+' FROM {}').format(sql.Identifier(ROLE)))
            for setting in settings:
                if setting in old:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(ROLE),sql.Identifier(setting),sql.Literal(old[setting])))
                else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(ROLE),sql.Identifier(setting)))
            c.commit()
            check('stage_A14_reviewer_process_log_settings_restored',dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(ROLE,)).fetchone()[0] or [])),old)

