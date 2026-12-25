"""Disposable adapter for the exact managed A01 positive TLS fixture.

Replaces only its in-process positive independent reviewer call in CI; the
canonical broker admission, observation, wire, attempt/receipt tables, output
promotion and A15 review are unchanged.
"""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import base64,json,os,subprocess,sys,time
from psycopg import sql
import w07_service_harness as pg
from internal.runtime.provider_broker_process_proposal import _wire
from internal.runtime.provider_openai_managed_a01_response_review import review_managed_a01_response

ROLE='production_usage_reviewer'
REVIEWER_UID=61241

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A01_REVIEWER_PROCESS_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')

def exercise(admin,a,req,policy,permit,raw,response,check):
    safety()
    exact=review_managed_a01_response(req,policy,permit,raw)
    check('reviewer_process_parent_expected_only',exact,response)
    permit_dict={k:getattr(permit,k) for k in ('configuration_sha256','deadline','approved_input_tokens',
         'input_rate_microusd_per_million','output_rate_microusd_per_million','owner_cap_microusd')}
    # No credential reference, challenge, broker credential, worker private
    # draft bytes/path, raw model key or ciphertext in the supervisor packet.
    plan={'purpose':'disposable-managed-openai-a01-independent-receipt-v1','database':pg.DB,
          'expires_at':min(int(time.time())+40,permit.deadline-1),
          'authority':asdict(a),'authority_sha':sha256(_wire(asdict(a))).hexdigest(),
          'request_sha':req.request_sha256,'payload_sha':permit.payload_sha256,'response_sha':sha256(raw).hexdigest(),
          'permit':permit_dict,'evidence':[{'id':ev.artifact_id,'sha256':ev.sha256,'content_b64':base64.b64encode(ev.content).decode()} for ev in req.evidence]}
    assert plan['expires_at']>time.time()+8
    inp={'fixture':'disposable-smarton-managed-a01-independent-reviewer','reviewer_password':pg.ROLES[ROLE],
         'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),'plan':plan,'raw_b64':base64.b64encode(raw).decode()}
    data=_wire(inp)
    check('reviewer_process_no_broker_key_dsn_or_credential_reference',all(x not in data for x in
          (pg.ROLES['role_attempt_runtime'].encode(),pg.ROLES['customer_strategy_transport_broker'].encode(),
           b'sk-synthetic-never-sent-a01',permit.credential_ref.encode(),b'smarton-vault-key')),True)
    settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    with admin() as c:
        old=dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(ROLE,)).fetchone()[0] or []))
        for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(ROLE),sql.Identifier(setting)))
        c.commit()
    try:
        result=subprocess.run(['sudo','-n','env','GITHUB_ACTIONS=true','SMARTON_A01_REVIEWER_PROCESS_DISPOSABLE_ONLY=yes',
             sys.executable,str(Path(__file__).with_name('openai_a01_receipt_reviewer_process_case.py'))],
            input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=35)
        check('reviewer_process_supervisor_exit',(result.returncode,result.stderr),(0,b''))
        replies=json.loads(result.stdout)
        kinds=['wrong_uid','wrong_raw','wrong_request','wrong_payload','extra_mount','positive','replay']
        check('reviewer_process_all_seven_actual_cases',[x['kind'] for x in replies],kinds)
        check('reviewer_process_distinct_actual_pids',len({x['actual_pid'] for x in replies}),7)
        check('reviewer_process_all_private_path_access_denied',[x['private_paths_denied'] for x in replies],[True]*7)
        for item,stage in zip(replies[:5],('review','review','review','review','mount')):
            check('reviewer_process_'+item['kind']+'_fail_closed',(item['code'],item['result']['status'],item['result']['stage']),(78,'HOLD',stage))
        positive=replies[5];e=exact.evidence
        check('reviewer_process_actual_nonroot_receipt',(positive['code'],positive['result']),
            (0,{'status':'RECEIPT_COMMITTED','pid':positive['actual_pid'],'uid':REVIEWER_UID,
            'request_sha':e.request_sha256,'payload_sha':e.payload_sha256,'response_sha':e.response_sha256,
            'reply_sha':e.reply_sha256,'normalized_sha':exact.normalized_sha256,'usage':asdict(exact.usage),
            'exact_acl':True,'protected_mount':True}))
        check('reviewer_process_fresh_replay_denied_before_receipt',(replies[6]['code'],replies[6]['result']['status'],replies[6]['result']['stage']),(78,'HOLD','confirm'))
        check('reviewer_process_no_raw_response_or_key_stdout',raw not in result.stdout and b'sk-synthetic-never-sent-a01' not in result.stdout and pg.ROLES[ROLE].encode() not in result.stdout,True)
        with admin() as c:
            check('reviewer_process_exact_durable_confirmation',c.execute("""SELECT normalized_output_sha,response_sha,reviewer_login FROM snapshot_v1.manifest_broker_response_reviewed WHERE job_id=%s""",(a.key.job_id,)).fetchone(),
                  (exact.normalized_sha256,e.response_sha256,ROLE))
            check('reviewer_process_exact_independent_receipt',c.execute("""SELECT request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd,provider
             FROM snapshot_v1.production_usage_receipt WHERE job_id=%s""",(a.key.job_id,)).fetchone(),
             (e.request_sha256,e.payload_sha256,e.configuration_sha256,e.response_id_sha256,e.response_sha256,e.reply_sha256,
              exact.usage.input_tokens,exact.usage.output_tokens,exact.usage.cost_microusd,'openai'))
            check('reviewer_process_one_confirmation_one_receipt',c.execute("""SELECT
              (SELECT count(*) FROM snapshot_v1.manifest_broker_response_reviewed WHERE job_id=%s),
              (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(a.key.job_id,a.key.job_id)).fetchone(),(1,1))
        return exact
    finally:
        with admin() as c:
            for setting in settings:
                if setting in old:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(ROLE),sql.Identifier(setting),sql.Literal(old[setting])))
                else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(ROLE),sql.Identifier(setting)))
            c.commit()
            check('reviewer_process_log_settings_restored',dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(ROLE,)).fetchone()[0] or [])),old)

def install():
    safety()
    fixture=Path(__file__).with_name('openai_managed_a01_loopback_positive_case.py')
    raw=fixture.read_bytes();assert sha256(raw).hexdigest()=='10f46a9eef25806065e272fd8e7439ba0224416972753b47e720804eaa371de4'
    text=raw.decode()
    start="                # Independent reviewer repeats raw response parsing and\n"
    end="                check('managed_response_one_receipt_not_settled',budget(),b)"
    assert text.count(start)==1 and text.count(end)==1
    i=text.index(start);j=text.index(end,i)
    injection="""                from openai_a01_receipt_reviewer_process_hook import exercise as isolated_receipt
                independent=isolated_receipt(admin,a,req,policy,permit,received,response,check)
                check('reviewer_process_independent_raw_review_same',independent,response)
"""
    fixture.write_text(text[:i]+injection+text[j:])
    # Install existing exact loopback-positive fixture into A01 harness.
    import openai_managed_a01_loopback_positive_case as root
    root.install()
    harness=Path(__file__).with_name('customer_strategy_manifest_a01_openai_case.py')
    htext=harness.read_text()
    assert htext.count('managed_a01_positive_loopback_pg16=True')==1
    harness.write_text(htext.replace('managed_a01_positive_loopback_pg16=True','managed_a01_reviewer_process_pg16=True',1))

if __name__=='__main__':install()
