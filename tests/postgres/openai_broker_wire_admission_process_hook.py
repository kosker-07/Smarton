"""Strict disposable additive hook for existing exact OpenAI A01 current lineage.

It supplies only fictional credentials through a root supervisor pipe. No
deployed runtime grant, credential, provider send, or public authorization.
"""
import contextlib,http.server,json,os,socket,ssl,subprocess,sys,tempfile,threading,time
from base64 import b64encode
from internal.skills.openai_transport import _payload
from internal.runtime.provider_openai_loopback_review_wire import OpenAILoopbackReviewWire,redacted_correlation
from hashlib import sha256
from pathlib import Path
from psycopg import errors,sql
import w07_service_harness as pg
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_OPENAI_BROKER_CANONICAL_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')

@contextlib.contextmanager
def managed_race_provider(correlation,mode,revoke):
    # Raw loopback accept precedes server TLS handshake. In the revoked
    # matrix cell, independent owner DELETE must commit at that exact seam.
    observed=[];events=[]
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1'
        def log_message(self,*args):pass
        def do_POST(self):
            n=int(self.headers.get('Content-Length','-1'))
            if not 0<n<=262144:raise AssertionError('wrong fixture request size')
            body=self.rfile.read(n)
            observed.append({'path':self.path,'body_sha':sha256(body).hexdigest(),
                'exact_length':len(body)==n,'credential_ok':self.headers.get('Authorization')=='Bearer sk-synthetic-never-sent-a01',
                'correlation':self.headers.get('X-Client-Request-Id'),'tls':isinstance(self.connection,ssl.SSLSocket)})
            if mode=='positive':
                revoke(expect_locked=True);events.append('delete_locked_after_post')
            else:events.append('unexpected_post')
            self.close_connection=True
            try:self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:pass
    with tempfile.TemporaryDirectory(prefix='smarton-managed-race-') as directory:
        cert=Path(directory)/'cert.pem';key=Path(directory)/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1',
            '-keyout',str(key),'-out',str(cert),'-subj','/CN=127.0.0.1',
            '-addext','subjectAltName=IP:127.0.0.1'],check=True,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
        class Server(http.server.ThreadingHTTPServer):
            def get_request(self):
                raw,addr=super().get_request()
                try:
                    raw.settimeout(10);events.append('raw_accepted')
                    if mode=='revoked':
                        revoke(expect_locked=False);events.append('delete_committed_before_tls')
                    tls=ctx.wrap_socket(raw,server_side=True);events.append('tls_complete')
                    return tls,addr
                except BaseException as exc:
                    events.append('accept_error_'+type(exc).__name__)
                    raw.close();raise
            def handle_error(self,request,client_address):
                exc=sys.exc_info()[0]
                events.append('handler_error_'+(exc.__name__ if exc else 'unknown'))
        server=Server(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        pem=cert.read_bytes();digest=sha256(ssl.PEM_cert_to_DER_cert(pem.decode())).hexdigest()
        try:yield OpenAILoopbackReviewWire(server.server_port,pem,digest,correlation),observed,events
        finally:
            server.shutdown();server.server_close();thread.join(timeout=5)

def exercise(admin,factory,t,s,j,key,a,req,p,plan_sha,brole,epoch,check):
    safety();body=_payload(req);assert sha256(body).hexdigest()==p['provider']['payload_sha256']
    mode=os.getenv('SMARTON_MANAGED_WIRE_RACE','positive');assert mode in ('positive','revoked')
    correlation=redacted_correlation(req.request_sha256)
    def revoke(expect_locked,*,during_wire=True):
        # Independent owner login on another actual PG connection. The
        # admission and canonical dispatch must already be durably visible.
        with admin() as c:
            assert c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_wire_admission WHERE job_id=%s AND state='MAY_HAVE_SENT'),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)",(j,j,j)).fetchone()==(1,1,0)
            if during_wire:assert c.execute("SELECT state FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone()==('PRESEND',)
        locked=False
        try:
            with factory('snapshot_owner')() as c:
                c.execute("SET LOCAL lock_timeout='250ms'")
                c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.broker_job',%s,true)",(t,s,j))
                assert c.execute("DELETE FROM snapshot_v1.manifest_broker_send_enable WHERE (tenant_id,subject,job_id,epoch)=(%s,%s,%s,%s)",(t,s,j,epoch)).rowcount==1
                c.commit()
        except errors.LockNotAvailable:locked=True
        assert locked is expect_locked
    with managed_race_provider(correlation,mode,revoke) as (wire,observed,events):
        _exercise(admin,factory,t,s,j,key,a,req,p,plan_sha,brole,epoch,check,wire,observed,body,mode,events,revoke)
        if mode=='positive':
            check('managed_wire_total_exact_one_loopback_post',len(observed),1)
            check('managed_wire_actual_owner_lock_then_delete',events,['raw_accepted','tls_complete','delete_locked_after_post','postcommit_delete'])
        else:
            check('managed_wire_revoked_before_tls_zero_post',len(observed),0)
            check('managed_wire_actual_owner_delete_before_tls',events,['raw_accepted','delete_committed_before_tls','tls_complete'])

def _exercise(admin,factory,t,s,j,key,a,req,p,plan_sha,brole,epoch,check,wire,observed,body,mode,events,revoke):
    safety()
    canonical_role='role_attempt_runtime'
    settings=('log_parameter_max_length','log_parameter_max_length_on_error')
    sig='snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)'
    witness='snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)'
    arm='snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)'
    wire_functions=['snapshot_v1.broker_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)','snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','snapshot_v1.broker_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)']
    def cost_rows(c):
        return c.execute("""SELECT r.amount,b.held,b.settled,(SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key) FROM snapshot_v1.reservation r JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key=%s""",(t,a.reservation_id)).fetchone()
    def counts(c):
        return c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_request WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.manifest_broker_consumed WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.manifest_broker_unknown WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)""",(j,)*5).fetchone()
    def run_process(expected):
        expires=min(int(time.time())+90,a.lease_until)
        assert expires>time.time()+8
        before_wire=len(observed)
        fixture={'wire':{'port':wire.port,'certificate_b64':b64encode(wire.certificate_pem).decode('ascii'),'certificate_sha':wire.certificate_sha256,'payload_b64':b64encode(body).decode('ascii'),'correlation':wire.correlation},'fixture':'disposable-pg16-openai-broker-canonical-review','host':pg.HOST,'port':int(pg.PORT),
          'database':pg.DB,'password':pg.ROLES[brole],'canonical_password':pg.ROLES[canonical_role],
          'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),
          'tenant':t,'subject':s,'job':j,'worker_actor':key.worker_actor,'generation':key.lease_generation,
          'launch_sha':launch_sha,'epoch':epoch,'request_sha':req.request_sha256,
          'payload_sha':p['provider']['payload_sha256'],'shape_sha':exact_request_shape_sha256(req),
          'plan_sha':plan_sha,'expires':expires}
        result=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).with_name('openai_broker_wire_admission_process_case.py'))],
            input=json.dumps(fixture),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=40)
        try:value=json.loads(result.stdout)
        except json.JSONDecodeError:value={'invalid_process_output':True}
        if not expected:value.pop('redacted_diagnostic',None)
        outcome=('lost-reply' if mode=='positive' else 'revoked-before-wire') if expected else 'denied'
        check('broker_canonical_OS_peer_process_'+('consumed' if expected else 'denied')+'_'+str(len(seen)),
          (result.returncode,value),(0,{'canonical_metadata_consumed':expected,'wire_outcome':outcome,'broker_exit':78,'private_dsns_denied':True,'ip_denied':True,'no_ipc_payload':True}))
        check('managed_wire_process_delta_'+str(len(seen)),len(observed)-before_wire,1 if expected and mode=='positive' else 0)
        if expected and mode=='positive':
            item=observed[-1];check('managed_wire_exact_TLS_approved_body_and_redacted_correlation',item,{'path':'/v1/responses','body_sha':p['provider']['payload_sha256'],'exact_length':True,'credential_ok':True,'correlation':wire.correlation,'tls':True})
        seen.append(expected)
    with admin() as c:
        before_cost=cost_rows(c);assert before_cost is not None
        launch_sha=c.execute("SELECT encode(sha256(convert_to(to_jsonb(x)::text,'UTF8')),'hex') FROM snapshot_v1.manifest_launch_approval x WHERE job_id=%s",(j,)).fetchone()[0]
        before={role:dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or [])) for role in (brole,canonical_role)}
        check('broker_canonical_initial_private_callback',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'), NOT has_function_privilege(%s,%s,'EXECUTE')",(canonical_role,sig,brole,sig)).fetchone(),(True,True))
        check('broker_current_witness_initial_private',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'), NOT has_function_privilege(%s,%s,'EXECUTE')",(canonical_role,witness,brole,witness)).fetchone(),(True,True))
        check('broker_dispatch_arm_initial_private',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'), NOT has_function_privilege(%s,%s,'EXECUTE')",(canonical_role,arm,brole,arm)).fetchone(),(True,True))
        check('broker_canonical_no_initial_metadata_send',counts(c),(0,0,0,0,0))
        for role in before:
            for setting in settings:c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(setting)))
        c.commit()
    seen=[]
    try:
        run_process(False)
        with admin() as c:
            check('broker_canonical_ungranted_no_burn',counts(c),(0,0,0,0,0))
            for wf in wire_functions:c.execute(sql.SQL('GRANT EXECUTE ON FUNCTION '+wf+' TO {}').format(sql.Identifier(canonical_role)))
            c.execute(sql.SQL('GRANT EXECUTE ON FUNCTION '+sig+' TO {}').format(sql.Identifier(canonical_role)));c.execute(sql.SQL('GRANT EXECUTE ON FUNCTION '+witness+' TO {}').format(sql.Identifier(canonical_role)));c.execute(sql.SQL('GRANT EXECUTE ON FUNCTION '+arm+' TO {}').format(sql.Identifier(canonical_role)));c.commit()
        # Fresh negative cases use a disposable-only metadata request, never a wire.
        # The failed request remains durably spent until independent test admin
        # resets ONLY that fixture row; no production retry path is installed.
        run_process(False)
        with admin() as c:
            check('broker_dispatch_granted_no_operator_enable_no_dispatch',counts(c),(1,0,0,0,0))
            c.execute("DELETE FROM snapshot_v1.manifest_broker_request WHERE job_id=%s",(j,));c.commit()
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.broker_job',%s,true)",(t,s,j))
            c.execute("INSERT INTO snapshot_v1.manifest_broker_send_enable VALUES(%s,%s,%s,'A01',%s,%s,to_timestamp(%s))",(t,s,j,epoch,'0'*64,min(int(time.time())+40,a.lease_until-1)));c.commit()
        run_process(False)
        with admin() as c:
            check('broker_dispatch_wrong_operator_enable_no_dispatch',counts(c),(1,0,0,0,0))
            c.execute("DELETE FROM snapshot_v1.manifest_broker_request WHERE job_id=%s",(j,));c.commit()
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.broker_job',%s,true)",(t,s,j))
            c.execute("DELETE FROM snapshot_v1.manifest_broker_send_enable WHERE job_id=%s",(j,));c.commit()
        # Exactly one disposable independent operator enable row, no product grant.
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.broker_job',%s,true)",(t,s,j))
            c.execute("INSERT INTO snapshot_v1.manifest_broker_send_enable VALUES(%s,%s,%s,'A01',%s,%s,to_timestamp(%s))",(t,s,j,epoch,launch_sha,min(int(time.time())+40,a.lease_until-1)));c.commit()
        run_process(True)
        if mode=='positive':
            revoke(expect_locked=False,during_wire=False);events.append('postcommit_delete')
        with admin() as c:
            check('managed_wire_owner_enable_absent_after_revocation',c.execute("SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable WHERE job_id=%s",(j,)).fetchone(),(0,))
        # The actual broker process exits HOLD/consumed only when all eight
        # exact same-transaction and cross-transaction witness checks pass.
        check('broker_dispatch_process_full_exact_assertions',seen==[False,False,False,True],True)
        with admin() as c:
            check('broker_dispatch_exact_one_permit_unknown_'+('single_loopback_wire' if mode=='positive' else 'revoked_zero_wire'),counts(c),(1,1,1,1,0))
            receipt=c.execute("""SELECT r.challenge_sha,x.challenge_sha,u.challenge_sha,r.attempt_id,x.attempt_id
              FROM snapshot_v1.manifest_broker_request r JOIN snapshot_v1.manifest_broker_consumed x USING(tenant_id,subject,job_id)
              JOIN snapshot_v1.manifest_broker_unknown u USING(tenant_id,subject,job_id) WHERE r.job_id=%s""",(j,)).fetchone()
            check('broker_canonical_exact_durable_lineage',receipt[0]==receipt[1]==receipt[2] and receipt[3]==receipt[4],True)
            check('managed_wire_exact_hold_preserved',cost_rows(c),before_cost)
            check('managed_wire_outbox_unknown_no_settlement',c.execute("SELECT state FROM snapshot_v1.outbox WHERE tenant_id=%s AND request_key=%s",(t,a.reservation_id)).fetchone(),('UNKNOWN_EXTERNAL',))
            check('broker_wire_admission_exact_durable_pending',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_wire_admission WHERE job_id=%s AND state='MAY_HAVE_SENT'),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)",(j,j)).fetchone(),(1,0))
            check('broker_dispatch_scope_one_and_attempt_pending',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_dispatch_scope WHERE job_id=%s),(SELECT state FROM snapshot_v1.role_attempt WHERE job_id=%s)",(j,j)).fetchone(),(1,'UNKNOWN_EXTERNAL'))
        run_process(False)
        with admin() as c:check('broker_canonical_clean_process_restart_no_replay',counts(c),(1,1,1,1,0))
    finally:
        with admin() as c:
            for wf in wire_functions:c.execute(sql.SQL('REVOKE EXECUTE ON FUNCTION '+wf+' FROM {}').format(sql.Identifier(canonical_role)))
            c.execute(sql.SQL('REVOKE EXECUTE ON FUNCTION '+sig+' FROM {}').format(sql.Identifier(canonical_role)))
            c.execute(sql.SQL('REVOKE EXECUTE ON FUNCTION '+witness+' FROM {}').format(sql.Identifier(canonical_role)))
            c.execute(sql.SQL('REVOKE EXECUTE ON FUNCTION '+arm+' FROM {}').format(sql.Identifier(canonical_role)))
            for role,config in before.items():
                for setting in settings:
                    if setting in config:c.execute(sql.SQL('ALTER ROLE {} SET {} TO {}').format(sql.Identifier(role),sql.Identifier(setting),sql.Literal(config[setting])))
                    else:c.execute(sql.SQL('ALTER ROLE {} RESET {}').format(sql.Identifier(role),sql.Identifier(setting)))
            c.commit()
            check('broker_canonical_callback_remains_private',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'),NOT has_function_privilege(%s,%s,'EXECUTE')",(canonical_role,sig,brole,sig)).fetchone(),(True,True))
            check('broker_current_witness_grants_restored',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'), NOT has_function_privilege(%s,%s,'EXECUTE')",(canonical_role,witness,brole,witness)).fetchone(),(True,True))
            check('broker_dispatch_arm_grants_restored',c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE'), NOT has_function_privilege(%s,%s,'EXECUTE')",(canonical_role,arm,brole,arm)).fetchone(),(True,True))
            check('broker_canonical_config_restored',{role:dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or [])) for role in before},before)
