"""Actual PG16 legacy canonical attempt + real loopback TLS unknown-cost proof.

Fixture uses the existing W10 production-shaped approval, canonical permit,
vault, receipt and finish contracts, but no managed manifest or private broker
scope is installed. Never substitute this result for managed broker acceptance.
"""
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
import contextlib
import http.server
import json
import multiprocessing
import os
import re
import socket
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from internal.runtime.provider_openai_loopback_review_wire import OpenAILoopbackReviewWire,redacted_correlation
from internal.skills import openai_transport as oa
from internal.skills.role_attempts import RoleAttemptRepository,_digest
from internal.skills.role_execution import ApprovedEvidence,State,Usage
from internal.skills.production_receipt import ProductionUsageReviewer
from internal.vault.customer_keys import VaultCipher,TenantKeyResolver,ProviderMode

_TEST_KEY='sk-synthetic-provider-never-sent'
_TEST_PASSWORD='smarton_disposable_test_only'


def _disposable():
    import w07_service_harness as pg
    assert os.environ.get('GITHUB_ACTIONS')=='true'
    assert os.environ.get('SMARTON_OPENAI_LOST_REPLY_REVIEW')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==(
        '127.0.0.1',55432,'smarton_ci',_TEST_PASSWORD,'smarton_w07_service')
    return pg


def _evidence(a,key,artifact_id):
    item=next(x for x in a.role_job.inputs if x.id==artifact_id)
    return ApprovedEvidence(key.tenant,item.id,item.digest,item.kind.encode(),
                            True,'openai',a.scope_grant_id)


def _coordinator(fixture,repo,a,transport):
    return fixture.build(current=repo.current,claim=repo.claim,finish=repo.finish,audit=repo.audit,
        evidence=lambda key,artifact_id:_evidence(a,key,artifact_id),
        transport=transport,clock=time.time,
        model_routes={'gpt-primary':frozenset({'gpt-approved-test'})})


def _transport(repo,a,wire,review):
    resolver=TenantKeyResolver(repo,VaultCipher(lambda _:b'z'*32,'fixture-v1'),a.key,
                               mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    # Exact fixture tokenizer is a synthetic constant, not a real tokenizer.
    return oa.OpenAIResponsesTransport(consume_permit=repo.consume_dispatch,
        reverify_permit=repo.reverify_dispatch,resolve_credential=resolver,
        verify_usage=review,token_count=lambda *_:100,allowed_models=frozenset({a.model}),enabled=True)


def _restart(a,request,payload,wire,results):
    """Fresh spawn interpreter, new repository/auth connection, same real DB."""
    try:
        pg=_disposable()
        from test_role_execution import Spy
        pg.ROLES['role_attempt_runtime']='synthetic_role_attempt_runtime'
        repo=RoleAttemptRepository(lambda:pg.connect('role_attempt_runtime',pg.ROLES['role_attempt_runtime']),
             a.key,lambda _:a.role_job,expected_database=pg.DB,production_mode=True)
        usage=[]
        class ObserveWire:
            calls=0
            def __call__(self,*args):
                self.calls+=1
                return wire(*args)
        observer=ObserveWire()
        with patch.object(oa,'_https_once',observer):
            transport=_transport(repo,a,wire,lambda e:usage.append(e))
            result=_coordinator(Spy(),repo,a,transport).execute(a.key)
            repeated=transport(request)
        results.put({'state':result.state.value,'repeat':repeated.outcome,'wire_calls':observer.calls,
                     'receipt_callbacks':len(usage),'new_permit':repo.consume_dispatch(request,payload) is not None,
                     'current':repo.current(a.key) is not None,'pid':os.getpid()})
    except BaseException as exc:
        results.put({'failure':type(exc).__name__})


def _crash_worker(a,wire):
    """Actual fresh worker; parent intentionally kills it after TLS POST."""
    pg=_disposable()
    from test_role_execution import Spy
    pg.ROLES['role_attempt_runtime']='synthetic_role_attempt_runtime'
    repo=RoleAttemptRepository(lambda:pg.connect('role_attempt_runtime',pg.ROLES['role_attempt_runtime']),
         a.key,lambda _:a.role_job,expected_database=pg.DB,production_mode=True)
    with patch.object(oa,'_https_once',wire):
        transport=_transport(repo,a,wire,lambda _:None)
        _coordinator(Spy(),repo,a,transport).execute(a.key)


@contextlib.contextmanager
def fake_provider(correlation,*,response='lost',reply_bytes=None):
    observed=[];lock=threading.Lock();release=threading.Event()
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1'
        def log_message(self,*args):pass
        def do_POST(self):
            n=int(self.headers.get('Content-Length','-1'))
            if not 0<n<=262144:raise AssertionError('wrong fixture request size')
            body=self.rfile.read(n)
            with lock:
                observed.append({'path':self.path,'body_sha':sha256(body).hexdigest(),
                                 'exact_length':len(body)==n,
                                 'credential_ok':self.headers.get('Authorization')=='Bearer '+_TEST_KEY,
                                 'correlation':self.headers.get('X-Client-Request-Id'),
                                 'tls':isinstance(self.connection,ssl.SSLSocket)})
            if response=='crash':
                # Remain silent until the fixture has killed the sender.
                release.wait(timeout=25)
            if response in ('lost','crash'):
                # Provider received complete body. No headers/body ever returned.
                self.close_connection=True
                try:self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                return
            if response=='complete':
                if type(reply_bytes) is not bytes or not reply_bytes:raise AssertionError('missing synthetic reply')
                self.send_response(200);self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(reply_bytes)));self.send_header('Connection','close')
                self.end_headers();self.wfile.write(reply_bytes);self.close_connection=True;return
            self.send_response(429);self.send_header('Content-Length','0')
            self.send_header('Connection','close');self.end_headers();self.close_connection=True
    with tempfile.TemporaryDirectory(prefix='smarton-openai-wire-') as directory:
        cert=Path(directory)/'cert.pem';key=Path(directory)/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1',
                        '-keyout',str(key),'-out',str(cert),'-subj','/CN=127.0.0.1',
                        '-addext','subjectAltName=IP:127.0.0.1'],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        pem=cert.read_bytes();digest=sha256(ssl.PEM_cert_to_DER_cert(pem.decode())).hexdigest()
        wire=OpenAILoopbackReviewWire(server.server_port,pem,digest,correlation)
        try:yield wire,observed
        finally:
            release.set();server.shutdown();server.server_close();thread.join(timeout=5)


def run(make,fixture,db,pg,expect,attempt_row,hold_state,budget,bctx,vref,h,queue):
    assert _disposable() is pg
    def scenario(name):
        repo,a,hold,_=make(name,production=True)
        preview=fixture.build(audit=lambda _:True,evidence=lambda key,aid:_evidence(a,key,aid),
                              model_routes={'gpt-primary':frozenset({'gpt-approved-test'})})
        _,request=preview._prepare(a.key,a);payload=sha256(oa._payload(request)).hexdigest()
        with db('production_provider_approver') as conn:
            pg.bind(conn,a.key.tenant)
            conn.execute("""INSERT INTO snapshot_v1.production_provider_approval
              (tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,
              credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
              VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1000,1000000,1000000,10000,clock_timestamp()+interval '45 seconds')""",
              (a.key.tenant,a.key.subject,a.key.job_id,a.key.lease_generation,_digest(a),a.model,
               request.request_sha256,payload,h('approved-config'),vref))
        return repo,a,hold,request,payload
    def counts(a):
        with pg.admin_connect(pg.DB) as conn:
            return conn.execute("""SELECT
              (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s AND job_id=%s),
              (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE tenant_id=%s AND subject=%s AND job_id=%s),
              (SELECT count(*) FROM snapshot_v1.role_attempt WHERE tenant_id=%s AND subject=%s AND job_id=%s)""",
                 (a.key.tenant,a.key.subject,a.key.job_id)*3).fetchone()
    def cost_rows(a):
        with pg.admin_connect(pg.DB) as conn:
            return conn.execute("""SELECT r.amount,b.held,b.settled,
              (SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key)
              FROM snapshot_v1.reservation r JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency)
              WHERE r.tenant_id=%s AND r.request_key=%s""",(a.key.tenant,a.reservation_id)).fetchone()
    for mode in ('lost','429'):
        repo,a,hold,request,payload=scenario('wire-review-'+mode)
        correlation=redacted_correlation(request.request_sha256)
        expect('wire_'+mode+'_redacted_correlation',(
            bool(re.fullmatch(r'smarton-review-[a-f0-9]{64}',correlation)),
            all(x not in correlation for x in (request.request_sha256,a.key.tenant,a.key.subject,a.key.job_id,_TEST_KEY))),
            (True,True))
        usage=[];before_cost=cost_rows(a)
        expect('wire_'+mode+'_exact_initial_hold',before_cost[0],1)
        with fake_provider(correlation,response=mode) as (wire,observed):
            with patch.object(oa,'_https_once',wire):
                transport=_transport(repo,a,wire,lambda evidence:usage.append(evidence))
                result=_coordinator(fixture,repo,a,transport).execute(a.key)
            expect('wire_'+mode+'_one_actual_tls_post',observed,[{'path':'/v1/responses','body_sha':payload,
                'exact_length':True,'credential_ok':True,'correlation':correlation,'tls':True}])
            expect('wire_'+mode+'_unknown_no_output', (result.state,result.output_sha256,result.usage),
                   (State.UNKNOWN_EXTERNAL,None,None))
            expect('wire_'+mode+'_no_receipt_callback',usage,[])
            expect('wire_'+mode+'_exact_rows',counts(a),(1,0,1))
            expect('wire_'+mode+'_actual_unknown_attempt',attempt_row(a),('UNKNOWN_EXTERNAL',None,None,None,None))
            expect('wire_'+mode+'_unknown_hold_retained',hold_state(a),'UNKNOWN_EXTERNAL')
            expect('wire_'+mode+'_actual_cost_reservation_aggregate_unchanged',cost_rows(a),before_cost)
            expect('wire_'+mode+'_no_budget_receipt',before_cost[3],0)
            expect('wire_'+mode+'_settlement_blocked',budget.settle(bctx,hold).reason,'unknown_blocked')
            expect('wire_'+mode+'_settlement_attempt_no_mutation',cost_rows(a),before_cost)
            ctx=multiprocessing.get_context('spawn');q=ctx.Queue();child=ctx.Process(target=_restart,args=(a,request,payload,wire,q))
            child.start();child.join(20)
            if child.is_alive():child.kill();child.join();raise AssertionError('restart hung')
            expect('wire_'+mode+'_fresh_process_exit',child.exitcode,0)
            outcome=q.get(timeout=3);pid=outcome.pop('pid',None)
            expect('wire_'+mode+'_different_process',isinstance(pid,int) and pid!=os.getpid(),True)
            expect('wire_'+mode+'_restart_denies_and_no_wire',outcome,{'state':'DENIED','repeat':'NOT_SENT','wire_calls':0,
                'receipt_callbacks':0,'new_permit':False,'current':False})
            expect('wire_'+mode+'_only_one_post_after_restart',len(observed),1)
            expect('wire_'+mode+'_unchanged_durable_rows_after_restart',counts(a),(1,0,1))
            expect('wire_'+mode+'_pending_cost_after_restart',hold_state(a),'UNKNOWN_EXTERNAL')
            expect('wire_'+mode+'_exact_cost_after_restart',cost_rows(a),before_cost)
    # Stronger crash gap: real request body received, no provider reply, then
    # OS SIGKILL before the coordinator can finish/mark terminal. The committed
    # canonical dispatch alone must block a new process and preserve held cost.
    repo,a,hold,request,payload=scenario('wire-review-crash')
    correlation=redacted_correlation(request.request_sha256);before_cost=cost_rows(a)
    with fake_provider(correlation,response='crash') as (wire,observed):
        ctx=multiprocessing.get_context('spawn')
        worker=ctx.Process(target=_crash_worker,args=(a,wire))
        worker.start()
        try:
            limit=time.monotonic()+15
            while not observed and worker.is_alive() and time.monotonic()<limit:
                time.sleep(.02)
            expect('wire_crash_provider_received_exact_body',observed,[{'path':'/v1/responses',
                'body_sha':payload,'exact_length':True,'credential_ok':True,
                'correlation':correlation,'tls':True}])
            expect('wire_crash_worker_alive_before_sigkill',worker.is_alive(),True)
            expect('wire_crash_dispatch_committed_before_bytes',counts(a),(1,0,1))
            expect('wire_crash_attempt_presend_no_terminal',attempt_row(a),('PRESEND',None,None,None,None))
            expect('wire_crash_cost_held_before_kill',hold_state(a),'HELD')
            worker.kill();worker.join(5)
            expect('wire_crash_real_sigkill',worker.exitcode,-signal.SIGKILL)
        finally:
            if worker.is_alive():worker.kill();worker.join()
        expect('wire_crash_durable_dispatch_after_kill',counts(a),(1,0,1))
        expect('wire_crash_exact_hold_after_kill',cost_rows(a),before_cost)
        expect('wire_crash_no_fabricated_terminal_after_kill',attempt_row(a),('PRESEND',None,None,None,None))
        # Independent process before the lease expires: no replay. The active
        # PRESEND grant may still be current but neither claim nor permit can
        # be granted twice. This is not a shortcut via terminal-only denial.
        resultq=ctx.Queue();child=ctx.Process(target=_restart,args=(a,request,payload,wire,resultq))
        child.start();child.join(15)
        if child.is_alive():child.kill();child.join();raise AssertionError('crash restart hung')
        expect('wire_crash_fresh_restart_exit',child.exitcode,0)
        restored=resultq.get(timeout=3);pid=restored.pop('pid',None)
        expect('wire_crash_fresh_distinct_pid',isinstance(pid,int) and pid not in (os.getpid(),worker.pid),True)
        current=restored.pop('current',None)
        expect('wire_crash_current_result_boolean',type(current) is bool,True)
        expect('wire_crash_fresh_restart_no_wire_or_permit',restored,{'state':'DENIED','repeat':'NOT_SENT',
            'wire_calls':0,'receipt_callbacks':0,'new_permit':False})
        expect('wire_crash_one_wire_after_restart',len(observed),1)
        expect('wire_crash_unchanged_dispatch_receipt_attempt',counts(a),(1,0,1))
        # Existing lease sweep is independent queue recovery, not a fabricated
        # model completion. Only this disposable lease is expired manually.
        with pg.admin_connect(pg.DB) as conn:
            conn.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=%s AND subject=%s AND request_key=%s",
                         (a.key.tenant,a.key.subject,a.key.job_id))
        queue.sweep(a.key.tenant,a.key.subject,limit=32)
        with pg.admin_connect(pg.DB) as conn:
            qstate=conn.execute("SELECT state,generation,draft_sha256 FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",
                                (a.key.tenant,a.key.subject,a.key.job_id)).fetchone()
        expect('wire_crash_real_queue_sweep_unknown_no_draft',qstate,('UNKNOWN_EXTERNAL',a.key.lease_generation,None))
        expect('wire_crash_sweep_does_not_make_attempt_receipt',counts(a),(1,0,1))
        expect('wire_crash_sweep_terminal_no_current',repo.current(a.key),None)
        expect('wire_crash_sweep_retains_exact_hold',cost_rows(a),before_cost)
        expect('wire_crash_final_no_second_post',len(observed),1)
    # Actual successful TLS reply, independently bound W10 PG16 receipt and
    # canonical digest-only review pending, no customer draft or settlement.
    repo,a,hold,request,payload=scenario('wire-review-complete')
    correlation=redacted_correlation(request.request_sha256);before_cost=cost_rows(a)
    text=fixture.transport_reply.raw_reply
    raw=json.dumps({'id':'resp_fixture_loopback_positive','status':'completed','model':a.model,
       'output':[{'type':'message','role':'assistant','status':'completed',
                  'content':[{'type':'output_text','text':text.decode()}]}],
       'usage':{'input_tokens':10,'output_tokens':5}},sort_keys=True,separators=(',',':')).encode()
    seen=[]
    reviewer=ProductionUsageReviewer(lambda:db('production_usage_reviewer'),a.key,
         lambda evidence:Usage(evidence.input_tokens,evidence.output_tokens,12),expected_database=pg.DB)
    def verify_usage(evidence):
        seen.append(evidence)
        return reviewer(evidence)
    with fake_provider(correlation,response='complete',reply_bytes=raw) as (wire,observed):
        with patch.object(oa,'_https_once',wire):
            result=_coordinator(fixture,repo,a,_transport(repo,a,wire,verify_usage)).execute(a.key)
        expect('wire_complete_one_actual_tls_post',observed,[{'path':'/v1/responses','body_sha':payload,
            'exact_length':True,'credential_ok':True,'correlation':correlation,'tls':True}])
        expect('wire_complete_actual_review_pending_usage',(result.state,result.usage),(State.REVIEW_PENDING,Usage(10,5,12)))
        expect('wire_complete_receipt_verifier_once',len(seen),1)
        evidence=seen[0]
        expect('wire_complete_exact_evidence',(evidence.request_sha256,evidence.payload_sha256,
            evidence.response_id_sha256,evidence.response_sha256,evidence.reply_sha256,
            evidence.input_tokens,evidence.output_tokens,evidence.configuration_sha256),
            (request.request_sha256,payload,h('resp_fixture_loopback_positive'),sha256(raw).hexdigest(),
             sha256(text).hexdigest(),10,5,h('approved-config')))
        expect('wire_complete_one_dispatch_receipt_attempt',counts(a),(1,1,1))
        expect('wire_complete_actual_digest_only_attempt',attempt_row(a),('REVIEW_PENDING',result.output_sha256,10,5,12))
        with pg.admin_connect(pg.DB) as conn:
            receipt=conn.execute("""SELECT request_sha256,payload_sha256,configuration_sha256,response_id_sha256,
              response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd
              FROM snapshot_v1.production_usage_receipt WHERE tenant_id=%s AND subject=%s AND job_id=%s""",
               (a.key.tenant,a.key.subject,a.key.job_id)).fetchone()
            qstate=conn.execute("SELECT state,draft_sha256 FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",
                        (a.key.tenant,a.key.subject,a.key.job_id)).fetchone()
        expect('wire_complete_exact_durable_provider_receipt',receipt,(request.request_sha256,payload,h('approved-config'),
            h('resp_fixture_loopback_positive'),sha256(raw).hexdigest(),sha256(text).hexdigest(),10,5,12))
        expect('wire_complete_no_queue_draft_without_separate_promotion',qstate,('RUNNING',None))
        expect('wire_complete_actual_hold_unsettled',hold_state(a),'HELD')
        expect('wire_complete_exact_budget_still_held',cost_rows(a),before_cost)
        expect('wire_complete_replay_no_second_provider_permit',repo.consume_dispatch(request,payload),None)
        expect('wire_complete_single_post_final',len(observed),1)
    # Known local refusal prior to any request is distinct from sent 429/5xx or
    # lost reply. Use actual PG revocation after TLS in real transport callback.
    repo,a,hold,request,payload=scenario('wire-review-refused')
    correlation=redacted_correlation(request.request_sha256);usage=[];tls_presend=[]
    with fake_provider(correlation) as (wire,observed):
        def revoked_wire(body,key,timeout,presend):
            def revoke_first():
                with db('role_attempt_revoker') as conn:
                    pg.bind(conn,a.key.tenant)
                    changed=conn.execute('UPDATE snapshot_v1.role_attempt_grant SET active=false,kill_switch_clear=false WHERE job_id=%s',(a.key.job_id,)).rowcount
                tls_presend.append(changed)
                presend()
            return wire(body,key,timeout,revoke_first)
        with patch.object(oa,'_https_once',revoked_wire):
            result=_coordinator(fixture,repo,a,_transport(repo,a,wire,lambda e:usage.append(e))).execute(a.key)
        expect('wire_refused_actual_post_tls_callback_once',tls_presend,[1])
        expect('wire_refused_zero_wire_after_tls',observed,[])
        expect('wire_refused_not_sent',result.state,State.NOT_SENT)
        expect('wire_refused_no_usage_receipt_or_draft',(result.output_sha256,result.usage,usage),(None,None,[]))
        expect('wire_refused_no_usage_row',counts(a),(1,0,1))


# Disposable CI only: exact pinned existing fixture body, insert before next
# unrelated scenario; no source change to canonical migration or harness.
def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_OPENAI_LOST_REPLY_REVIEW')=='yes'
    path=Path(__file__).with_name('role_attempt_authority_harness.py')
    raw=path.read_bytes()
    assert sha256(raw).hexdigest()=='375448ac7c3f70dd3716491f291df44cb91f389b988debf802f23c827659b523'
    marker='    # Separate production-shaped attempt: exact permit consumed, normalized'
    code="""    from openai_lost_reply_wire_case import run as lost_reply_review
    lost_reply_review(make,fixture,db,pg,expect,attempt_row,hold_state,budget,bctx,vref,h,queue)
    print(json.dumps(dict(openai_lost_reply_pg16=True,passed=len(checks),checks=checks,external_provider_calls=0,managed_broker_integrated=False)),flush=True)
    return
"""
    text=raw.decode();assert text.count(marker)==1
    path.write_text(text.replace(marker,code+marker,1))


if __name__=='__main__':install()
