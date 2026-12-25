"""Actual literal-loopback TLS proof for the review-only broker.
Fixture authority is independent injected test code, not a production DB/IPC
identity. No real credential, customer evidence, provider network or billing.
"""
from dataclasses import replace
from hashlib import sha256
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import json
import multiprocessing
import secrets
import ssl
import subprocess
import time
import unittest
from internal.runtime.provider_transport_broker_proposal import (
    BrokerLaunch,TrustedProviderGateway,LiteralLoopbackTLSReviewWire,
    TrustedProviderTransportBrokerProposal,exact_request_shape_sha256,
)
from internal.skills.deepseek_strategy_transport import (
    MODEL,PATH,RATE,CONTEXT_TOKENS,SEND_CONTEXT_TOKENS,
    DeepSeekDispatchPermit,TokenCountEvidence,_payload,
)
from internal.skills.role_execution import ExecutionKey,ApprovedEvidence,TransportRequest,TransportReply,Usage,_json

def h(s):return sha256(s.encode() if type(s) is str else s).hexdigest()
def request_at(now):
    source=b'Fictional non-customer data'
    return TransportRequest('gpt-primary',MODEL,h('fixture request'),'fixture-idem',h('contract'),h('envelope'),'A13',
      ('Fictional reviewed draft only',),(ApprovedEvidence('fixture-tenant','fixture-source',h(source),source,True,'deepseek','fixture-scope'),),
      b'{"type":"object","additionalProperties":false,"properties":{"draft":{"type":"string"}},"required":["draft"]}',1000,256,10000,now+60,'deepseek')

class Clock:
    def __init__(self,now=None):self.now=int(time.time()) if now is None else now
    def __call__(self):return self.now

class FixtureAuthority(TrustedProviderGateway):
    """Synthetic shared durable-state analogue for tests only; no production
    privilege. Same object across new broker instances to prove replay denial."""
    def __init__(self,req,clock,secret=None):
        self.clock=clock
        self._secret=secret or 'fictional_broker_secret_000000000000'
        self.key=ExecutionKey('fixture-tenant','fixture-viewer','fixture-job','fixture-worker',1)
        self.launch=BrokerLaunch(self.key,h('owner immutable launch'),7,h('owner decision'),'fixture-scope',
            req.request_sha256,h(_payload(req)),exact_request_shape_sha256(req),'deepseek',MODEL,
            'deepseek-ref-fixture-1',3,h('configuration'),int(clock())+50)
        self._enrolled=self.launch
        self.permit=DeepSeekDispatchPermit(req.request_sha256,h(_payload(req)),'deepseek',MODEL,
            self.launch.credential_ref,self.launch.configuration_sha256,RATE,int(clock())+45,req.max_input_tokens,
            req.max_cost_microusd,tuple(e.sha256 for e in req.evidence),h('tokenizer'),h('pricing'))
        self.peer=self.key
        self.key_generation=self.launch.credential_generation
        self.revoked=False;self.consumed=False;self.presend=False;self.finished=None
        self.events=[];self.secret_reads=0;self.terminals=0;self.handshakes=0;self.bodies=0
        self.bearer_verified=False;self.after_consume=None;self.on_handshake=None
        self.ambiguous_consume=False;self.ambiguous_presend=False;self.uncertain_terminal=False
        self.bad_count=False;self.fixture_input_tokens=100
    def current(self,launch):
        return (launch==self._enrolled and self.peer==self.key and not self.revoked and
                launch.credential_generation==self.key_generation and self.clock()<launch.expires_at)
    def authenticated_launch(self):
        self.events.append('authenticate')
        return self.launch if self.peer==self.key and not self.revoked else None
    def consume_exact(self,launch,request,payload_sha256):
        self.events.append('consume')
        if self.consumed or not self.current(launch) or payload_sha256!=self._enrolled.payload_sha256:return None
        self.consumed=True
        if self.after_consume:self.after_consume()
        if self.ambiguous_consume:raise ConnectionError()
        return self.permit
    def count(self,launch,permit,body):
        self.events.append('count')
        return TokenCountEvidence(h(body),permit.configuration_sha256,
            h('wrong tokenizer') if self.bad_count else permit.tokenizer_sha256,self.fixture_input_tokens)
    def resolve_credential_current(self,launch,permit):
        self.events.append('key_gate')
        if not self.current(launch) or not self.consumed or self.presend or permit!=self.permit:return None
        self.secret_reads+=1
        return self._secret
    def reverify_after_tls(self,launch,request,payload_sha256,permit):
        self.events.append('post_tls_gate')
        if not self.handshakes or not self.consumed or self.presend or not self.current(launch) or permit!=self.permit or self.clock()>=permit.deadline:return None
        self.presend=True
        if self.ambiguous_presend:raise ConnectionError()
        return permit
    def verify_usage(self,launch,evidence):
        self.events.append('usage')
        if not self.presend or not self.current(launch) or evidence.request_sha256!=self._enrolled.request_sha256:return None
        return Usage(evidence.input_tokens,evidence.output_tokens,evidence.upper_bound_microusd)
    def record_terminal(self,launch,outcome,reply_sha256):
        self.events.append('terminal')
        self.terminals+=1
        if self.uncertain_terminal:return False
        if launch!=self._enrolled or not self.consumed or self.finished is not None:return False
        self.finished=outcome
        return True

class LocalFixture:
    """Synthetic isolated TLS recipient, not a provider. Tracks authorization
    success as a bool only; never logs the synthetic bearer value."""
    def __init__(self,cert,key,gateway,mode='ok',pin=None):
        self.cert=cert;self.key=key;self.g=gateway;self.mode=mode;self.pin=pin
    def __enter__(self):
        g=self.g;mode=self.mode
        class Handler(BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*args):pass
            def do_POST(self):
                g.bodies+=1
                raw=self.rfile.read(int(self.headers.get('Content-Length','0')))
                g.bearer_verified=self.headers.get('Authorization')=='Bearer '+g._secret and self.path==PATH and h(raw)==g._enrolled.payload_sha256
                if mode=='error' or not g.bearer_verified:
                    self.send_response(500);self.send_header('Content-Length','0');self.end_headers();return
                content='{"draft":"safe fictional text"}'
                if mode=='echo':content=json.dumps({'draft':g._secret})
                if mode=='escaped_echo':content=g._secret
                body=json.dumps({'model':MODEL,'id':'fixture_response_1','choices':[{'index':0,'finish_reason':'stop','message':{'role':'assistant','content':content}}],
                    'usage':{'prompt_tokens':10,'completion_tokens':5,'total_tokens':15}},separators=(',',':')).encode()
                if mode=='escaped_echo':
                    # Provider JSON Unicode escape decodes to the credential;
                    # raw byte substring test alone would not catch it.
                    secret_encoded=''.join('\\u%04x'%ord(c) for c in g._secret).encode()
                    body=body.replace(g._secret.encode(),secret_encoded)
                self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.send_header('Connection','close');self.end_headers()
                self.wfile.write(body);self.close_connection=True
        self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.server.daemon_threads=True
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(self.cert,self.key)
        def onhello(sock,server_name,context):
            g.handshakes+=1
            if g.on_handshake:g.on_handshake()
        ctx.set_servername_callback(onhello)
        self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True)
        self.thread=Thread(target=self.server.serve_forever,kwargs={'poll_interval':.03},daemon=True);self.thread.start()
        pem=Path(self.cert).read_bytes()
        der=ssl.PEM_cert_to_DER_cert(pem.decode('ascii'))
        return LiteralLoopbackTLSReviewWire(self.server.server_port,pem,self.pin or h(der))
    def __exit__(self,*_):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=2)

def isolated_fixture_process(conn,cert,key,req,now):
    """Disposable peer proof; child alone generates its synthetic credential.
    This test pipe is not an approved production authentication mechanism."""
    secret=secrets.token_urlsafe(32)
    clock=Clock(now);g=FixtureAuthority(req,clock,secret)
    with LocalFixture(cert,key,g) as wire:
        result=TrustedProviderTransportBrokerProposal(g,wire,True,clock).execute(req)
    conn.send((result,result.raw_reply is not None and secret.encode() not in result.raw_reply,g.bearer_verified,g.secret_reads,g.bodies))
    conn.close()

class BrokerBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=TemporaryDirectory();root=Path(cls.temp.name);cls.cert=root/'cert.pem';cls.key=root/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1',
                        '-keyout',str(cls.key),'-out',str(cls.cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def setUp(self):
        self.clock=Clock();self.req=request_at(self.clock.now);self.g=FixtureAuthority(self.req,self.clock)
    def run_wire(self,req=None,mode='ok',pin=None):
        with LocalFixture(self.cert,self.key,self.g,mode,pin) as wire:
            return TrustedProviderTransportBrokerProposal(self.g,wire,True,self.clock).execute(req if req is not None else self.req)
    def no_bytes(self):
        self.assertEqual(self.g.bodies,0)
    def test_default_off_and_missing_adapter(self):
        self.assertEqual(TrustedProviderTransportBrokerProposal().execute(self.req).outcome,'NOT_SENT')
        with LocalFixture(self.cert,self.key,self.g) as wire:
            self.assertEqual(TrustedProviderTransportBrokerProposal(self.g,wire).execute(self.req).outcome,'NOT_SENT')
            self.assertEqual(TrustedProviderTransportBrokerProposal(None,wire,True,self.clock).execute(self.req).outcome,'NOT_SENT')
        self.assertEqual(self.g.events,[]);self.no_bytes()
    def test_actual_tls_exact_launch(self):
        r=self.run_wire()
        self.assertEqual(r.outcome,'COMPLETE');self.assertEqual(r.raw_reply,b'{"draft":"safe fictional text"}')
        self.assertTrue(self.g.bearer_verified);self.assertEqual((self.g.handshakes,self.g.bodies,self.g.secret_reads),(1,1,1))
        self.assertNotIn(self.g._secret.encode(),r.raw_reply)
        self.assertEqual(self.g.events,['authenticate','consume','count','key_gate','post_tls_gate','usage','terminal'])
    def test_isolated_child_no_key_returned(self):
        mp=multiprocessing.get_context('spawn');parent,child=mp.Pipe(duplex=False)
        p=mp.Process(target=isolated_fixture_process,args=(child,self.cert,self.key,self.req,self.clock.now))
        p.start();child.close()
        try:
            self.assertTrue(parent.poll(20));r,no_key,bearer,secret_reads,bodies=parent.recv()
            self.assertEqual((r.outcome,no_key,bearer,secret_reads,bodies),('COMPLETE',True,True,1,1))
        finally:
            parent.close();p.join(10)
            if p.is_alive():p.terminate();p.join(5)
        self.assertEqual(p.exitcode,0)
    def test_unauthenticated_worker_denied(self):
        self.g.peer=replace(self.g.key,worker_actor='another-worker')
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertFalse(self.g.consumed);self.no_bytes()
    def test_cross_tenant_evidence_denied(self):
        e=replace(self.req.evidence[0],tenant='another-tenant')
        self.assertEqual(self.run_wire(replace(self.req,evidence=(e,))).outcome,'NOT_SENT')
        self.assertFalse(self.g.consumed);self.no_bytes()
    def test_forged_exact_payload_denied(self):
        e=replace(self.req.evidence[0],content=b'changed fixture',sha256=h(b'changed fixture'))
        self.assertEqual(self.run_wire(replace(self.req,evidence=(e,))).outcome,'NOT_SENT')
        self.assertFalse(self.g.consumed);self.no_bytes()
    def test_forged_request_hash_denied(self):
        self.assertEqual(self.run_wire(replace(self.req,request_sha256=h('forged'))).outcome,'NOT_SENT')
        self.assertFalse(self.g.consumed);self.no_bytes()
    def test_forged_non_payload_shape_denied(self):
        self.assertEqual(_payload(self.req),_payload(replace(self.req,max_input_tokens=2000)))
        self.assertEqual(self.run_wire(replace(self.req,max_input_tokens=2000)).outcome,'NOT_SENT')
        self.assertFalse(self.g.consumed);self.no_bytes()
    def test_wrong_epoch_or_job_denied(self):
        for altered in (replace(self.g.launch,epoch=8),replace(self.g.launch,key=replace(self.g.key,job_id='other-job'))):
            self.g.launch=altered
            self.assertEqual(self.run_wire().outcome,'NOT_SENT')
        self.assertFalse(self.g.consumed);self.no_bytes()
    def test_expired_launch_denied_before_key(self):
        self.clock.now=self.g.launch.expires_at
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertFalse(self.g.consumed);self.no_bytes()
    def test_wrong_permit_ref_denied_before_key(self):
        self.g.permit=replace(self.g.permit,credential_ref='deepseek-ref-substitution')
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual(self.g.secret_reads,0);self.no_bytes()
    def test_wrong_evidence_permit_denied(self):
        self.g.permit=replace(self.g.permit,approved_evidence_sha256=(h('wrong'),))
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual(self.g.secret_reads,0);self.no_bytes()
    def test_revoked_between_consume_and_key(self):
        self.g.after_consume=lambda:setattr(self.g,'revoked',True)
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual(self.g.secret_reads,0);self.no_bytes()
        self.g.revoked=False;self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.no_bytes()
    def test_key_generation_rotates_before_resolution(self):
        self.g.after_consume=lambda:setattr(self.g,'key_generation',4)
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual(self.g.secret_reads,0);self.no_bytes()
    def test_bad_tokenizer_never_reads_key(self):
        self.g.bad_count=True
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual(self.g.secret_reads,0);self.no_bytes()
    def test_combined_context_limit_precedes_key(self):
        req=replace(self.req,max_input_tokens=CONTEXT_TOKENS,max_output_tokens=4096,max_cost_microusd=100000000)
        self.g=FixtureAuthority(req,self.clock)
        self.g.fixture_input_tokens=SEND_CONTEXT_TOKENS
        self.assertEqual(self.run_wire(req).outcome,'NOT_SENT');self.assertEqual(self.g.secret_reads,0);self.no_bytes()
    def test_actual_tls_revoke_before_bytes(self):
        self.g.on_handshake=lambda:setattr(self.g,'revoked',True)
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual((self.g.handshakes,self.g.secret_reads),(1,1))
        self.assertIn('post_tls_gate',self.g.events);self.no_bytes()
        self.g.revoked=False;self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.no_bytes()
    def test_actual_tls_rotation_before_bytes(self):
        self.g.on_handshake=lambda:setattr(self.g,'key_generation',4)
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual(self.g.handshakes,1);self.no_bytes()
    def test_actual_tls_expiry_before_bytes(self):
        self.g.on_handshake=lambda:setattr(self.clock,'now',self.g.launch.expires_at)
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual(self.g.handshakes,1);self.no_bytes()
        self.assertNotIn('post_tls_gate',self.g.events)
    def test_wrong_tls_pin_never_reverifies(self):
        self.assertEqual(self.run_wire(pin=h('other cert')).outcome,'NOT_SENT')
        self.assertEqual(self.g.handshakes,1);self.assertNotIn('post_tls_gate',self.g.events);self.no_bytes()
    def test_complete_launch_never_replays(self):
        self.assertEqual(self.run_wire().outcome,'COMPLETE')
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual((self.g.bodies,self.g.secret_reads,self.g.terminals),(1,1,1))
    def test_unknown_after_actual_bytes_never_replays(self):
        self.assertEqual(self.run_wire(mode='error').outcome,'UNKNOWN');self.assertEqual(self.g.finished,'UNKNOWN')
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual((self.g.bodies,self.g.secret_reads),(1,1))
    def test_ambiguous_presend_is_unknown_even_without_bytes(self):
        self.g.ambiguous_presend=True
        self.assertEqual(self.run_wire().outcome,'UNKNOWN');self.assertTrue(self.g.presend);self.no_bytes()
        self.g.ambiguous_presend=False;self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.no_bytes()
    def test_ambiguous_durable_consume_never_replays(self):
        self.g.ambiguous_consume=True
        self.assertEqual(self.run_wire().outcome,'UNKNOWN');self.assertTrue(self.g.consumed);self.no_bytes()
        self.g.ambiguous_consume=False;self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.no_bytes()
    def test_uncertain_terminal_hides_response_and_never_replays(self):
        self.g.uncertain_terminal=True;r=self.run_wire()
        self.assertEqual((r.outcome,r.raw_reply),('UNKNOWN',None))
        self.assertEqual(self.run_wire().outcome,'NOT_SENT');self.assertEqual(self.g.bodies,1)
    def test_credential_echo_never_reaches_worker(self):
        r=self.run_wire(mode='echo')
        self.assertEqual((r.outcome,r.raw_reply),('UNKNOWN',None));self.assertEqual(self.g.bodies,1)
    def test_escaped_credential_echo_never_reaches_worker(self):
        r=self.run_wire(mode='escaped_echo')
        self.assertEqual((r.outcome,r.raw_reply),('UNKNOWN',None));self.assertEqual(self.g.bodies,1)

if __name__=='__main__':unittest.main(verbosity=2)
