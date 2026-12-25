"""Real TLS to a hard-coded fictional localhost endpoint; no DB dispatch acceptance here."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import http.server,json,ssl,subprocess,threading,time,unittest
from internal.skills.role_execution import TransportRequest,ApprovedEvidence,Usage
from internal.skills.deepseek_strategy_transport import DeepSeekDispatchPermit,TokenCountEvidence,_payload,_sha,MODEL,RATE
from internal.skills.deepseek_manifest_fixture_transport import (FixtureScope,FixtureLoopbackPermit,ManifestA01FixtureTransport,FIXTURE_HOST,FIXTURE_PORT,FIXTURE_BEARER)
def h(s):return sha256(s.encode()).hexdigest()
class FixtureLoopbackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=TemporaryDirectory();path=Path(cls.tmp.name);key=path/'key.pem';cert=path/'cert.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(key),'-out',str(cert),'-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        cls.pem=cert.read_text();cls.pin=sha256(ssl.PEM_cert_to_DER_cert(cls.pem)).hexdigest();cls.received=[];cls.slow=False
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                body=self.rfile.read(int(self.headers['Content-Length']))
                cls.received.append((self.path,self.headers.get('Authorization'),body,self.connection.version()))
                raw=json.dumps({'id':'fixture-a01-loopback','model':MODEL,'choices':[{'index':0,'finish_reason':'stop','message':{'role':'assistant','content':'{"fictional":true}'}}],'usage':{'prompt_tokens':10,'completion_tokens':5,'total_tokens':15}}).encode()
                self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.send_header('Connection','close');self.end_headers()
                if cls.slow:
                    try:
                        for b in raw:
                            self.wfile.write(bytes([b]));self.wfile.flush();time.sleep(.12)
                    except (BrokenPipeError,ConnectionResetError,ssl.SSLError):pass
                else:self.wfile.write(raw)
        cls.server=http.server.ThreadingHTTPServer((FIXTURE_HOST,FIXTURE_PORT),Handler)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2;context.load_cert_chain(cert,key)
        cls.server.socket=context.wrap_socket(cls.server.socket,server_side=True)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.thread.join(5);cls.server.server_close();cls.tmp.cleanup()
    def setUp(self):
        self.received.clear();self.rechecks=[];self.usage=[];self.consumes=[]
        self.scope=FixtureScope('smarton_w07_service','Lale','Okur','a'*48,'b'*48,h('owner-plan'),self.pin)
        raw=b'fictional public source';ev=ApprovedEvidence('Lale','fixture-source',_sha(raw),raw,True,'deepseek','fixture-scope')
        self.request=TransportRequest('gpt-primary',MODEL,h('request'),'fixture-idem',h('contract'),h('envelope'),'A01',('fictional task',),(ev,),b'{"type":"object","additionalProperties":false}',1000,1000,10000,int(time.time())+30,'deepseek')
        self.permit=FixtureLoopbackPermit(self.scope,self.request.request_sha256,_sha(_payload(self.request)),h('config'),int(time.time())+20,1000,10000,(ev.sha256,),h('tokenizer'),h('price'))
    def consume(self,req,digest):self.consumes.append((req.request_sha256,digest));return self.permit
    def reverify(self,req,digest):
        self.rechecks.append((req.request_sha256,digest));return self.permit
    def verify(self,event):
        self.usage.append(event)
        return Usage(event.input_tokens,event.output_tokens,event.upper_bound_microusd)
    def token_count(self,body,model,config):return TokenCountEvidence(_sha(body),config,h('tokenizer'),100)
    def transport(self,**kw):
        args=dict(scope=self.scope,fixture_ca_pem=self.pem,consume_fixture_permit=self.consume,reverify_fixture_permit=self.reverify,verify_fixture_usage=self.verify,token_count=self.token_count,enabled=True)
        args.update(kw);return ManifestA01FixtureTransport(**args)
    def deny(self,**kw):
        before=len(self.received);r=self.transport(**kw)(self.request)
        self.assertEqual(r.outcome,'NOT_SENT');self.assertEqual(len(self.received),before)
    def test_default_off(self):
        self.deny(enabled=False);self.assertEqual(self.consumes,[])
    def test_live_scope_denied_before_authorization(self):
        self.deny(scope=replace(self.scope,database='production'));self.assertEqual(self.consumes,[])
    def test_normal_provider_permit_cannot_enter_fixture_mode(self):
        p=DeepSeekDispatchPermit(self.permit.request_sha256,self.permit.payload_sha256,'deepseek',MODEL,'deepseek-ref-real-never-used',self.permit.configuration_sha256,RATE,self.permit.deadline,1000,10000,self.permit.evidence_sha256,self.permit.tokenizer_sha256,self.permit.pricing_sha256)
        self.deny(consume_fixture_permit=lambda *_:p)
    def test_wrong_run_and_plan_denied(self):
        for scope in (replace(self.scope,request_key='c'*48),replace(self.scope,owner_plan_sha256=h('other-plan'))):
            self.deny(consume_fixture_permit=lambda *_,scope=scope:replace(self.permit,scope=scope))
    def test_wrong_configuration_or_payload_denied(self):
        self.deny(consume_fixture_permit=lambda *_:replace(self.permit,payload_sha256=h('not-request')))
        self.deny(consume_fixture_permit=lambda *_:replace(self.permit,configuration_sha256='garbage'))
    def test_wrong_peer_pin_denied_before_authorization(self):
        self.deny(scope=replace(self.scope,tls_peer_sha256=h('wrong-peer')));self.assertEqual(self.consumes,[])
    def test_expired_permission_denied(self):
        self.deny(consume_fixture_permit=lambda *_:replace(self.permit,deadline=int(time.time())-1))
    def test_source_tenant_nonfictional_denied(self):
        request=replace(self.request,evidence=(replace(self.request.evidence[0],tenant='different'),))
        self.assertEqual(self.transport()(request).outcome,'NOT_SENT');self.assertEqual(self.consumes,[]);self.assertEqual(self.received,[])
    def test_revoked_at_presend_no_http_bytes(self):
        calls=[]
        self.deny(reverify_fixture_permit=lambda *_:calls.append(True))
        self.assertEqual(calls,[True]);self.assertEqual(self.received,[])
    def test_actual_tls_one_fictional_request_and_exact_response(self):
        result=self.transport()(self.request)
        self.assertEqual(result.outcome,'COMPLETE')
        self.assertEqual(result.raw_reply,b'{"fictional":true}')
        self.assertEqual(result.usage,Usage(10,5,9))
        self.assertEqual(len(self.received),1)
        path,bearer,body,tls=self.received[0]
        self.assertEqual((path,bearer,body),('/chat/completions','Bearer '+FIXTURE_BEARER,_payload(self.request)))
        self.assertIn(tls,('TLSv1.2','TLSv1.3'))
        self.assertEqual(self.consumes,self.rechecks)
        self.assertEqual(len(self.usage),1)
    def test_connection_close_slow_drip_absolute_timeout(self):
        type(self).slow=True
        self.permit=replace(self.permit,deadline=int(time.time())+3)
        began=time.monotonic()
        try:result=self.transport()(self.request)
        finally:type(self).slow=False
        elapsed=time.monotonic()-began
        self.assertEqual(result.outcome,'UNKNOWN');self.assertEqual(len(self.received),1)
        self.assertLess(elapsed,4.5)
    def test_transport_stops_when_token_bound_fails(self):
        self.deny(token_count=lambda body,model,c:TokenCountEvidence(_sha(body),c,h('tokenizer'),1001))
if __name__=='__main__':unittest.main()
