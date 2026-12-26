"""A01 broker review with existing literal-loopback TLS fixture in child process.

Only child generates synthetic credential; no actual product receipt, usage
record, production identity or accepted draft. No DB, external provider,
ordinary claim, or source data. Existing fixture owns literal loopback wire.
"""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from multiprocessing import get_context
import sys,subprocess,time,unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_provider_transport_broker_proposal import request_at,isolated_fixture_process,h
from internal.runtime.a01_broker_review_client import *
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.skills.deepseek_strategy_transport import _payload

class Peer(A01IsolatedReviewExchange):
    def __init__(self,key,req,cert,certkey,now):
        self.key=key;self.req=req;self.cert=cert;self.certkey=certkey;self.now=now
        self.bound=A01CurrentReviewBinding(key,h("synthetic only receipt"),h("synthetic launch"),
           h("synthetic owner"),req.request_sha256,h(_payload(req)),exact_request_shape_sha256(req),
           h("synthetic cfg"),1,req.max_cost_microusd,now+50)
        self.calls=0;self.current_calls=0;self.mode="ok";self.observations=None
    def current_a01_binding(self,key):
        self.current_calls+=1
        if key!=self.key:return None
        if self.mode=="revoked" and self.current_calls>1:return None
        return self.bound
    def exchange_a01(self,key,request):
        self.calls+=1
        if self.mode=="uncertain":raise ConnectionError()
        if self.mode=="badreply":return TransportReply("COMPLETE",b"{}",Usage(10,5,10**6))
        ctx=get_context("spawn");parent,child=ctx.Pipe(False)
        p=ctx.Process(target=isolated_fixture_process,args=(child,self.cert,self.certkey,request,self.now))
        p.start();child.close()
        try:
            if not parent.poll(20):raise TimeoutError()
            r,safe,bearer,reads,bodies=parent.recv()
            self.observations=(safe,bearer,reads,bodies)
            return r
        finally:
            parent.close();p.join(5)
            if p.is_alive():p.terminate();p.join(3)
class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=TemporaryDirectory();p=Path(cls.tmp.name);cls.cert=str(p/"c.pem");cls.key=str(p/"k.pem")
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1","-keyout",cls.key,"-out",cls.cert],
            check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):
        self.now=int(time.time());self.req=replace(request_at(self.now),role="A01")
        self.key1=ExecutionKey("fixture-tenant","fixture-viewer","fixture-job","fixture-worker",1)
        self.peer=Peer(self.key1,self.req,self.cert,self.key,self.now)
    def client(self,enabled=True):return A01BrokerReviewClient(key=self.key1,exchange=self.peer,review_enabled=enabled,clock=lambda:self.now)
    def test_default_closed(self):
        self.assertEqual(self.client(False)(self.req).outcome,"NOT_SENT");self.assertEqual(self.peer.current_calls,0)
        self.assertFalse(review_startup_status()["production"]!="HOLD")
    def test_actual_child_tls_and_one_use(self):
        c=self.client();r=c(self.req)
        self.assertEqual(r.outcome,"COMPLETE");self.assertEqual(r.raw_reply,b'{"draft":"safe fictional text"}')
        self.assertEqual((r.usage.input_tokens,r.usage.output_tokens,r.usage.cost_microusd),(10,5,9))
        self.assertEqual(self.peer.observations,(True,True,1,1))
        self.assertEqual(c(self.req).outcome,"NOT_SENT");self.assertEqual(self.peer.calls,1)
    def test_wrong_role_or_binding_denied(self):
        self.assertEqual(self.client()(replace(self.req,role="A13")).outcome,"NOT_SENT")
        self.peer.bound=replace(self.peer.bound,product_receipt_sha256="invalid")
        self.assertEqual(self.client()(self.req).outcome,"NOT_SENT");self.assertEqual(self.peer.calls,0)
    def test_missing_current_or_nonfixture_denied(self):
        self.peer.mode="revoked"
        self.assertEqual(self.client()(self.req).outcome,"NOT_SENT")
        self.peer.mode="ok";self.peer.bound=replace(self.peer.bound,fixture_only=False)
        self.assertEqual(self.client()(self.req).outcome,"NOT_SENT");self.assertEqual(self.peer.calls,0)
    def test_budget_and_payload_drift(self):
        self.peer.bound=replace(self.peer.bound,budget_cap_microusd=1)
        self.assertEqual(self.client()(self.req).outcome,"NOT_SENT")
        self.peer.bound=replace(self.peer.bound,budget_cap_microusd=self.req.max_cost_microusd,payload_sha256=h("different"))
        self.assertEqual(self.client()(self.req).outcome,"NOT_SENT");self.assertEqual(self.peer.calls,0)
    def test_uncertain_exchange_is_terminal(self):
        self.peer.mode="uncertain";c=self.client()
        self.assertEqual(c(self.req).outcome,"UNKNOWN")
        self.assertEqual(c(self.req).outcome,"NOT_SENT");self.assertEqual(self.peer.calls,1)
    def test_bad_reply_overcap_terminal(self):
        self.peer.mode="badreply";c=self.client()
        self.assertEqual(c(self.req).outcome,"UNKNOWN")
        self.assertEqual(c(self.req).outcome,"NOT_SENT");self.assertEqual(self.peer.calls,1)
if __name__=="__main__":unittest.main(verbosity=2)
