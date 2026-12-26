"""Pure OpenAI hash-only peer signal, synthetic request only, no I/O."""
import json,unittest
from dataclasses import replace
from hashlib import sha256
from internal.runtime.a01_openai_broker_signal_review import *
from internal.runtime.provider_broker_process_proposal import ProviderPeerBinding
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.skills.openai_transport import _payload
from internal.skills.role_execution import TransportRequest,ApprovedEvidence
H=lambda s:sha256(s.encode() if type(s)is str else s).hexdigest()
class Checks(unittest.TestCase):
    def setUp(self):
        source=b"synthetic source never included in frame";self.clock=lambda:100
        self.req=TransportRequest("gpt-primary","gpt-4.1-mini",H("request"),"fixture-idem",H("contract"),H("envelope"),"A01",
            ("synthetic step",),(ApprovedEvidence("tenant","fixture-source",H(source),source,True,"openai","scope"),),
            b'{"type":"object","additionalProperties":false,"properties":{}}',100,50,10000,160,"openai")
        self.b=ProviderPeerBinding(42041,11,21,42042,12,22,"tenant","subject","worker","job",1,H("launch"),2,
            self.req.request_sha256,H(_payload(self.req)),exact_request_shape_sha256(self.req),150)
    def make(self,req=None,b=None,enabled=True):
        return make_a01_openai_review_signal(req or self.req,b or self.b,clock=self.clock,review_enabled=enabled)
    def verify(self,frame,req=None,b=None):
        return verify_a01_openai_review_signal(frame,req or self.req,b or self.b,clock=self.clock,review_enabled=True)
    def test_default_closed(self):
        self.assertIsNone(self.make(enabled=False))
        self.assertFalse(verify_a01_openai_review_signal(b"x",self.req,self.b,clock=self.clock))
        self.assertFalse(required_review_state()["execution_authorized"])
    def test_exact_root_reconstruction_frame_only(self):
        frame=self.make();self.assertIsInstance(frame,bytes)
        self.assertTrue(self.verify(frame,replace(self.req)))
        self.assertNotIn(b"synthetic source",frame);self.assertNotIn(b"fixture-source",frame)
        self.assertEqual(set(json.loads(frame)),{"kind","launch_sha256","launch_epoch","request_sha256","payload_sha256","request_shape_sha256"})
    def test_wrong_stage_provider_model_or_shape(self):
        for r in (replace(self.req,role="GM"),replace(self.req,provider="deepseek"),replace(self.req,model="gpt-other"),
                  replace(self.req,max_cost_microusd=9999),replace(self.req,steps=("changed",))):
            self.assertIsNone(self.make(req=r));self.assertFalse(self.verify(self.make(),req=r))
    def test_wrong_tenant_lease_generation_or_expired(self):
        for b in (replace(self.b,tenant="other"),replace(self.b,generation=2),replace(self.b,expires_at=100)):
            self.assertIsNone(self.make(b=b));self.assertFalse(self.verify(self.make(),b=b))
    def test_changed_launch_epoch_or_commitment_denied(self):
        frame=self.make()
        for b in (replace(self.b,launch_epoch=3),replace(self.b,launch_sha256=H("other"))):
            self.assertFalse(self.verify(frame,b=b))
        self.assertIsNone(self.make(b=replace(self.b,payload_sha256=H("other"))))
    def test_unknown_fields_and_noncanonical_denied(self):
        frame=self.make();doc=json.loads(frame);doc["credential"]="synthetic"
        self.assertFalse(self.verify(json.dumps(doc).encode()))
        self.assertFalse(self.verify(frame+b"\n"));self.assertFalse(self.verify(b"x"*513))
        self.assertFalse(self.verify(frame[:-1]+b',"launch_epoch":2}'))
if __name__=="__main__":unittest.main(verbosity=2)
