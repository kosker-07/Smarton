"""Pure exact distinct initial synthetic entitlement and pre-START bound."""
import inspect,json,time,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy import current115_product_test_business_entitlement as e
from tests.deploy.current115_product_test_business_scratch import OPERATOR_PURPOSE,SIGN_DOMAIN,sha_scratch
from tests.deploy.current115_product_test_owner_current_bridge import compile_owner_current_sources
from tests.deploy.test_current115_product_test_owner_current_signer import Tests as SignerCases
class Cases(unittest.TestCase):
    def setUp(self):
        c=SignerCases();c.setUp();self.binding=c.binding;self.scratch=c.scratch;self.now=c.now;self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);v=self.binding.record()
        self.op=e.canonical(dict(purpose=OPERATOR_PURPOSE,binding_sha=self.binding.digest,scratch_sha=sha_scratch(self.scratch),native_approval_sha=v["native_approval_sha"],approved_until=v["expires_at"],customer_request_only=True,owner_start=False,claim=False,product_receipt=False,provider=False))
        self.op_sig=self.key.sign(SIGN_DOMAIN+self.op)
        self.raw,self.sig=e.sign_business_entitlement(binding=self.binding,scratch=self.scratch,operation_packet=self.op,operation_signature=self.op_sig,entitlement_until=self.now+600,private_key=self.key,now=self.now)
    def verify(self,raw=None,signature=None,**changes):
        raw=self.raw if raw is None else raw
        a=dict(raw=raw,signature=self.sig if signature is None else signature,public=self.public,expected_sha=e.digest(raw),expected_public_sha=e.digest(self.public),binding=self.binding,scratch=self.scratch,operation_packet=self.op,operation_signature=self.op_sig,now=self.now,initial=True)
        return e.verify_business_entitlement(**(a|changes))
    def test_distinct_initial_horizon_no_native_ttl_change(self):
        p=self.verify();v=json.loads(p.raw)
        self.assertFalse(p.execution_authorized);self.assertEqual(p.entitlement_until,self.now+600)
        self.assertEqual(v["native_operation_until"],self.binding.record()["expires_at"])
        self.assertEqual(v["entitlement_until"]-v["issued_at"],600)
        self.assertGreater(v["entitlement_until"],v["native_operation_until"])
        for flag in ("owner_start","claim","provider","receipt","enrollment","transport","production"):self.assertIs(v[flag],False)
        with self.assertRaises(ValueError):self.verify(signature=self.key.sign(SIGN_DOMAIN+self.raw))
        self.assertEqual(self.verify(now=self.now+29).sha,p.sha)
        with self.assertRaises(ValueError):self.verify(now=self.now+31)
        self.assertEqual(self.verify(now=self.now+31,initial=False).sha,p.sha)
        with self.assertRaises(ValueError):self.verify(now=self.binding.record()["expires_at"],initial=False)
    def test_wrong_scope_expiry_and_prior_packet_pairing_denied(self):
        v=json.loads(self.raw)
        for k,bad in (("request_key","d"*48),("tenant","other"),("owner_actor","other"),("business_entitlement","unexpected"),("native_operation_until",v["native_operation_until"]+1),("entitlement_until",self.now+601),("issued_at",self.now-1),("max_open",2),("provider",True),("owner_start",True)):
            raw=e.canonical(v|{k:bad})
            with self.subTest(k=k),self.assertRaises(ValueError):self.verify(raw,signature=self.key.sign(e.DOMAIN+raw))
        op=e.canonical(json.loads(self.op)|{"approved_until":self.binding.record()["expires_at"]-1})
        with self.assertRaises(ValueError):self.verify(operation_packet=op,operation_signature=self.key.sign(SIGN_DOMAIN+op))
        with self.assertRaises(ValueError):e.sign_business_entitlement(binding=self.binding,scratch=self.scratch,operation_packet=self.op,operation_signature=self.op_sig,entitlement_until=self.now+240,private_key=self.key,now=self.now)
    def test_actual_rows_fixed_exact_scope_and_boundary_vector(self):
        p=self.verify();q=e.business_entitlement_rows_sql(self.binding,p)
        for term in ("expires_at=to_timestamp(","valid_until=to_timestamp(","version=1","max_open=1 AND max_day=1","clock_timestamp()+interval '5 minutes'"):
            self.assertIn(term,q)
        self.assertTrue(e.validate_entitlement_rows_vector("[1,1,1,1]"))
        for bad in ("[0,1,1,1]","[1,0,1,1]","[1,1,2,1]","[1,1,1,0]","[1,true,1,1]","[1,1,1,1,1]"):
            self.assertFalse(e.validate_entitlement_rows_vector(bad))
        self.assertNotIn("INSERT",q);self.assertNotIn("UPDATE",q)
        source=compile_owner_current_sources()["start"]
        self.assertLess(source.index("bridge_actual_independent_policy_window"),source.index("product_test_fresh_business_entitlement_before_start"))
        self.assertLess(source.index("product_test_fresh_business_entitlement_before_start"),source.index("bridge_actual_signed_root_START"))
if __name__=="__main__":unittest.main(verbosity=2)
