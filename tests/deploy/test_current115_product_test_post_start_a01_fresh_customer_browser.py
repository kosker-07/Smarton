"""Pure exact fresh-browser protocol tests: never launches browser."""
from dataclasses import asdict
from hashlib import sha256
import base64,unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_browser as m

class Case(unittest.TestCase):
    def fixture(self):
        from uuid import UUID
        user=m.SyntheticUser(str(UUID(int=87654321)), "product-test-customer-"+"a"*12, "p"*43+"-Az1!", "b"*40)
        return dict(purpose=m.PURPOSE,scope_sha="d"*64,issuer_ip="10.11.12.4",customer_ip="10.11.12.5",ui_cidr="10.11.12.0/24",issuer_pin=base64.b64encode(b"a"*32).decode(),customer_pin=base64.b64encode(b"b"*32).decode(),customer=asdict(user),expires_at=110)
    def parse(self,v,now=100):
        raw=m.canonical(v);return m.parse_plan(raw,expected_sha=m.digest(raw),now=now)
    def test_exact_plan_and_disjoint_peers(self):
        v=self.fixture();p=self.parse(v);self.assertEqual((p.scope_sha,p.expires_at),("d"*64,110))
        for x in (dict(v,customer_ip=v["issuer_ip"]),dict(v,customer_pin=v["issuer_pin"]),dict(v,expires_at=100),dict(v,expires_at=221),dict(v,extra=True),dict(v,customer=dict(v["customer"],username="product-test-reviewer-"+"a"*12))):
            with self.assertRaises((ValueError,RuntimeError)):self.parse(x)
    def test_exact_hash_only_event(self):
        token="a"*43;sha=m.session_digest_sha(token)
        self.assertEqual(sha,sha256(sha256(token.encode()).digest()).hexdigest())
        self.assertEqual(m.ready_event("b"*64,sha),m.EVENT+("b"*64+" "+sha+"\n").encode())
        self.assertNotIn(token.encode(),m.ready_event("b"*64,sha))
        with self.assertRaises((ValueError,RuntimeError)):m.ready_event("bad",sha)
    def test_dormant_gate_before_io(self):
        with patch.object(m.os,"open") as op,patch.object(m,"fresh_customer_browser") as browser:
            with self.assertRaises(Exception):m.read_plan("/tmp/fresh-customer-plan.json","a"*64)
            with self.assertRaises(Exception):m.event(None)
            op.assert_not_called();browser.assert_not_called()
if __name__=="__main__":unittest.main()
