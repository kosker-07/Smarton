"""Pure independent browser-to-callback tests, no actual native source/PG."""
from dataclasses import asdict,replace
import unittest
from internal.auth.oidc_challenge import _digest as cd
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_callback_bridge as m
from tests.deploy import test_current115_product_test_post_start_a01_fresh_customer_app as fixture_module
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_browser import FreshBrowserWitness,ready_event

class Case(unittest.TestCase):
    def setUp(self):
        self.f=fixture_module.FreshCustomer();self.f.setUp()
        self.scope="9"*64;self.policy=self.f.policy
        self.w=FreshBrowserWitness(self.scope,self.policy,"a"*64,"b"*64,
            ("1"*64,"2"*64,"3"*64,"4"*64,cd("provider","product-test-customer-"+self.policy[:32]).hex()))
    def expected(self,**kw):
        return m.expected_callback(**(dict(browser=self.w,binding=self.f.binding,phase1=self.f.phase,identity=self.f.fresh,scope_sha=self.scope,policy_sha=self.policy,expires_at=self.f.now+50,now=self.f.now)|kw))
    def test_exact_event_and_reconstructed_callback(self):
        self.assertEqual(m.parse_browser_event(ready_event(self.w),expected_scope_sha=self.scope,expected_policy_sha=self.policy),self.w)
        expected=self.expected();self.assertEqual((expected.session_digest_sha,expected.nonce_sha,expected.challenge_digests),(self.w.session_digest_sha,self.w.nonce_sha,self.w.challenge_digests))
        self.assertFalse(expected.execution_authorized)
        self.assertEqual(m.verify_callback_record(m.canonical(asdict(expected)),expected),expected)
    def test_event_and_record_tamper_rejected(self):
        for raw in (ready_event(self.w)+b"\n",ready_event(self.w).replace(self.scope.encode(),b"8"*64),ready_event(self.w).replace(b" ",b"  ",1)):
            with self.assertRaises((ValueError,RuntimeError)):m.parse_browser_event(raw,expected_scope_sha=self.scope,expected_policy_sha=self.policy)
        expected=self.expected()
        for v in (replace(expected,nonce_sha="c"*64),replace(expected,session_digest_sha="c"*64),replace(expected,identity_sha="c"*64),replace(expected,scope_until=self.f.now+51)):
            with self.assertRaises((ValueError,RuntimeError)):m.verify_callback_record(m.canonical(asdict(v)),expected)
        for kw in (dict(scope_sha="8"*64),dict(policy_sha="8"*64),dict(expires_at=self.f.now+91),dict(identity=self.f.old)):
            with self.assertRaises((ValueError,RuntimeError)):self.expected(**kw)
if __name__=="__main__":unittest.main()
