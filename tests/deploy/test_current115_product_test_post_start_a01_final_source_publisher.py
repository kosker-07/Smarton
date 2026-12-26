"""Source-only synthetic projection checks; publisher is never invoked live."""
import unittest
from unittest.mock import Mock,patch
from tests.deploy import current115_product_test_post_start_a01_final_source_publisher as m
from tests.deploy import test_current115_product_test_post_start_a01_final_source_policy as prior

class Cases(unittest.TestCase):
    def setUp(self):
        self.f=prior.Case();self.f.setUp()
    def check(self,v=None,**kw):
        f=self.f;raw=m.reader.canonical(f.v if v is None else v)
        return m.approved_projection(raw,**(dict(approved_sha=m.reader.digest(raw),binding=f.f.binding,phase1=f.f.phase,intent=f.intent,until_cap=f.f.now+50,now=f.f.now)|kw))
    def test_exact_projection(self):
        self.assertEqual(self.check(),m.reader.canonical(self.f.v))
    def test_refuse_changed_pair_pin_expiry(self):
        for change in (dict(policy_sha="f"*64),dict(fixture_only=False),dict(expires_at=self.f.f.now+80),dict(inputs=list(reversed(self.f.v["inputs"]))),dict(authorizer_actor=self.f.v["worker_actor"])):
            with self.assertRaises(Exception):self.check(self.f.v|change)
        with self.assertRaises(Exception):self.check(approved_sha="f"*64)
    def test_hard_gate_no_sign_or_file(self):
        trap=Mock()
        with patch.object(m.os,"open") as op,patch.object(m,"Ed25519PrivateKey") as key:
            with self.assertRaises(Exception):m.publish(work_fd=trap,approved_fd=trap,private_fd=trap,approved_sha=trap,binding=trap,phase1=trap,intent=trap,history=trap,old_tls=trap,until_cap=trap)
            with self.assertRaises(Exception):m._write_fixed(trap,trap,trap)
            op.assert_not_called();key.assert_not_called()
        self.assertFalse(trap.mock_calls)
