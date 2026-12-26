"""Offline source-contract tests. Never activate roles, PostgreSQL or a provider."""
import unittest
from hashlib import sha256
import current115_native_a01_continuation_contract as c

class ContractTest(unittest.TestCase):
    def packet(self,**kw):
        d=dict(scope=c.SCOPE,system="1234567890123456789",journal="a"*64,plan="b"*64,cidr="10.15.1.0/24",request="c"*64,expiry="1700000600",purpose=c.PURPOSE)
        d.update(kw)
        return ("\n".join(d.values())+"\n").encode()
    def parse(self,raw):
        return c.ActivationDescriptor.from_bytes(raw,expected_digest=sha256(raw).hexdigest(),clock=lambda:1700000000)
    def test_canonical_fresh_disposable_scope(self):
        x=self.parse(self.packet())
        self.assertEqual(x.purpose,c.PURPOSE)
        self.assertEqual(x.native_request_sha,"c"*64)
        self.assertEqual(x.private_cidr,"10.15.1.0/24")
        self.assertEqual(x.operator_until,1700000600)
    def test_reject_ambient_or_previous_scope(self):
        for raw in (self.packet(purpose="SMARTON_CURRENT115_NATIVE_PROSPECTIVE_DISPOSABLE_V1"),self.packet(cidr="8.8.8.0/24"),self.packet(cidr="10.0.0.0/8"),self.packet(cidr="10.15.1.2/24"),self.packet(expiry="1700000000"),self.packet(expiry="1700001801"),self.packet(system="1"),self.packet(request="x"*64),self.packet().replace(b"\n",b"\r\n"),self.packet()+b"\n"):
            with self.subTest(raw=raw),self.assertRaises(c.Hold):self.parse(raw)
        with self.assertRaises(c.Hold):
            c.ActivationDescriptor.from_bytes(self.packet(),expected_digest="f"*64,clock=lambda:1700000000)
    def test_no_approved_profile(self):
        self.assertEqual(c.REVIEWED_PROFILE_PINS,())
        with self.assertRaises(c.Hold):c.require_reviewed_profile()
    def test_exact_launch_is_source_only(self):
        source=c.launch_source_fragment()
        self.assertIn("approve_manifest_launch",source)
        self.assertNotIn("from signed_a01_mtls_broker_actual_case import run as wire",source)
        compile("def fragment():\n"+source,"<offline-reviewed-launch>","exec")
    def test_exact_acceptance_custody_before_close(self):
        source=c.acceptance_source_with_custody()
        self.assertIn('panel.cert_pair("queue_reviewer")[0].read_bytes()',source)
        self.assertLess(source.index('signed_accept_exact_derived_lineage'),source.index('capture_accepted_A01(key,digest,store)'))
        self.assertLess(source.index('capture_accepted_A01(key,digest,store)'),source.index('finally:store.close()'))
        compile(source,"<offline-reviewed-acceptance>","exec")
if __name__=="__main__":unittest.main()
