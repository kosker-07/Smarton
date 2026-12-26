"""Pure initial entitlement policy source contract; no real DB or authority."""
import os,time,unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_product_test_native_identity import canonical,digest
from tests.deploy import current115_product_test_business_scratch as old
from tests.deploy import current115_product_test_continued_entitlement_policy as current
from tests.deploy.current115_product_test_business_entitlement import sign_business_entitlement,verify_business_entitlement
from test_current115_product_test_continued_phase_host import Cases as Fixture
class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):Fixture.setUpClass()
    def packet(self):
        f=Fixture;binding=f.binding;scratch=f.scratch;now=int(time.time())
        key=Ed25519PrivateKey.generate();public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        raw=canonical(dict(purpose=old.OPERATOR_PURPOSE,binding_sha=binding.digest,scratch_sha=old.sha_scratch(scratch),native_approval_sha=binding.native.digest,approved_until=binding.record()["expires_at"],customer_request_only=True,owner_start=False,claim=False,product_receipt=False,provider=False))
        sig=key.sign(old.SIGN_DOMAIN+raw);until=now+600
        e,es=sign_business_entitlement(binding=binding,scratch=scratch,operation_packet=raw,operation_signature=sig,entitlement_until=until,private_key=key,now=now)
        v=verify_business_entitlement(raw=e,signature=es,public=public,expected_sha=digest(e),expected_public_sha=digest(public),binding=binding,scratch=scratch,operation_packet=raw,operation_signature=sig,now=now,initial=True)
        return binding,scratch,raw,sig,public,e,es,v
    def test_only_initial_queue_grant_and_limit_horizon_differ(self):
        binding,scratch,raw,sig,public,e,es,entitlement=self.packet()
        short=binding.record()["expires_at"];long=entitlement.entitlement_until
        self.assertGreater(long-short,300)
        old_sql=old.customer_policy_sql(binding,short);new_sql=current._continued_initial_policy_sql(binding,entitlement)
        self.assertEqual(new_sql[0],old_sql[0]);self.assertEqual(new_sql[2],old_sql[2])
        for i in (1,3):
            self.assertEqual(new_sql[i].replace("to_timestamp("+str(long)+")","to_timestamp("+str(short)+")"),old_sql[i])
            self.assertNotIn("UPDATE ",new_sql[i])
        self.assertLessEqual(short,int(time.time())+240)
    def test_bad_entitlement_denies_before_any_initial_role_or_sql(self):
        binding,scratch,raw,sig,public,e,es,_=self.packet()
        with patch.dict(os.environ,{"SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"}),patch.object(current,"guard"),patch.object(current,"role_sql") as write,patch.object(current,"read_only") as read:
            with self.assertRaises(Exception):
                current.apply_continued_customer_policy("fresh-policy",binding=binding,scratch=scratch,packet_raw=raw,packet_signature=sig,entitlement_raw=e,entitlement_signature=b"x"*64,public=public,expected_public_sha=digest(public))
            write.assert_not_called();read.assert_not_called()
    def test_host_pre_start_uses_exact_consumed_signed_scope_and_current_rows(self):
        from types import SimpleNamespace
        from tests.deploy import current115_product_test_continued_host as host
        binding,scratch,raw,sig,public,e,es,entitlement=self.packet()
        scope=SimpleNamespace(binding=binding,_permission=SimpleNamespace(expires_at=binding.record()["expires_at"]),_l=SimpleNamespace(scratch=scratch,session_digest=b"x"*32,work=__import__("pathlib").Path("/tmp/review-only"),owner=SimpleNamespace(public_sha="a"*64,authorizer="independent-fixture"),runtime_name="owned-runtime"),verify_live_scope=lambda *args:True)
        with patch.object(host,"gate"),patch.object(host,"load_entitlement_from_signed_current_decision",return_value=entitlement) as load,patch.object(host,"verify_actual_entitlement_rows",return_value=True) as rows:
            self.assertTrue(host.ProductTestContinuedHost.verify_business_entitlement_before_start(scope,binding))
            args=load.call_args.kwargs;self.assertEqual(args["binding"],binding);self.assertEqual(args["scratch"],scratch);self.assertEqual(args["session_digest"],b"x"*32);self.assertEqual(args["expected_permission_until"],scope._permission.expires_at)
            rows.assert_called_once_with("owned-runtime",binding,entitlement)
        with patch.object(host,"gate"),patch.object(host,"load_entitlement_from_signed_current_decision",side_effect=ValueError("denied")),patch.object(host,"verify_actual_entitlement_rows") as rows:
            with self.assertRaises(ValueError):host.ProductTestContinuedHost.verify_business_entitlement_before_start(scope,binding)
            rows.assert_not_called()
if __name__=="__main__":unittest.main(verbosity=2)
