"""Pure source tests only; never actual role or DB access."""
import inspect,unittest
from unittest.mock import Mock
from tests.deploy import current115_product_test_post_start_a01_canonical as m

class Cases(unittest.TestCase):
    def test_gate_before_actual(self):
        panel=Mock()
        for f,kw in ((m.import_fixture_profiles,dict(panel=panel,plan=None,session_digest=None)),
          (m.run_canonical_presend,dict(panel=panel,binding=None,phase1=None,decision=None,plan=None,prepared=None)),
          (m._rpc,dict(panel=panel,operation=None,args=None))):
            with self.assertRaises(Exception):f(**kw)
        self.assertFalse(panel.mock_calls)
    def test_direct_fixed_calls_and_no_provider(self):
        src=inspect.getsource(m.run_canonical_presend)+inspect.getsource(m._rpc)
        for x in ("approve_customer_strategy_manifest","prepare_manifest_a01","derive_manifest_a01","A01AtomicHold","claimant.claim()","approve_manifest_launch",'AuditEvent("PRESEND"'):
            if x=="approve_customer_strategy_manifest":
                self.assertIn("OWNER_MANIFEST_SQL",src)
            else:self.assertIn(x,src)
        for x in ("consume_production_dispatch","resolve_customer_key_cipher","INSERT INTO","exec(",".submit(","run_start("):
            self.assertNotIn(x,src)
        self.assertEqual(src.count("claimant.claim()"),1)
    def test_profile_no_reader_and_expiry(self):
        src=inspect.getsource(m.import_fixture_profiles)
        self.assertIn("_import_only_profiles(panel)",src)
        self.assertIn("until=plan.requested_until_us//1000000",src)
        self.assertNotIn("profile_reader",src)
if __name__=="__main__":unittest.main()
