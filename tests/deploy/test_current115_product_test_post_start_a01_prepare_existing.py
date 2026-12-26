"""Source-only handoff guard and exact fixed path checks."""
import inspect,unittest
from unittest.mock import Mock
from tests.deploy import current115_product_test_post_start_a01_prepare_existing as m

class Cases(unittest.TestCase):
    def test_hold_before_any_input_or_read(self):
        trap=Mock()
        with self.assertRaises(Exception):
            m.prepare_existing(panel=trap,binding=trap,phase1=trap,decision=trap,plan=trap,authority=trap,source=trap,request=trap,configurations=trap)
        self.assertFalse(trap.mock_calls)
    def test_fixed_readonly_preflight(self):
        src=inspect.getsource(m.prepare_existing)
        self.assertLess(src.index("canonical._gate()"),src.index("panel.admin_connect("))
        self.assertLess(src.index("_load_exact_request"),src.index("prepare_manifest(admin="))
        for forbidden in ("INSERT INTO","UPDATE snapshot","run_start(",".submit(",".issue(","resolve_customer_key_cipher","consume_production_dispatch"):
            self.assertNotIn(forbidden,src)
        self.assertIn('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY',src)
        self.assertIn('admin=lambda:_same_readonly_connection(c)',src)
        self.assertNotIn("panel.admin(",src)
        self.assertIn('request_sha=b["native_request_sha"]',src)
        self.assertIn('caps={stage:10000 for stage in STAGES},owner_cap=50000',src)

    def test_single_borrowed_snapshot_denies_drift(self):
        c=Mock();ok=("smarton","smarton_admin","smarton_admin",True,"on","repeatable read")
        c.execute.return_value.fetchone.side_effect=[ok,ok]
        with m._same_readonly_connection(c) as bound:self.assertIs(bound,c)
        self.assertEqual(c.execute.call_count,2);c.commit.assert_not_called();c.close.assert_not_called()
        c.execute.return_value.fetchone.side_effect=[ok,(*ok[:4],"off","repeatable read")]
        with self.assertRaises(Exception):
            with m._same_readonly_connection(c):pass
