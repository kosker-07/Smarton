"""Source-only explicit strict39 historical negative-test fixture variant."""
import inspect,unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_owner_current_bridge as bridge
from tests.deploy import current115_product_test_continued_supervisor as supervisor
from tests.deploy import current115_product_test_live_owner_current_continuation as continuation

class Cases(unittest.TestCase):
    def test_only_exact_historical_duplicate_negative_removed(self):
        full=bridge.compile_owner_current_sources();strict=bridge.compile_owner_current_sources(fixture_profile="strict39")
        block='    mark_owner("owner_bridge_duplicate_start")\n    check("bridge_duplicate_START_closed",operator(panel,"start",key)=="ALREADY")\n'
        self.assertEqual(full["start"].count(block),1)
        self.assertEqual(strict["start"],full["start"].replace(block,"",1))
        self.assertEqual({k:v for k,v in strict.items() if k!="start"},{k:v for k,v in full.items() if k!="start"})
        for mark in ("bridge_wrong_operator_OS_identity_refused","bridge_start_without_independent_owner_window_refused","bridge_actual_independent_policy_window",
            "product_test_fresh_business_entitlement_before_start","bridge_actual_signed_root_START","bridge_actual_independent_round","bridge_exact_five_planned_zero_generation"):
            self.assertIn(mark,strict["start"])
        self.assertNotIn("bridge_duplicate_START_closed",strict["start"])
        for invalid in (None,False,"strict37","unknown"):
            with self.assertRaises(Exception):bridge.compile_owner_current_sources(fixture_profile=invalid)
    def test_prepared_profile_bound_and_default_unchanged(self):
        full=bridge._PreparedOwnerCurrentCode();strict=bridge._PreparedOwnerCurrentCode("strict39")
        self.assertEqual(full._fixture_profile,"strict40");self.assertEqual(strict._fixture_profile,"strict39")
        self.assertEqual(full.code("start").co_filename,"<reviewed-product-test-start>")
        self.assertEqual(strict.code("start").co_filename,"<reviewed-product-test-start-strict39-preliminary>")
        with patch.object(bridge,"product_owner_current_guard"),patch.object(bridge,"_require_fixture_profile"):
            self.assertIs(bridge.verify_prepared_owner_current_code(full),full)
            self.assertIs(bridge.verify_prepared_owner_current_code(strict,fixture_profile="strict39"),strict)
            with self.assertRaises(Exception):bridge.verify_prepared_owner_current_code(strict)
            with self.assertRaises(Exception):bridge.verify_prepared_owner_current_code(full,fixture_profile="strict39")
        self.assertNotIn("fixture_profile",inspect.signature(bridge.run_product_test_owner_current).parameters)
    def test_explicit_preliminary_profile_no_env_fallback(self):
        main=inspect.getsource(supervisor._main)
        self.assertIn('fixture_profile=="strict40" or identity_preliminary is True',main)
        self.assertIn('partial(prepare_owner_current_code,fixture_profile="strict39")',main)
        self.assertIn('partial(continue_fresh_identity_preliminary,fixture_profile="strict39")',main)
        prefix=inspect.getsource(supervisor._continue_fresh)
        self.assertIn('fixture_profile=="strict40" or identity_preliminary is True',prefix)
        self.assertIn("prepared_code=s.prepared_owner_current_code,fixture_profile=fixture_profile",prefix)
        self.assertEqual(inspect.signature(supervisor.main_identity_preliminary).parameters["fixture_profile"].default,"strict40")
        self.assertIn('fixture_profile=="strict40" or phase1_only is True',inspect.getsource(continuation._continue_new_product_test_queued))
        self.assertIn('_profile_preconditions(roles=("parent",))',inspect.getsource(bridge._require_fixture_profile))
if __name__=="__main__":unittest.main(verbosity=2)
