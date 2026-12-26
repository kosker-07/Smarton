"""Phase1-only source boundaries and closed gates, no actual role/DB."""
import ast,inspect,unittest
from unittest.mock import patch
from internal.runtime.current115_product_test_native_identity import Hold
from test_current115_product_test_canonical_customer_source import fixture
from tests.deploy import current115_product_test_phase1_handoff as phase1
from tests.deploy import current115_product_test_owner_current_bridge as bridge
from tests.deploy import current115_product_test_live_owner_current_continuation as continuation
from tests.deploy import current115_product_test_continued_supervisor as supervisor
from tests.deploy import current115_product_test_post_start_a01 as post

class Cases(unittest.TestCase):
    def test_distinct_default_off_no_A01_or_phase2(self):
        for f in (phase1.gate,post.operational_gate):
            with self.assertRaises(ValueError):f()
        with self.assertRaises(Hold):supervisor.main_phase1()
        prefix=inspect.getsource(bridge._run_product_test_start_prefix)
        self.assertIn('common["run_start"](panel,key,check)',prefix)
        for forbidden in ("before_manifest","profiles_before_manifest","activate_product_test_A01_roles","approve_customer_strategy_manifest"):
            self.assertNotIn(forbidden,prefix)
        self.assertIn("_run_product_test_start_prefix",inspect.getsource(bridge.run_product_test_start_only))
        self.assertNotIn("run_product_test_owner_current(",inspect.getsource(bridge.run_product_test_start_only))
        self.assertIn("phase1_only=True",inspect.getsource(continuation.continue_new_product_test_start_only))
        self.assertIn("phase1_only=True",inspect.getsource(supervisor.continue_fresh_phase1))
        self.assertIn("phase1_only=False",inspect.getsource(supervisor.continue_fresh))

    def test_actual_boundary_restoration_readback_and_no_export(self):
        s=inspect.getsource(supervisor._continue_fresh)
        self.assertLess(s.index("continue_new_product_test_start_only("),s.index("phase1_before=observe_phase1("))
        self.assertLess(s.index("phase1_before=observe_phase1("),s.index("panel.retire_product_test_owner_current_roles()"))
        self.assertLess(s.index("panel.retire_product_test_owner_current_roles()"),s.index("finish_phase1_handoff("))
        self.assertLess(s.index("terminate_browser_group(browser)"),s.index("finish_phase1_handoff("))
        self.assertIn("del result",s)
        f=inspect.getsource(phase1.finish_phase1_handoff)
        self.assertLess(f.index("verify_product_test_owner_current_retirement"),f.index("_retire_independent_issuer()"))
        self.assertLess(f.index("_retire_independent_issuer()"),f.index("after=_observe("))
        self.assertIn("after==phase1_before",f)
        self.assertIn("verify_runtime_live",f)
        self.assertNotIn("verify_phase2",f)
        o=inspect.getsource(phase1._observe)
        self.assertIn("verify_phase1(",o)
        self.assertIn("expected.deadline_us",o)
        self.assertIn("expected.commitment",o)
        self.assertIn('=="0|0|0|0"',o)
        self.assertIn('PHASE1_SQL.split("%s")',inspect.getsource(phase1._projection_statement))
        self.assertEqual(phase1.REVIEWED_PHASE1_HANDOFF_PINS,())

    def test_fixed_projection_parameter_rendering_only(self):
        _,_,binding,_,_=fixture()
        tenant,subject,key,actors=post.query_args(binding)
        statement=phase1._projection_statement(binding)
        self.assertEqual(post.PHASE1_SQL.count("%s"),4)
        self.assertNotIn("%s",statement)
        for v in (tenant,subject,key,*actors):
            self.assertIn(phase1.literal(v),statement)
        self.assertIn("ARRAY["+",".join(phase1.literal(v) for v in actors)+"]::text[]",statement)
        with patch.object(phase1,"query_args",return_value=(tenant,subject,"x';SELECT 1;--",actors)):
            with self.assertRaises(Hold):phase1._projection_statement(binding)
        with patch.object(phase1,"query_args",return_value=(tenant,subject,key,actors[:-1])):
            with self.assertRaises(ValueError):phase1._projection_statement(binding)
