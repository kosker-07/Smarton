"""Finite owner/current pre-retirement failure observations, source only."""
import ast,inspect,os,time,unittest
from pathlib import Path
from unittest.mock import patch
from tests.deploy import current115_product_test_owner_current_diagnostic as d
from tests.deploy import current115_product_test_live_owner_current_continuation as continuation
from tests.deploy import current115_product_test_owner_current_bridge as bridge
from tests.deploy import current115_product_test_owner_current_panel as panel
ROOT=Path(__file__).resolve().parents[2]
class Cases(unittest.TestCase):
    def test_first_diagnostic_retained_role_finite_expiry_and_no_raw(self):
        self.assertEqual(d.ROLES,bridge.START_ROLES|bridge.A01_ROLES|panel.LOCAL_ROLES)
        d.begin_owner();d.mark_owner("owner_panel_baseline_flags","snapshot_seed")
        d.remember_owner_failure(ValueError("secret actor/request/role"),int(time.time())+8)
        d.mark_owner("owner_panel_local_connect","smarton_admin");d.remember_owner_failure(OSError("cleanup raw"),None)
        result=d.consume_owner_current_diagnostic()
        self.assertEqual(result,dict(stage="owner_panel_baseline_flags",category="value_error",role="snapshot_seed",expiry_class="5to15"))
        self.assertTrue(d.validate_owner_current_diagnostic(result));self.assertIsNone(d.consume_owner_current_diagnostic())
        d.begin_owner();d.mark_owner("raw private stage","raw private role");d.remember_owner_failure(ValueError("sensitive"),None)
        self.assertEqual(d.consume_owner_current_diagnostic(),dict(stage="owner_entry",category="value_error",role=None,expiry_class="unknown"))
    def test_closed_continuation_records_gate_without_touching_panel(self):
        class Trap:
            def __getattribute__(self,k):raise AssertionError("actual panel must not be accessed")
        with patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"}):
            with self.assertRaises(ValueError):continuation.continue_new_product_test_queued(panel=Trap(),binding=None,scratch=None,actual_session_digest=None,permission=None,check=None)
        self.assertEqual(continuation.consume_owner_current_diagnostic(),dict(stage="owner_continue_gate",category="value_error",role=None,expiry_class="unknown"))
    def test_exact_generated_start_and_panel_literal_stages(self):
        source=bridge.compile_owner_current_sources()["start"];compile(source,"<generated-start-diagnostic>","exec")
        for name in ("owner_bridge_start_activate","owner_bridge_start_principals","owner_bridge_start_memberships","owner_bridge_wrong_uid","owner_bridge_no_window","owner_bridge_window","owner_bridge_actual_start","owner_bridge_duplicate_start","owner_bridge_round","owner_bridge_five_jobs"):
            self.assertIn('mark_owner("'+name+'")',source)
        for code in (source,inspect.getsource(continuation),inspect.getsource(bridge),inspect.getsource(panel)):
            tree=ast.parse(code)
            for x in ast.walk(tree):
                if isinstance(x,ast.Call) and isinstance(x.func,ast.Name) and x.func.id=="mark_owner" and x.args and isinstance(x.args[0],ast.Constant):self.assertIn(x.args[0].value,d.STAGES)
        self.assertIn("restore_owner_position(previous)",inspect.getsource(panel.ProductTestOwnerCurrentPanel._local))
        self.assertIn("restore_owner_position(previous)",inspect.getsource(panel.ProductTestOwnerCurrentPanel._live))
        # First failure is recorded BEFORE existing retirement call.
        s=inspect.getsource(continuation.continue_new_product_test_queued)
        self.assertLess(s.index("remember_owner_failure(exc,expires)"),s.index("retire_product_test_owner_current_roles()"))
if __name__=="__main__":unittest.main(verbosity=2)
