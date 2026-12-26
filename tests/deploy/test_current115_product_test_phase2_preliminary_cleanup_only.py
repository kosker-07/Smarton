"""Dormant strict40 exact cleanup-only source checks, no actual lock/child."""
import inspect,unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch
from tests.deploy import current115_product_test_phase2_preliminary_observer as m

class PreliminaryCleanupOnlyTest(unittest.TestCase):
    def test_exact_child_environment_and_child_cap_only(self):
        self.assertIn('"SMARTON_PRODUCT_TEST_RETIRED_PHASE1_REVALIDATION_ONLY":"yes"',inspect.getsource(m.start_preliminary_child))
        self.assertIn("_old_transfer_budget(origin)",inspect.getsource(m._child_when))
        self.assertIn("_first_old_window_deadline(origin,passive=False)",inspect.getsource(m._child_when))
        self.assertNotIn("time.time()+",inspect.getsource(m._parent_stage))
    def test_unknown_reap_prevents_cleanup(self):
        work=m.Path("/mock");s=SimpleNamespace(work=work);entry=SimpleNamespace(work=work,state="HOLD")
        with patch.object(m,"gate"),patch.object(m,"_controller_entry",return_value=entry),patch.object(m.os.path,"lexists") as exists,patch.object(m.operations,"_retire_owned_identity_custody") as retire:
            with self.assertRaises(ValueError):m.retire_preliminary_owned_custody(None,s=s,binding=None,scratch=None,runtime=None)
            exists.assert_not_called();retire.assert_not_called()
    def test_reaped_exact_cleanup_only_not_generic_issue(self):
        work=m.Path("/mock");s=SimpleNamespace(work=work);entry=SimpleNamespace(work=work,state="REAPED");lease=object()
        with patch.object(m,"gate"),patch.object(m,"_controller_entry",return_value=entry),patch.object(m,"verify_preliminary_child_absent",return_value=True),patch.object(m.os.path,"lexists",side_effect=[True,False]),patch.object(m,"_hold_preliminary_cleanup_lock",return_value=nullcontext(lease)),patch.object(m.operations,"_retire_owned_identity_custody",return_value=True) as retire,patch.object(m.operations,"retire_owned_identity_custody") as generic:
            self.assertIs(m.retire_preliminary_owned_custody(None,s=s,binding=None,scratch=None,runtime=None),True)
            retire.assert_called_once_with(s=s,binding=None,scratch=None,runtime=None,lease=lease);generic.assert_not_called()
    def test_gate_remains_closed(self):
        with patch.object(m,"_controller_entry") as entry:
            with self.assertRaises(ValueError):m.retire_preliminary_owned_custody(None,s=None,binding=None,scratch=None,runtime=None)
            entry.assert_not_called()

if __name__=="__main__":unittest.main()
