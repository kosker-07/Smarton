"""Source-only old identity/lock retirement and bounded read-only revalidation."""
import inspect,unittest
from tests.deploy import current115_product_test_phase1_retired_revalidation as m
from tests.deploy import current115_product_test_continued_supervisor as supervisor
class Cases(unittest.TestCase):
    def test_default_closed_fixed_route_no_phase2(self):
        self.assertEqual(m.REVIEWED_RETIRED_REVALIDATION_PINS,())
        with self.assertRaises(ValueError):m.gate()
        with self.assertRaises(Exception):supervisor.main_two_phase_revalidation()
        live=inspect.getsource(supervisor._continue_fresh)
        self.assertLess(live.index("capture_old_key_fingerprints(native,keys,binding)"),live.index("independently_authorize_fresh_continuation(s=s"))
        self.assertLess(live.index("capture_old_identity_binding(live,binding,scratch,session_digest,permission)"),live.index("continue_new_product_test_start_only("))
        self.assertIn("load_entitlement_from_signed_current_decision",inspect.getsource(m.capture_old_identity_binding))
        self.assertLess(live.index("finish_phase1_handoff("),live.index("retire_identity_revalidate_only("))
        self.assertIn("retire_identity_revalidate_only(",live)
        self.assertIn("capture_old_public=retired_revalidation",live)
        self.assertIn("type(setup_result) is OldPublicSetupResult",live)
        self.assertIn("actual_phase1_old_root_public_triple_bound_retired",live)
        self.assertNotIn("retired_revalidation=True",inspect.getsource(supervisor.continue_fresh_phase1))
    def test_exact_retirement_before_narrow_readonly_observer(self):
        s=inspect.getsource(m._retire_identity_revalidate)
        self.assertLess(s.index("verify_product_test_owner_current_retirement"),s.index("_retire_old_lock"))
        self.assertLess(s.index("remove_labeled(cmd"),s.index("retire_identity(n)"))
        self.assertLess(s.index("retire_identity(n)"),s.index("native.clear()"))
        self.assertLess(s.index("_retire_dir(s.work/name"),s.index("first=_revalidate("))
        self.assertLess(s.index("retire_operator_stage"),s.index("first=_revalidate("))
        self.assertLess(s.index("first=_revalidate("),s.index("confirm_old_public_retired_revalidation("))
        self.assertTrue(s.rstrip().endswith("return facts"))
        self.assertTrue(inspect.getsource(m.retire_identity_revalidate_only).rstrip().endswith("return None"))
        r=inspect.getsource(m._revalidate)
        for text in ("verify_runtime_live(scratch,s.token)","_hashes(_read_config(target))","ident==INITIAL_IDENT","temporary_role_state(runtime)","catalogue_fingerprint(runtime)","rolpassword IS NOT NULL","client_addr IS NOT NULL","verify_original_source_by_id","facts.phase1.phase1","after==facts.phase1.phase1"):
            self.assertIn(text,r)
        self.assertNotIn("verify_phase2",r)
        lock=inspect.getsource(m._retire_old_lock)
        self.assertIn("fcntl.LOCK_EX|fcntl.LOCK_NB",lock)
        self.assertLess(lock.index("st_dev,a.st_ino"),lock.index("p.unlink()"))
