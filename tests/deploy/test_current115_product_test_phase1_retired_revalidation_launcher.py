"""Source-only fixed retired revalidation route tests; no fixture launch."""
import inspect,os,unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_continued_fixture_launcher as launcher
from tests.deploy import current115_product_test_phase1_retired_revalidation as retired
class Cases(unittest.TestCase):
    def test_distinct_default_closed_and_no_fallback(self):
        self.assertEqual(launcher.REVIEWED_REVALIDATION_LAUNCHER_PINS,())
        self.assertEqual(retired.REVIEWED_RETIRED_REVALIDATION_PINS,())
        with self.assertRaises(ValueError):launcher.launch_retired_revalidation_once()
        with patch.dict(os.environ,{retired.REVALIDATION_ENV:"yes"}):
            with self.assertRaises(ValueError):retired.require_revalidation_mode(False)
        with patch.object(retired,"REVIEWED_RETIRED_REVALIDATION_PINS",(("p","0"*40),)):
            with self.assertRaises(ValueError):retired.require_revalidation_mode(False)
        self.assertIn("_launch_once(True,retired_revalidation=True)",inspect.getsource(launcher.launch_retired_revalidation_once))
        source=(launcher.ROOT/launcher.REVALIDATION_ENTRY).read_text()
        self.assertIn("main_two_phase_revalidation()",source)
        self.assertNotIn("main_phase1()",source)
    def test_exact_issuer_and_no_positive_phase2(self):
        source=inspect.getsource(launcher._launch_once)
        self.assertLess(source.index("require_revalidation_mode(retired_revalidation)"),source.index('"prepare"'))
        self.assertIn("ROOT/REVALIDATION_ENTRY if retired_revalidation else ROOT/PHASE1_ENTRY if phase1_only else ROOT/SUPERVISOR",source)
        self.assertLess(source.index("_wait_supervisor(process)"),source.index("_retire_owned_custody(raw)"))
        p=inspect.getsource(launcher.revalidation_gate)
        self.assertIn("OLD_PUBLIC,ISSUER,SETUP,SUPERVISOR",p)
        self.assertLess(source.index("require_preliminary_mode(False)"),source.index('"prepare"'))
        for forbidden in ("main_identity_preliminary(","run_preliminary_identity_only(","prepare_identity_images_before_clock("):
            self.assertNotIn(forbidden,source)
