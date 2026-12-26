"""Dedicated phase1 launcher source checks only; no resource or permit."""
import inspect,os,unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_continued_fixture_launcher as launcher
from tests.deploy import current115_product_test_phase1_handoff as handoff
class Cases(unittest.TestCase):
    def test_distinct_fixed_phase1_entry_default_closed(self):
        self.assertEqual(launcher.REVIEWED_PHASE1_LAUNCHER_PINS,())
        self.assertEqual(launcher.REVIEWED_FIXTURE_LAUNCHER_PINS,())
        with self.assertRaises(ValueError):launcher.launch_phase1_once()
        with self.assertRaises(ValueError):launcher.launch_once()
        self.assertIn("_launch_once(True)",inspect.getsource(launcher.launch_phase1_once))
        self.assertIn("_launch_once(False)",inspect.getsource(launcher.launch_once))
        entry=(launcher.ROOT/launcher.PHASE1_ENTRY).read_text()
        self.assertIn("main_phase1()",entry)
        self.assertNotIn("main()",entry)
        self.assertNotIn("continue_fresh(",entry)
        with patch.dict(os.environ,{handoff.PHASE1_ENV:"yes"}):
            with self.assertRaises(ValueError):handoff.require_mode(False)
        with patch.object(handoff,"REVIEWED_PHASE1_HANDOFF_PINS",(("p","0"*40),)):
            with self.assertRaises(ValueError):handoff.require_mode(False)
    def test_fixed_issuer_retirement_and_owned_supervisor_wait(self):
        live=inspect.getsource(launcher._launch_once)
        self.assertLess(live.index("phase1_gate()"),live.index('"prepare"'))
        self.assertIn("ROOT/PHASE1_ENTRY if phase1_only else ROOT/SUPERVISOR",live)
        self.assertIn("_wait_supervisor(process)",live)
        self.assertLess(live.index("process.poll() is not None"),live.index("_retire_owned_custody(raw)"))
        self.assertIn('str(ROOT/ISSUER),"--operation","retire"',inspect.getsource(handoff._retire_independent_issuer))
        self.assertIn('not os.path.lexists(CUSTODY)',inspect.getsource(handoff._retire_independent_issuer))
        self.assertIn("ISSUER,SUPERVISOR",inspect.getsource(launcher.phase1_gate))
