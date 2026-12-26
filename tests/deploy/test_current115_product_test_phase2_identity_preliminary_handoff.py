"""Dormant preliminary handoff source contracts; no native/DB/action."""
import inspect,unittest
from dataclasses import fields
from tests.deploy import current115_product_test_phase2_identity_preliminary_handoff as m
from tests.deploy import current115_product_test_phase1_retired_revalidation as retired
from tests.deploy import current115_product_test_continued_supervisor as supervisor
class Cases(unittest.TestCase):
    def test_default_closed_no_secret_or_old_live_context_field(self):
        self.assertEqual(m.REVIEWED_IDENTITY_PRELIMINARY_HANDOFF_PINS,())
        with self.assertRaises(Exception):m.gate()
        with self.assertRaises(Exception):supervisor.main_identity_preliminary()
        self.assertEqual({f.name for f in fields(m.RetiredIdentityOnlyContext)},{"phase1","facts","old_public","old_identity","execution_authorized"})
        source=inspect.getsource(supervisor.continue_fresh_identity_preliminary)
        self.assertLess(source.index("context=_continue_fresh("),source.index("del native,session_digest,creds"))
        self.assertLess(source.index("del native,session_digest,creds"),source.index("run_preliminary_identity_only(s="))
        self.assertIn("prepared=s.prepared_identity_images",source)
        self.assertNotIn("identity_preliminary=True",inspect.getsource(supervisor.continue_fresh_phase1_revalidation))
        self.assertTrue(inspect.getsource(m.run_preliminary_identity_only).rstrip().endswith("need(False)"))
    def test_new_only_immutable_prestage_and_retirement_same_live_contract(self):
        old_i,old_c=supervisor.compile_continued_sources()
        new_i,new_c=supervisor.compile_continued_sources(identity_preliminary=True)
        self.assertEqual(old_i,new_i)
        self.assertNotIn("prepare_identity_images_before_clock()",old_c)
        self.assertLess(new_c.index("prepare_identity_images_before_clock()"),new_c.index('s.stage="runtime_image"'))
        self.assertIn("retire_prepared_identity_images(self.prepared_identity_images)",new_c)
        self.assertIn("return None",inspect.getsource(retired.retire_identity_revalidate_only))
        self.assertIn('old_identity=native["approval"]',inspect.getsource(retired.retire_identity_for_preliminary))
        current=inspect.getsource(m.verify_retired_identity_only_current)
        self.assertIn("_revalidate(s,binding,scratch,runtime,context.facts)",current)
        self.assertIn("confirm_old_public_retired_revalidation(",current)
        self.assertIn("expected.deadline_us",current)
        dual=inspect.getsource(m.verify_dual_topology)
        self.assertIn("subnet.overlaps(business)",dual)
        self.assertTrue(dual.rstrip().endswith("need(False)"))
        self.assertIn("verify_retired_identity_only_current(",inspect.getsource(m.verify_after_fresh_identity_retirement))
