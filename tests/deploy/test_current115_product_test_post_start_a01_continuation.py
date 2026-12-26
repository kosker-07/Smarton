"""Pure metadata/no-second-START contract; no actual host or authority."""
import unittest
from dataclasses import replace
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne,PhaseTwoReviewedMetadata,PHASE2_ROLES
from tests.deploy import current115_product_test_post_start_a01_continuation as c
class Cases(unittest.TestCase):
    def setUp(self):
        self.now=100000000
        self.p=PhaseOne("a"*64,"b"*64,"a01",self.now+90000000)
        self.d=PhaseTwoReviewedMetadata("c"*64)
    def plan(self,**kw):
        return c.review_plan(**(dict(phase1=self.p,decision=self.d,expected_phase1_commitment="a"*64,
            expected_binding_sha="b"*64,expected_decision_sha="c"*64,
            requested_until_us=self.now+30000000,now_us=self.now)|kw))
    def test_default_hold_before_panel_or_plan(self):
        class Trap:
            def __getattribute__(self,n):raise AssertionError("no panel/plan access")
        with self.assertRaises(ValueError):c.continue_post_start_a01(panel=Trap(),plan=Trap())
        with self.assertRaises(ValueError):c.continue_post_start_a01(panel=Trap(),plan=self.plan())
    def test_no_second_start_graph(self):
        p=self.plan()
        self.assertEqual(p.steps,("verify_live_original_phase1","verify_fresh_mfa_and_signed_final_decision",
            "verify_exact_phase2_role_scope","profiles","prospective","owner_manifest",
            "a01_hold_claim_presend","observe_current_capsule","retire_phase2"))
        self.assertNotIn("run_start",p.steps);self.assertNotIn("resubmit_request",p.steps)
        self.assertEqual(p.roles,tuple(sorted(PHASE2_ROLES)))
        self.assertFalse(p.execution_authorized);self.assertTrue(all(type(s)is str for s in p.steps))
    def test_expiry_never_extended(self):
        for until in (True,self.now,self.p.deadline_us+1):
            with self.subTest(until=until),self.assertRaises(ValueError):self.plan(requested_until_us=until)
        with self.assertRaises(ValueError):self.plan(phase1=replace(self.p,deadline_us=self.now+180000000),requested_until_us=self.now+121000000)
    def test_not_final_metadata(self):
        for wrong in (object(),self.p,None):
            with self.assertRaises(ValueError):self.plan(decision=wrong)
        with self.assertRaises(ValueError):self.plan(decision=replace(self.d,execution_authorized=True))
    def test_missing_or_mismatched_original_decision_and_binding(self):
        for field in ("expected_phase1_commitment","expected_binding_sha","expected_decision_sha"):
            for wrong in (None,"d"*64,""):
                with self.subTest(field=field,wrong=wrong),self.assertRaises(ValueError):self.plan(**{field:wrong})
        with self.assertRaises(ValueError):self.plan(phase1=replace(self.p,commitment="d"*64))
        with self.assertRaises(ValueError):self.plan(decision=replace(self.d,decision_sha="d"*64))
    def test_old_commitment_not_new_decision(self):
        with self.assertRaises(ValueError):self.plan(decision=PhaseTwoReviewedMetadata("a"*64),expected_decision_sha="a"*64)
if __name__=="__main__":unittest.main(verbosity=2)
