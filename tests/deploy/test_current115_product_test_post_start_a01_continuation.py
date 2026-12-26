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

    def test_review_tail_is_inert_fixed_canonical_only(self):
        import ast
        tail=c.review_canonical_tail_source()
        self.assertEqual(len(tail),5)
        expected=("profiles_before_manifest","prospective_setup","before_manifest","after_manifest","claim_actual")
        for excerpt,name in zip(tail,expected):
            self.assertIs(type(excerpt),str)
            body=ast.parse(excerpt).body
            self.assertEqual(len(body),1)
            self.assertIsInstance(body[0],ast.FunctionDef)
            self.assertEqual(body[0].name,name)
            statements=body[0].body
            if ast.get_docstring(body[0]) is not None:statements=statements[1:]
            self.assertEqual(ast.unparse(statements[0]),"need(False)")
        text="\n".join(tail)
        for forbidden in ("run_start(", "resubmit", "INSERT INTO", "ALTER ROLE", "GRANT CONNECT",
                          "open_roles(", "snapshot_seed", "snapshot_owner", "vault.handle(",
                          "consume_production_dispatch(", "resolve_customer_key_cipher(",
                          "signed_a01_mtls_broker_actual_case", "production_usage_reviewer"):
            self.assertNotIn(forbidden,text)
        for required in ("repo.approve_import(", "repo.import_profile(", "prepare_manifest(",
                         "a01_approve_public(", "a01_import_public(", "prepare_manifest_a01(",
                         ".reserve(", "derive_manifest_a01(", "claimant.claim()", "repo.claim(",
                         "approve_manifest_launch(", 'AuditEvent("PRESEND"', "capture_product_test_current("):
            self.assertIn(required,text)
        self.assertEqual(tail[-1].count("claimant.claim()"),1)
        for probe in ("claim_wrong_tenant", "claim_derive_replay", "launch_replay_refused",
                      "positive_prepare_replay", "positive_wrong_job_prepare", "launch_wrong_plan"):
            self.assertNotIn(probe,text)
    def test_review_tail_expiry_from_final_scope_not_new_window(self):
        p,_,b,_,claim=c.review_canonical_tail_source()
        self.assertIn("until=expires_at",p)
        self.assertIn("need(expires_at<=deadline)",b)
        self.assertIn("lease=min(now+55,expires_at-4)",b)
        self.assertIn("deadline,lease,min(now+59,expires_at),min(now+59,expires_at)",b)
        self.assertIn("1000000,1000000,expires_at)",b)
        self.assertIn("expires_at,True)))",b)
        self.assertIn("a.lease_until))",claim)
        for forbidden in ("+1800", "+3600", "interval '30 minutes'", "interval '1 hour'"):
            self.assertNotIn(forbidden,p+b+c.OWNER_MANIFEST_SQL)
        self.assertEqual(c.OWNER_MANIFEST_SQL,"SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,to_timestamp(%s),50000,%s)")

if __name__=="__main__":unittest.main(verbosity=2)
