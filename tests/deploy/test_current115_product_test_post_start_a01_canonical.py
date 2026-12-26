"""Pure source tests only; never actual role or DB access."""
import inspect,unittest
from unittest.mock import Mock
from tests.deploy import current115_product_test_post_start_a01_canonical as m

class Cases(unittest.TestCase):
    def test_gate_before_actual(self):
        panel=Mock()
        for f,kw in ((m.import_fixture_profiles,dict(panel=panel,plan=None,session_digest=None)),
          (m.run_canonical_presend,dict(panel=panel,binding=None,phase1=None,decision=None,plan=None,prepared=None)),
          (m._rpc,dict(panel=panel,operation=None,args=None))):
            with self.assertRaises(Exception):f(**kw)
        self.assertFalse(panel.mock_calls)
    def test_direct_fixed_calls_and_no_provider(self):
        src=inspect.getsource(m.run_canonical_presend)+inspect.getsource(m._rpc)
        for x in ("approve_customer_strategy_manifest","prepare_manifest_a01","derive_manifest_a01","A01AtomicHold","claimant.claim()","approve_manifest_launch",'AuditEvent("PRESEND"'):
            if x=="approve_customer_strategy_manifest":
                self.assertIn("OWNER_MANIFEST_SQL",src)
            else:self.assertIn(x,src)
        for x in ("consume_production_dispatch","resolve_customer_key_cipher","INSERT INTO","exec(",".submit(","run_start("):
            self.assertNotIn(x,src)
        self.assertEqual(src.count("claimant.claim()"),1)
    def test_profile_no_reader_and_expiry(self):
        src=inspect.getsource(m.import_fixture_profiles)
        self.assertIn("_import_only_profiles(panel)",src)
        self.assertIn("until=plan.requested_until_us//1000000",src)
        self.assertNotIn("profile_reader",src)
    def test_exact_phase_and_decision_mismatch(self):
        from dataclasses import replace
        phase=m.PhaseOne("a"*64,"b"*64,"job",100000000)
        decision=m.PhaseTwoReviewedMetadata("c"*64,False,90,"d"*64,"e"*64)
        plan=m.DormantPostStartPlan(phase.commitment,phase.binding_sha,decision.decision_sha,phase.deadline_us,80000000,90000000,decision.fresh_identity_sha,decision.fresh_customer_session_sha,phase.a01_job)
        panel=Mock()
        m._plan_matches_phase(phase.binding_sha,phase,decision,plan)
        for wrong in (replace(plan,binding_sha="f"*64),replace(plan,a01_job="other"),replace(plan,original_deadline_us=1),replace(plan,signed_until_us=1)):
            with self.assertRaises(Exception):m._plan_matches_phase(phase.binding_sha,phase,decision,wrong)
        with self.assertRaises(Exception):m._plan_matches_phase(phase.binding_sha,replace(phase,execution_authorized=True),decision,plan)
        with self.assertRaises(Exception):m._plan_matches_phase(phase.binding_sha,phase,replace(decision,execution_authorized=True),plan)
        self.assertFalse(panel.mock_calls)
    def test_source_and_launch_tuple_exact(self):
        from types import SimpleNamespace
        a=SimpleNamespace(key="key",role_job="job",scope_grant_id="scope",scope_generation=1,provider="openai",role="A01",model="model",route="gpt-primary",idempotency_key="idem")
        source=SimpleNamespace(key="key",job="job",scope_id="scope",scope_generation=1,provider="openai")
        request=SimpleNamespace(role="A01",model="model",route="gpt-primary",provider="openai",idempotency_key="idem",request_sha256="req")
        m._source_matches_authority(source,a,request)
        for key,value in (("key","other"),("job","other"),("scope_id","other"),("scope_generation",2),("provider","deepseek")):
            bad=SimpleNamespace(**vars(source));setattr(bad,key,value)
            with self.assertRaises(Exception):m._source_matches_authority(bad,a,request)
        w={"execution_plan_sha":"plan","config_sha":"config","credential_ref":"ref","credential_generation":2}
        self.assertEqual(m._launch_expected("root","reviewer",w,request,"payload",42),("root","A01","reviewer","plan","req","payload","config","ref",2,42))
    def test_loader_precedes_reserve_and_durable_attempt(self):
        src=inspect.getsource(m.run_canonical_presend)
        self.assertLess(src.index("_source_matches_authority"),src.index("A01AtomicHold(lambda"))
        self.assertLess(src.index("_load_exact_request(a,source,request)"),src.index("A01AtomicHold(lambda"))
        self.assertLess(src.index("_load_exact_request(a,source,request,repo=repo)"),src.index("repo.claim(AttemptBinding"))
        self.assertIn("coordinator._prepare(a.key,a)",inspect.getsource(m._load_exact_request))
        with self.assertRaises(Exception):m._load_exact_request(None,None,None)
if __name__=="__main__":unittest.main()
