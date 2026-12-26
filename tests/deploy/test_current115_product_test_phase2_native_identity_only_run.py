"""Dormant fixed identity-only wrapper source checks; no real host/browser."""
import ast,inspect,unittest,os,tempfile
from pathlib import Path
from tests.deploy import current115_product_test_phase2_native_identity_only_run as run
from tests.deploy import current115_product_test_post_start_a01_native_host as host
ROOT=Path(__file__).resolve().parents[2]
class Cases(unittest.TestCase):
    def test_closed_wrapper_and_independent_process_adapters(self):
        with self.assertRaises(Exception):run.gate()
        with self.assertRaises(Exception):run.run_identity_only(s=None,binding=None,scratch=None,runtime=None,context=None,prepared=None,intent_fd=None,intent_pin_fd=None,check=None)
        with self.assertRaises(Exception):run._independent_custody_excluded()
        with self.assertRaises(Exception):run._independent_custody_retire(s=None,binding=None,scratch=None,runtime=None)
        with self.assertRaises(Exception):run._independent_instruction(s=None,binding=None,scratch=None,runtime=None,context=None,native=None,intent_fd=None,intent_pin_fd=None)
        with self.assertRaises(Exception):run._independent_scope(s=None,binding=None,scratch=None,runtime=None,context=None,native=None,dir=None,state=None,intent_fd=None,intent_pin_fd=None)
        with self.assertRaises(Exception):host._reserve_stopped_reviewer(native=None,expected_identity_public_sha=None,expected_identity_instruction_sha=None,public_material=None)
        self.assertFalse(run.REVIEWED_IDENTITY_ONLY_RUN_PINS)
    def test_exact_fixed_order_and_no_authority_or_process_fallback(self):
        src=inspect.getsource(run.run_identity_only)
        steps=("verify_retired_identity_only_current(", "host._fresh_native(", "observe_dual_issuer_only(",
            "provenance.observe_before_instruction(", "_independent_instruction(", "public_material=_public_stage(",
            "host._reserve_stopped_reviewer(", "observe_dual_stopped_reviewer(", "_independent_scope(", "sealed=_public_stage(",
            "_start_exact_reserved(", "observe_dual_live_transport(", "_launch_browser(", "_observed_mfa(",
            "_retire_browser(", "host.cleanup(", "_independent_custody_retire(", "observe_after_identity_cleanup(")
        indexes=[src.index(x) for x in steps];self.assertEqual(indexes,sorted(indexes))
        self.assertLess(src.index("public_material=_public_stage("),src.index('check("actual_phase2_preliminary_identity_instruction_signature"'))
        self.assertNotIn("customer_strategy_start",src);self.assertNotIn("approve_manifest",src);self.assertNotIn("final_A01",src)
        module=ast.parse(inspect.getsource(run))
        calls={n.func.attr for n in ast.walk(module) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)}
        self.assertFalse({"prepare_and_issue_identity_instruction","issue_stopped_identity_scope","retire_owned_identity_custody","from_binding","load_protected_reviewer"}&calls)
        markers={n.args[0].value for n in ast.walk(ast.parse(src)) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=="check"}
        self.assertEqual(markers,{"actual_phase2_fresh_native_issuer_db_jwks_disjoint","actual_phase2_preliminary_identity_instruction_signature",
            "actual_phase2_preliminary_stopped_scope_signature_private_retired","actual_phase2_identity_only_dual_topology_and_native_mfa_nonce_session",
            "actual_phase2_identity_only_fresh_custody_and_native_cleanup"})
    def test_reviewed_browser_path_only_no_fallback(self):
        with tempfile.TemporaryDirectory() as root:
            home=Path(root)/"runner";tmp=home/"work"/"_temp";browsers=tmp/"stack-browsers"
            browsers.mkdir(parents=True)
            self.assertEqual(run._reviewed_browsers_path(str(tmp),str(browsers),str(home),os.getuid()),browsers)
            other=tmp/"other-browsers";other.mkdir()
            for bad in ((str(tmp),str(other),str(home),os.getuid()),
                        (str(tmp),str(browsers),str(home),os.getuid()+1),
                        (str(home),str(browsers),str(home),os.getuid()),
                        (str(tmp),"",str(home),os.getuid())):
                with self.assertRaises(Exception):run._reviewed_browsers_path(*bad)
            browsers.chmod(0o777)
            with self.assertRaises(Exception):run._reviewed_browsers_path(str(tmp),str(browsers),str(home),os.getuid())
            browsers.chmod(0o755);browsers.rmdir();browsers.symlink_to(other,target_is_directory=True)
            with self.assertRaises(Exception):run._reviewed_browsers_path(str(tmp),str(browsers),str(home),os.getuid())
        launch=inspect.getsource(run._launch_browser)
        self.assertIn('os.environ["RUNNER_TEMP"]',launch);self.assertIn('os.environ["PLAYWRIGHT_BROWSERS_PATH"]',launch)
        self.assertIn('"PLAYWRIGHT_BROWSERS_PATH":str(browsers)',launch);self.assertNotIn("**os.environ",launch)
    def test_public_material_browser_and_variant_exact_contracts(self):
        pub=inspect.getsource(run._public_stage)
        self.assertIn("custody.SCOPE_SEALED",pub)
        self.assertIn("ops.PRIVATE not in",pub);self.assertNotIn('_read_at(owned,fd,ops.PRIVATE',pub)
        start=inspect.getsource(run._start_exact_reserved);self.assertLess(start.index("_scope_metadata"),start.index('cmd("docker","start"'))
        launch=inspect.getsource(run._launch_browser);self.assertNotIn("**os.environ",launch);self.assertIn('"--clear-groups"',launch);self.assertIn("BROWSER_CHILD",launch)
        mfa=inspect.getsource(run._observed_mfa);self.assertEqual(mfa.count("observe_initial_identity("),2)
        self.assertEqual(mfa.count("observe_dual_live_transport("),2);self.assertNotIn("record_decision",mfa)
        variant=ROOT/"tests/deploy/current115_product_test_phase2_reviewer_native_variant.py";original=ROOT/"tests/deploy/current115_product_test_reviewer_native.py"
        self.assertEqual(variant.read_bytes(),original.read_bytes())
        docker=(ROOT/"deploy/smarton/customer-current115-product-test-phase2-reviewer-native/Dockerfile").read_text()
        self.assertIn("COPY tests/deploy/current115_product_test_phase2_reviewer_native_variant.py /app/tests/deploy/current115_product_test_reviewer_native.py",docker)
        self.assertNotIn("current115_product_test_reviewer_native.py /app/tests/deploy/\n",docker)
if __name__=="__main__":unittest.main(verbosity=2)
