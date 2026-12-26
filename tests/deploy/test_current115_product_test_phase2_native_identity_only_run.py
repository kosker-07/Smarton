"""Dormant fixed identity-only wrapper source checks; no real host/browser."""
import ast,inspect,unittest,os,tempfile
from unittest.mock import patch,Mock
from dataclasses import dataclass
from types import SimpleNamespace as NS
from pathlib import Path
from tests.deploy import current115_product_test_phase2_native_identity_only_run as run
from tests.deploy import current115_product_test_post_start_a01_native_host as host
ROOT=Path(__file__).resolve().parents[2]
class Cases(unittest.TestCase):
    def test_closed_wrapper_and_independent_process_adapters(self):
        with self.assertRaises(Exception):run.gate()
        with self.assertRaises(Exception):run.run_identity_only(s=None,binding=None,scratch=None,runtime=None,context=None,prepared=None,intent_fd=None,intent_pin_fd=None,controller=None,check=None)
        with self.assertRaises(Exception):run._independent_custody_excluded(None,None)
        with self.assertRaises(Exception):run._independent_custody_retire(controller=None,s=None,binding=None,scratch=None,runtime=None)
        with self.assertRaises(Exception):run._independent_instruction(controller=None,s=None,binding=None,scratch=None,runtime=None,context=None,prepared=None,native=None,expected=None)
        with self.assertRaises(Exception):run._independent_scope(controller=None,s=None,binding=None,scratch=None,runtime=None,context=None,prepared=None,native=None,dir=None,state=None)
        with self.assertRaises(Exception):host._reserve_stopped_reviewer(native=None,expected_identity_public_sha=None,expected_identity_instruction_sha=None,public_material=None)
        self.assertFalse(run.REVIEWED_IDENTITY_ONLY_RUN_PINS)
    def test_exact_fixed_order_and_no_authority_or_process_fallback(self):
        src=inspect.getsource(run.run_identity_only)
        steps=("verify_retired_identity_only_current(", "startup.fresh_native_after_preliminary_retirement(", "publish_native_public_locator(",
            "_independent_instruction(", "public_material=_public_stage(",
            "reviewer_startup.reserve_stopped_reviewer(", "observe_dual_stopped_reviewer(", "_independent_scope(", "sealed=_public_stage(",
            "_start_exact_reserved(", "observe_dual_live_transport(", "_launch_browser(", "_observed_mfa(",
            "_retire_browser(", "native_resources.retire_prepared_images(", "_independent_custody_retire(", "observe_after_identity_cleanup(")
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
    def test_partial_startup_failure_preserves_owned_state_until_outer_barrier(self):
        from tests.deploy import current115_product_test_phase2_strict40_native_startup as startup
        owned=[("image","issuer")];resource=NS(reserved=owned,work_created=True);prepared=NS(resource=resource)
        context=NS(phase1=NS(phase1=NS(deadline_us=2000*1000000)))
        def fail():
            owned.append(("network","partially-owned"))
            raise ValueError("synthetic mocked startup failure")
        with patch.object(startup,"gate"),patch.object(startup,"_startup_boundary"),patch.object(startup.time,"time",return_value=1000),\
            patch.object(startup,"network_pairs",side_effect=fail),patch.object(host,"_retire_resource") as cleanup:
            with self.assertRaises(ValueError):
                startup.fresh_native_after_preliminary_retirement(controller=None,s=None,binding=None,scratch=None,runtime=None,context=context,prepared=prepared)
            cleanup.assert_not_called();self.assertTrue(resource.work_created)
            self.assertEqual(owned,[("image","issuer"),("network","partially-owned")])
        with self.assertRaises(Exception):startup.gate()
        src=inspect.getsource(startup.fresh_native_after_preliminary_retirement)
        self.assertLess(src.index("_startup_boundary("),src.index("network_pairs()"))
        self.assertNotIn("_retire_resource(",src)
        for fn in (host._reserve_stopped_reviewer,run.reviewer_startup.start_exact_reserved,run.reviewer_startup._reserve_stopped_reviewer):
            self.assertNotIn("_retire_resource(",inspect.getsource(fn))
            self.assertNotIn("host.cleanup(",inspect.getsource(fn))
    def test_separate_strict40_observer_closed_and_fixed_stage_proofs(self):
        from tests.deploy import current115_product_test_phase2_strict40_native_observation as profile
        from tests.deploy import current115_product_test_post_start_a01_native_observer as original
        for fn in (profile.gate,original.gate,host.gate):
            with self.assertRaises(Exception):fn()
        self.assertIs(profile.NativeIssuerObservation,original.NativeIssuerObservation)
        self.assertIs(profile.StoppedReviewerObservation,original.StoppedReviewerObservation)
        self.assertIs(profile.LiveReviewerTransportObservation,original.LiveReviewerTransportObservation)
        stopped=inspect.getsource(profile.observe_dual_stopped_reviewer)
        self.assertEqual(stopped.count("verify_preliminary_public_quiescent(controller,s.work,sealed=False)"),2)
        self.assertLess(stopped.index("hold_operation_lock(s,binding,scratch,runtime)"),stopped.index("result=_dual_stopped_reviewer("))
        live=inspect.getsource(profile.observe_dual_live_transport)
        self.assertEqual(live.count("verify_preliminary_signer_absent(controller,s.work)"),2)
        cleanup=inspect.getsource(profile.observe_after_identity_cleanup)
        self.assertIn("verify_preliminary_child_absent(s.work)",cleanup)
        self.assertIn("verify_preliminary_custody_absent(s.work)",cleanup)
        for fn in (profile.observe_stopped_reviewer,profile.observe_live_reviewer_transport):
            self.assertNotIn('cmd("docker","start"',inspect.getsource(fn))
    def test_strict40_reviewer_reservation_and_live_start_are_closed(self):
        adapter=run.reviewer_startup
        with self.assertRaises(Exception):adapter.gate()
        reserve=inspect.getsource(adapter.reserve_stopped_reviewer)
        self.assertEqual(reserve.count("verify_preliminary_public_quiescent(controller,s.work,sealed=False)"),2)
        self.assertIn("native[\"reviewer_ip\"]==slots[\"reviewer_ip\"]",reserve)
        self.assertLess(reserve.index("hold_operation_lock(s,binding,scratch,runtime)"),reserve.index("_reserve_stopped_reviewer("))
        self.assertLess(reserve.index("ops._verify_signature("),reserve.index("_reserve_stopped_reviewer("))
        live=inspect.getsource(adapter.start_exact_reserved)
        self.assertEqual(live.count("verify_preliminary_signer_absent(controller,s.work)"),2)
        self.assertLess(live.index("verify_preliminary_signer_absent"),live.index('cmd("docker","start"'))
        self.assertLess(live.index("_scope_metadata("),live.index('cmd("docker","start"'))
        self.assertNotIn("_retire_resource(",live);self.assertNotIn("host.cleanup(",live)
    def test_browser_registration_barriers_prevent_unregistered_launch(self):
        @dataclass
        class DummyReviewer:
            label:str="synthetic"
        resource=NS(prefix="synthetic",browser_dir=Path("/tmp/synthetic-browser"),browser=None,browser_created=False)
        native=dict(prepared=NS(resource=resource),issuer_ip="issuer",reviewer_ip="reviewer",ui_cidr="ui",
            issuer_pin="issuer-pin",reviewer_pin="reviewer-pin",reviewer=DummyReviewer())
        account=NS(pw_uid=1001,pw_gid=1001,pw_dir="/home/synthetic")
        for failure in ("directory","attempt"):
            with self.subTest(failure=failure):
                with patch.object(run,"gate"),patch.dict(run.os.environ,{"SUDO_USER":"synthetic","RUNNER_TEMP":"/tmp","PLAYWRIGHT_BROWSERS_PATH":"/tmp"},clear=False),\
                    patch.object(run.pwd,"getpwnam",return_value=account),patch.object(run,"_reviewed_browsers_path",return_value=Path("/tmp")),\
                    patch.object(run.os.path,"lexists",return_value=False),patch.object(run,"mkdir"),patch.object(run,"write") as write,\
                    patch.object(run.native_resources,"register_browser_directory",side_effect=ValueError("directory HOLD") if failure=="directory" else None) as directory,\
                    patch.object(run.native_resources,"mark_browser_launch_attempt",side_effect=ValueError("attempt HOLD")) as attempt,\
                    patch.object(run.subprocess,"Popen") as launch,patch.object(run.native_resources,"register_browser_process") as process:
                    with self.assertRaises(ValueError):run._launch_browser(native,{"expires_at":1200},controller=None,work="fixed-work")
                    directory.assert_called_once();launch.assert_not_called();process.assert_not_called()
                    if failure=="directory":write.assert_not_called();attempt.assert_not_called()
                    else:write.assert_called_once();attempt.assert_called_once()
        code=inspect.getsource(run._launch_browser)
        ordered=("mkdir(d,","register_browser_directory(","write(plan,","mark_browser_launch_attempt(","subprocess.Popen(","_browser_origin(","register_browser_process(")
        seq=[code.index(x) for x in ordered];self.assertEqual(seq,sorted(seq))
        witness=inspect.getsource(run._browser_witness);self.assertIn("==launch_origin",witness)
    def test_instruction_uses_controller_actual_typed_comparison_only(self):
        from tests.deploy import current115_product_test_phase2_preliminary_observer as controller_module
        actual=run.provenance.BeforeInstructionObservation(None,"phase","issuer",None,b"","",False)
        expected=run.DualTopologyObservation(run.ISSUER_ONLY,"phase","issuer","token",(),False)
        kwargs=dict(controller=None,s=None,binding=None,scratch=None,runtime=None,context=None,prepared=None,native=None,expected=expected)
        with patch.object(run,"gate"),patch.object(controller_module,"advance_preliminary_instruction",return_value=actual) as advance:
            self.assertIs(run._independent_instruction(**kwargs),actual)
            self.assertIs(advance.call_args.kwargs["expected"],expected)
        for other in (None,{"execution_authorized":False},run.provenance.BeforeInstructionObservation(None,"phase","issuer",None,b"","",True),run.provenance.BeforeInstructionObservation(None,"different","issuer",None,b"","",False)):
            with patch.object(run,"gate"),patch.object(controller_module,"advance_preliminary_instruction",return_value=other):
                with self.assertRaises(Exception):run._independent_instruction(**kwargs)
        for bad in (None,{"stage":run.ISSUER_ONLY},run.DualTopologyObservation("STOPPED","phase","issuer","token",(),False),run.DualTopologyObservation(run.ISSUER_ONLY,"phase","issuer","token",(),True)):
            with patch.object(run,"gate"),patch.object(controller_module,"advance_preliminary_instruction") as advance:
                with self.assertRaises(Exception):run._independent_instruction(**(kwargs|{"expected":bad}))
                advance.assert_not_called()
        route=inspect.getsource(run.run_identity_only)
        self.assertNotIn("provenance.observe_before_instruction(",route)
        self.assertLess(route.index("before=_independent_instruction("),route.index("before.issuer==first.native"))
        self.assertLess(route.index("before.issuer==first.native"),route.index("instruction,public_material=_public_stage("))
        with patch.object(run.time,"time",return_value=1000),patch("builtins.print") as out:
            run._diagnostic_fresh_approval_remaining({"until":1180,"private":"not-output"})
            out.assert_called_once_with("STRICT40_NATIVE_FRESH_APPROVAL_REMAINING seconds=120",flush=True)
    def test_measured_mount_order_and_single_locator_publication(self):
        from tests.deploy import current115_product_test_phase2_strict40_native_observation as profile
        first=[{"Destination":"/a","RW":False,"extra":{"mode":"ro"}},{"Destination":"/b","RW":True}]
        self.assertTrue(profile._same_mount_records(first,list(reversed(first))))
        self.assertFalse(profile._same_mount_records(first,[first[0]|{"RW":0},first[1]]))
        self.assertFalse(profile._same_mount_records(first,[first[0]|{"other":True},first[1]]))
        with self.assertRaises(Exception):profile._same_mount_records(first,[first[0],first[0]])
        pub=inspect.getsource(profile.publish_native_public_locator)
        self.assertEqual(pub.count("observe_dual_issuer_only("),1)
        self.assertNotIn("observe_preliminary_issuer(",pub)
        self.assertLess(pub.index("verify_retired_identity_only_current("),pub.index("write(s.work/LOCATOR_NAME,raw)"))
        self.assertLess(pub.index("protected_read(s.work/LOCATOR_NAME,8192)==raw"),pub.index("return first"))
        route=inspect.getsource(run.run_identity_only)
        self.assertNotIn("observe_dual_issuer_only(",route)
        self.assertLess(route.index("first=publish_native_public_locator("),route.index("before=_independent_instruction("))
        self.assertNotIn("provenance.observe_before_instruction(",route)
        self.assertIn("before.issuer==first.native",route)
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
        self.assertLess(pub.index("with hold_operation_lock"),pub.index("verify_preliminary_public_quiescent(controller,s.work"))
        self.assertEqual(pub.count("verify_preliminary_public_quiescent(controller,s.work"),2)
        self.assertIn("PreliminaryScopePublication(seen.instruction_sha,seen.public_sha,seen.scope_sha)",pub)
        self.assertNotIn("publication",inspect.signature(run._public_stage).parameters)
        route=inspect.getsource(run.run_identity_only)
        self.assertLess(route.index("retire_preliminary_child(controller)"),route.index("verify_preliminary_child_absent(s.work)"))
        self.assertLess(route.index("verify_preliminary_child_absent(s.work)"),route.index("native_resources.retire_prepared_images("))
        self.assertIn("ops.PRIVATE not in",pub);self.assertNotIn('_read_at(owned,fd,ops.PRIVATE',pub)
        start=inspect.getsource(run.reviewer_startup.start_exact_reserved);self.assertLess(start.index("_scope_metadata"),start.index('cmd("docker","start"'))
        launch=inspect.getsource(run._launch_browser);self.assertNotIn("**os.environ",launch);self.assertIn('"--clear-groups"',launch);self.assertIn("BROWSER_CHILD",launch)
        mfa=inspect.getsource(run._observed_mfa);self.assertEqual(mfa.count("observe_initial_identity("),2)
        self.assertEqual(mfa.count("observe_dual_live_transport("),2);self.assertNotIn("record_decision",mfa)
        variant=ROOT/"tests/deploy/current115_product_test_phase2_reviewer_native_variant.py";original=ROOT/"tests/deploy/current115_product_test_reviewer_native.py"
        self.assertEqual(variant.read_bytes(),original.read_bytes())
        docker=(ROOT/"deploy/smarton/customer-current115-product-test-phase2-reviewer-native/Dockerfile").read_text()
        self.assertIn("COPY tests/deploy/current115_product_test_phase2_reviewer_native_variant.py /app/tests/deploy/current115_product_test_reviewer_native.py",docker)
        self.assertNotIn("current115_product_test_reviewer_native.py /app/tests/deploy/\n",docker)
if __name__=="__main__":unittest.main(verbosity=2)
