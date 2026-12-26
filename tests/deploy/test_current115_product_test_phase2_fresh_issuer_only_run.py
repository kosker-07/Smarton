"""Pure source-only checks for the separate fresh issuer evidence route."""
import inspect,unittest,ast
from dataclasses import replace
from unittest.mock import Mock,patch
from types import SimpleNamespace as NS
from internal.runtime.current115_product_test_native_identity import canonical
from tests.deploy import current115_product_test_phase2_fresh_issuer_only_run as evidence

class Cases(unittest.TestCase):
    def setUp(self):
        self.now=1234
        self.record=dict(actors={"metadata_reviewer_actor":"same-reviewer"},tenant="synthetic",customer_external_sub="new-customer",
            reviewer_external_sub="new-reviewer",identity_db_cluster="new-cluster",issuer_ca_sha="3"*64,issuer_cert_sha="4"*64,expires_at=self.now+60)
        self.old=dict(old_approval_sha="1"*64,old_dual_sha="2"*64,old_keys=(("old-kid","5"*64),),old_cluster="old-cluster",
            old_ca="6"*64,old_leaf="7"*64,actors=self.record["actors"],tenant=self.record["tenant"],old_subs=("old-customer","old-reviewer"),
            deadline_us=(self.now+120)*1000000)
    def fixture(self,record=None,**kw):
        # Pure metadata object, not an actual observer or authorized identity.
        raw=canonical(self.record if record is None else record)
        v=evidence.native_obs.NativeIssuerObservation(approval=evidence.NativePrecursorApproval(raw,evidence.digest(raw)),
            operator_policy_sha="8"*64,native_key_policy_sha="9"*64,public_keys=(),public_spki=(("new-kid","a"*64),),
            issuer_id="issuer",issuer_image_id="issuer-image",ui_network_id="ui",ui_cidr="172.30.1.0/24",
            issuer_ip="172.30.1.10",reviewer_ip="172.30.1.12",reviewer_ui_ca_sha="b"*64,reviewer_ui_cert_sha="c"*64,
            expires_at=self.now+60,db_id="db",db_network_id="dbnet",db_cidr="172.30.2.0/24",db_ip="172.30.2.10",
            issuer_db_ip="172.30.2.11",identity_volume="volume")
        return replace(v,**kw)
    def test_public_separation_metadata_rejects_old_material_and_deadline(self):
        with patch.object(evidence.time,"time",return_value=self.now):
            evidence._distinct_public(fresh=self.fixture(),**self.old)
            for field,value in (("actors",{}),("tenant","different"),("customer_external_sub","old-reviewer"),("reviewer_external_sub","new-customer"),
                ("identity_db_cluster","old-cluster"),("issuer_ca_sha",self.old["old_ca"]),("issuer_cert_sha",self.old["old_leaf"]),("expires_at",self.now+120)):
                with self.subTest(field=field):
                    with self.assertRaises(Exception):evidence._distinct_public(fresh=self.fixture(self.record|{field:value}),**self.old)
            for change in (dict(native_key_policy_sha=self.old["old_dual_sha"]),dict(public_spki=(("old-kid","a"*64),)),
                dict(public_spki=(("new-kid","5"*64),)),dict(execution_authorized=True)):
                with self.assertRaises(Exception):evidence._distinct_public(fresh=self.fixture(**change),**self.old)
            with self.assertRaises(Exception):evidence._distinct_public(fresh=self.fixture(),**(self.old|{"deadline_us":self.now*1000000}))
    def test_reaping_uncertainty_preserves_native_resources_and_no_marker(self):
        # Mocked lifecycle only: no process, container, key, filesystem or I/O.
        from tests.deploy import current115_product_test_phase2_fresh_evidence_observer as controller_module
        for problem in ("reaping","still_alive","registry"):
            with self.subTest(problem=problem):
                process=NS(poll=Mock(return_value=None if problem=="still_alive" else 0))
                ctrl=controller_module.FreshEvidenceController(process=process,peer=None,read_fd=-1,write_fd=-1,work_fd=-1,budget=None)
                prepared=evidence.host.PreparedImages(None,"issuer","issuer-id","image","image-id")
                supervisor=NS(work="fixed-work");native={"owned":"preserve"};seen=object();marker=Mock()
                with patch.object(evidence,"gate"),patch.object(evidence,"_current"),patch.object(evidence,"_no_preliminary_material"),\
                    patch.object(evidence.adapter,"_fresh_native",return_value=native),patch.object(evidence,"observe_evidence_dual_issuer_only",return_value=seen),\
                    patch.object(evidence,"publish_evidence_native_public_locator"),patch.object(controller_module,"advance_fresh_evidence_issuer",return_value=None),\
                    patch.object(controller_module,"retire_fresh_evidence_child",side_effect=ValueError("reaping HOLD") if problem=="reaping" else None) as reap,\
                    patch.object(controller_module,"verify_fresh_evidence_child_absent",return_value=problem!="registry") as barrier,\
                    patch.object(evidence,"retire_evidence_images") as cleanup,patch.object(evidence,"observe_after_issuer_only_cleanup") as after:
                    with self.assertRaises(Exception):
                        evidence.run_fresh_issuer_only(s=supervisor,binding=None,scratch=None,runtime=None,context=NS(phase1=None),prepared=prepared,controller=ctrl,check=marker)
                    reap.assert_called_once_with(ctrl);cleanup.assert_not_called();after.assert_not_called();marker.assert_not_called()
                    self.assertEqual(native,{"owned":"preserve"})
                    if problem=="registry":barrier.assert_called_once_with(supervisor.work)
                    else:barrier.assert_not_called()
    def test_adapter_projection_preserves_full_gates_and_only_issuer_path(self):
        a=evidence.adapter
        for fn in (evidence.host.gate,evidence.native_obs.gate,evidence.locator.gate,a.gate):
            with self.assertRaises(Exception):fn()
        for name in ("_reserve_stopped_reviewer","observe_stopped_reviewer","observe_live_reviewer_transport","_launch_browser","_public_custody"):
            self.assertFalse(hasattr(a,name))
        for name,original in (("prepare_images",evidence.host.prepare_images),("_verify_db_issuer_config",evidence.native_obs._verify_db_issuer_config),
                              ("_child_current",evidence.locator._child_current),("_read_locator",evidence.locator._read_locator),("_native_work",evidence.locator._native_work)):
            self.assertEqual(ast.dump(ast.parse(inspect.getsource(getattr(a,name)))),ast.dump(ast.parse(inspect.getsource(original))))
        for fn in (a._observe_issuer_public,a._observe_issuer,a._actual_issuer):
            self.assertNotIn("live_reviewer",inspect.signature(fn).parameters)
        source=inspect.getsource(a._fresh_native)
        self.assertLess(source.index("_parent_scope(controller,s)"),source.index("network_pairs()"))
        self.assertLess(source.index("verify_evidence_retired_current(s,binding,scratch,runtime,context)"),source.index("network_pairs()"))
        self.assertNotIn("_retire_resource(s)",source)
        self.assertIn("except BaseException:",source)
    def test_final_controller_read_binds_initial_and_actual_before_after(self):
        from tests.deploy import current115_product_test_phase2_fresh_evidence_observer as ctrl
        from tests.deploy import current115_product_test_phase2_fresh_issuer_evidence as retired
        phase=object()
        expected=evidence.dual.DualTopologyObservation(evidence.dual.ISSUER_ONLY,phase,self.fixture(),"synthetic",(),False)
        changed=replace(expected,identity_token="different")
        for case,reads,want_send in (("positive",(expected,expected),True),("pre_mismatch",(changed,),False),("post_mismatch",(expected,changed),True)):
            with self.subTest(case=case):
                controller=ctrl.FreshEvidenceController(None,None,1,2,3,None,stage=3,phase1=phase)
                with patch.object(ctrl,"gate"),patch.object(ctrl,"_parent_scope"),patch.object(retired,"verify_evidence_retired_current",return_value=phase) as original,patch.object(evidence,"observe_evidence_dual_issuer_only",side_effect=reads) as observation,patch.object(ctrl.common,"_same_started"),patch.object(ctrl,"_parent_stage") as send,patch.object(ctrl,"_finish") as finish:
                    args=dict(s=None,binding=None,scratch=None,runtime=None,context=None,prepared=None,native=None,expected_observation=expected)
                    if case=="positive":
                        self.assertIsNone(ctrl.advance_fresh_evidence_issuer(controller,**args))
                        self.assertEqual(original.call_count,2)
                    else:
                        with self.assertRaises(Exception):ctrl.advance_fresh_evidence_issuer(controller,**args)
                    self.assertEqual(observation.call_count,len(reads))
                    self.assertEqual(send.called,want_send);self.assertEqual(finish.called,want_send)
        code=inspect.getsource(evidence.run_fresh_issuer_only)
        self.assertEqual(code.count("observe_evidence_dual_issuer_only("),0)
        self.assertEqual(code.count("publish_evidence_native_public_locator("),1)
        publish=inspect.getsource(evidence.publish_evidence_native_public_locator)
        self.assertEqual(publish.count("observe_evidence_dual_issuer_only("),1)
        self.assertLess(publish.index("observe_evidence_dual_issuer_only("),publish.index("write(s.work/locator.LOCATOR_NAME,raw)"))
        self.assertLess(publish.index("protected_read(s.work/locator.LOCATOR_NAME,8192)==raw"),publish.index("return first"))
        self.assertIn("expected_observation=last",code)

    def test_independent_child_observer_retains_exact_current_pair_not_wrapper_duplicate(self):
        from tests.deploy import current115_product_test_phase2_fresh_evidence_observer as ctrl
        child=inspect.getsource(evidence.observe_fresh_issuer_only_independently)
        self.assertEqual(child.count("release.verify_child_current_again("),2)
        self.assertLess(child.index("release.verify_child_current_again("),child.index("adapter.observe_independent_issuer("))
        self.assertLess(child.index("adapter.observe_independent_issuer("),child.rindex("release.verify_child_current_again("))
        self.assertIn("need(after==current",child)
        run=inspect.getsource(ctrl.run_fresh_evidence_child)
        final=run[run.index("deadline=_child_when(3)"):run.index("_set_child_hold_checkpoint(100)")]
        self.assertNotIn("verify_child_current_again(",final)
        self.assertIn("observe_fresh_issuer_only_independently(",final)
        self.assertIn("common._same_started(",final);self.assertIn("_local_child(",final)

    def test_mount_readback_compares_all_fields_without_docker_list_order(self):
        a=evidence.adapter
        one={"Destination":"/one","Type":"bind","Source":"/tmp/synthetic-one","RW":False,"Mode":"ro","Propagation":"rprivate"}
        two={"Destination":"/two","Type":"bind","Source":"/tmp/synthetic-two","RW":False,"Mode":"ro","Propagation":"rprivate"}
        self.assertTrue(a._same_mount_records([one,two],[dict(two),dict(one)]))
        for changed in (dict(one,Source="/tmp/other"),dict(one,RW=True),dict(one,Propagation="shared"),dict(one,Mode="rw"),{k:v for k,v in one.items() if k!="Mode"},dict(one,Unexpected="not present")):
            with self.subTest(changed=changed):self.assertFalse(a._same_mount_records([one,two],[two,changed]))
        self.assertFalse(a._same_mount_records([one,two],[one]))
        with self.assertRaises(Exception):a._same_mount_records([one,two],[one,dict(one)])
        with self.assertRaises(Exception):a._same_mount_records([one,two],[one,{"Type":"bind"}])

    def test_dual_failure_diagnostics_are_fixed_and_stop_before_next_read(self):
        a=evidence.adapter
        with patch("builtins.print") as out,patch.object(a.time,"monotonic_ns",return_value=62000000000):
            a._diagnostic_native_failure("read_native_effective_config",2000000000)
            a._diagnostic_native_failure("unknown arbitrary text",2000000000)
            out.assert_called_once_with("FRESH_ISSUER_OBSERVATION_HOLD read_native_effective_config elapsed_seconds=60",flush=True)
        with patch.object(evidence,"gate"),patch.object(evidence,"_current",side_effect=ValueError("mock current HOLD")),patch.object(evidence.dual,"_prepared_inventory") as inventory,patch.object(a,"_diagnostic_native_failure") as diag:
            with self.assertRaises(ValueError):evidence.observe_evidence_dual_issuer_only(s=None,binding=None,scratch=None,runtime=None,context=None,prepared=None,native=None)
            inventory.assert_not_called();self.assertEqual(diag.call_args.args[0],"read_dual_current")
        with patch.object(a,"gate",side_effect=ValueError("mock gate HOLD")),patch.object(a,"_diagnostic_native_failure") as diag:
            with self.assertRaises(ValueError):a._observe_issuer_public(token=None,work_dev=None,work_ino=None,policy_sha=None,approval_sha=None,key_policy_sha=None,reviewer_ui_ca_sha=None,reviewer_ui_cert_sha=None)
            self.assertEqual(diag.call_args.args[0],"read_native_scope")

    def test_separate_route_closed_order_no_signer_or_reviewer_path(self):
        for fn,args in ((evidence.gate,()),(evidence.prepare_evidence_images_before_clock,()),(evidence.retire_evidence_images,(None,)),
                        (evidence.observe_fresh_issuer_only_independently,(None,None,None))):
            with self.assertRaises(Exception):fn(*args)
        code=inspect.getsource(evidence.run_fresh_issuer_only)
        self.assertLess(code.index("adapter._fresh_native"),code.index("publish_evidence_native_public_locator("))
        self.assertLess(code.index("publish_evidence_native_public_locator("),code.index("advance_fresh_evidence_issuer(controller,"))
        self.assertLess(code.index("advance_fresh_evidence_issuer(controller,"),code.index('check("actual_phase2_evidence_independent_fresh_native_issuer_db_jwks"'))
        self.assertLess(code.index("retire_fresh_evidence_child(controller)"),code.index("verify_fresh_evidence_child_absent(s.work)"))
        self.assertLess(code.index("verify_fresh_evidence_child_absent(s.work)"),code.index("retire_evidence_images(prepared)"))
        self.assertLess(code.index("retire_evidence_images(prepared)"),code.index("native.clear()"))
        self.assertLess(code.index("observe_after_issuer_only_cleanup("),code.index('check("actual_phase2_evidence_fresh_native_cleanup_original_current"'))
        for forbidden in ("_independent_instruction(","_independent_scope(","_reserve_stopped_reviewer(","_start_exact_reserved(","_launch_browser(","_observed_mfa("):
            self.assertNotIn(forbidden,code)
        self.assertIn("verify_evidence_retired_current",inspect.getsource(evidence._current))
        self.assertIn("dual.ISSUER_ONLY",inspect.getsource(evidence.observe_after_issuer_only_cleanup))
        self.assertNotIn("dual.LIVE",inspect.getsource(evidence.observe_after_issuer_only_cleanup))
        child=inspect.getsource(evidence.observe_fresh_issuer_only_independently)
        self.assertIn("adapter.observe_independent_issuer",child);self.assertEqual(child.count("release.verify_child_current_again("),2)
        self.assertIn("old_live.resources",child);self.assertIn("old_live.old_secret_material_equality_proved is False",child)
if __name__=="__main__":unittest.main(verbosity=2)
