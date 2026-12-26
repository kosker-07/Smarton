"""Focused dormant parent-only strict40 seam checks. No child or Docker."""
import ast,inspect,unittest
from tests.deploy import current115_product_test_continued_supervisor as supervisor
from tests.deploy import current115_product_test_continued_signer_setup as setup
from tests.deploy import current115_product_test_continued_fixture_launcher as launcher
from tests.deploy import current115_product_test_phase2_identity_preliminary_handoff as handoff
from tests.deploy import current115_product_test_phase2_preliminary_parent as parent
from tests.deploy import current115_product_test_phase2_preliminary_installer as installer

class Cases(unittest.TestCase):
    def test_distinct_default_closed_parent(self):
        parent.require_parent_mode(False)
        self.assertEqual(parent.REVIEWED_PRELIMINARY_PARENT_PINS,())
        src=inspect.getsource(parent.gate)
        self.assertIn("require_evidence_mode(False)",src)
        self.assertIn("need(False)",src)
        with self.assertRaises(ValueError):parent.require_parent_mode(True)
    def test_exact_static_parent_profile_and_manifest_are_not_authority(self):
        env=dict(parent._REQUIRED_HOST_ENV)
        pins=tuple((p,"a"*40) for p in sorted(parent.REQUIRED_PRELIMINARY_PARENT_SOURCES))
        self.assertIs(parent.validate_parent_profile_inputs(env,0,0,pins),True)
        for name in env:
            bad=dict(env);del bad[name]
            with self.subTest(name=name),self.assertRaises(ValueError):parent.validate_parent_profile_inputs(bad,0,0,pins)
        for bad in (env|{parent._FORBIDDEN_EVIDENCE_ENV:""},env|{"GITHUB_REPOSITORY":"wrong/repo"}):
            with self.assertRaises(ValueError):parent.validate_parent_profile_inputs(bad,0,0,pins)
        for ids in ((65534,0),(0,65534),(False,0)):
            with self.assertRaises(ValueError):parent.validate_parent_profile_inputs(env,*ids,pins)
        for wrong in ((),pins[:-1],pins[:-1]+(pins[0],),pins[:-1]+(("tests/deploy/current115_product_test_phase2_preliminary_parent.py","a"*40),),pins[:-1]+((pins[-1][0],"not a hash"),)):
            with self.assertRaises(ValueError):parent.validate_parent_profile_inputs(env,0,0,wrong)
        # Even valid metadata alone can neither authorize nor open actual gate.
        src=inspect.getsource(parent.gate)
        self.assertIn("need(False)",src)
        self.assertIn("require_evidence_mode(False)",src)

    def test_exact_compiler_parent_cleanup_and_marker(self):
        _,old=supervisor.compile_continued_sources()
        _,strict37=supervisor.compile_continued_sources(evidence_only=True)
        _,preliminary=supervisor.compile_continued_sources(identity_preliminary=True)
        for s in (old,strict37,preliminary):ast.parse(s)
        self.assertNotIn("register_preliminary_work",old)
        self.assertNotIn("register_preliminary_work",strict37)
        self.assertIn("self.work=mkdir(root/self.prefix);register_preliminary_work(self.work);",preliminary)
        self.assertIn('check("actual_phase2_identity_images_prestaged_before_old_clock",True)',preliminary)
        self.assertLess(preliminary.index("retire_preliminary_child(self.preliminary_controller)"),preliminary.index("verify_preliminary_child_absent(self.work)"))
        self.assertLess(preliminary.index("verify_preliminary_child_absent(self.work)"),preliminary.index("order=[x for k in"))
    def test_fixed_installer_compile(self):
        text=installer.compile_preliminary_installer();ast.parse(text)
        self.assertIn("with _owned_preliminary_installer_directory(project) as lifetime",text)
        self.assertLess(text.index("verify_preliminary_installer_absent(root)"),text.index('dc("--profile","prospective115-peer-review","--profile","prospective115-operator-review","down"'))
        self.assertNotIn("verify_fresh_evidence_installer_absent",text)
    def test_parent_and_setup_fixed_child_hooks(self):
        src=inspect.getsource(setup.independently_authorize_fresh_continuation)
        self.assertLess(src.index("start_preliminary_child("),src.index("complete=True;return result"))
        self.assertIn("retire_preliminary_child(controller)",src)
        src=inspect.getsource(supervisor._continue_fresh)
        self.assertIn("advance_preliminary_started(s.preliminary_controller",src)
        self.assertIn("advance_preliminary_retired(s.preliminary_controller",src)
        src=inspect.getsource(handoff.run_preliminary_identity_only)
        self.assertLess(src.index("parent_gate()"),src.index("run_identity_only(s="))
        self.assertLess(src.index("run_identity_only(s="),src.index("verify_preliminary_child_absent(s.work)"))
        self.assertIn("actual_phase2_identity_only_original_runtime_current_after_cleanup",src)
    def test_launcher_preserves_on_unknown_preliminary(self):
        src=inspect.getsource(launcher._launch_once)
        self.assertIn("elif identity_preliminary:",src)
        self.assertIn("supervisor_attempted=True",src)
        self.assertIn("_evidence_supervisor_cleanup_known(supervisor_attempted,process,result)",src)
        self.assertIn("_retire_preliminary_instruction_directory",src)
        self.assertIn("PRELIMINARY_IDENTITY_CUSTODY",src)
