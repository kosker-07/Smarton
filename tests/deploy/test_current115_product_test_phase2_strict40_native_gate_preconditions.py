"""Dormant native strict40 origin preconditions; no process or resource I/O."""
import inspect,unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_phase2_preliminary_observer as controller
from tests.deploy import current115_product_test_phase2_strict40_native_resources as resources
from tests.deploy import current115_product_test_phase2_strict40_native_startup as startup
from tests.deploy import current115_product_test_phase2_strict40_reviewer_startup as reviewer
from tests.deploy import current115_product_test_phase2_native_identity_only_run as wrapper
from tests.deploy import current115_product_test_phase2_strict40_native_observation as observation

class Cases(unittest.TestCase):
    def test_parent_projections_require_exact_parent_profile_and_still_hold(self):
        for module in (resources,startup,reviewer):
            with self.subTest(module=module.__name__),patch.object(controller,"_profile_preconditions") as check:
                with self.assertRaises(Exception):module.gate()
                check.assert_called_once_with(roles=("parent",))
        with patch.object(controller,"_profile_preconditions") as check:
            with self.assertRaises(Exception):wrapper.gate(intent_fds=(7,8))
            check.assert_called_once_with(roles=("parent",),intent_fds=(7,8))
        self.assertIn("gate(intent_fds=(intent_fd,intent_pin_fd))",inspect.getsource(wrapper.run_identity_only))
        for pins in (resources.REVIEWED_STRICT40_NATIVE_RESOURCE_PINS,startup.REVIEWED_STRICT40_NATIVE_STARTUP_PINS,
            reviewer.REVIEWED_STRICT40_REVIEWER_STARTUP_PINS,wrapper.REVIEWED_IDENTITY_ONLY_RUN_PINS,observation.REVIEWED_STRICT40_OBSERVATION_PINS):
            self.assertFalse(pins)
    def test_parent_observation_and_child_stage_origin_still_hold(self):
        with patch.object(controller,"_profile_preconditions") as check:
            with self.assertRaises(Exception):observation.gate()
            check.assert_called_once_with(roles=("parent","child"))
        with patch.object(controller,"_profile_preconditions") as check:
            with self.assertRaises(Exception):observation._parent_gate()
            check.assert_called_once_with(roles=("parent",))
        for fn,stages in ((observation.observe_independent_issuer,(3,4)),(observation.observe_independent_stopped_reviewer,(4,))):
            with patch.object(controller,"_profile_preconditions") as check,patch.object(controller,"require_preliminary_child_origin") as origin:
                with self.assertRaises(Exception):fn(7,None)
                check.assert_called_once_with(roles=("child",));origin.assert_called_once_with(stages=stages,work_fd=7)
        for fn in (observation.publish_native_public_locator,observation.observe_dual_issuer_only,observation.observe_dual_stopped_reviewer,
                   observation.observe_dual_live_transport,observation.observe_after_identity_cleanup):
            self.assertIn("_parent_gate()",inspect.getsource(fn))
        with patch.object(controller,"_profile_preconditions") as check:
            with self.assertRaises(Exception):observation.observe_independent_live_reviewer_transport(7,None)
            check.assert_not_called()
        self.assertIn("need(live is False)",inspect.getsource(observation._observe_reviewer))
        self.assertIn("need(sealed is False)",inspect.getsource(observation._public_custody))
if __name__=="__main__":unittest.main(verbosity=2)
