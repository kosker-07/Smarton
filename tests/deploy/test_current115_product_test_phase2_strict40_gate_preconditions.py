"""Dormant exact strict40 gate preconditions: mock kernel/profile only."""
import os,unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_phase2_preliminary_observer as m
from tests.deploy import current115_product_test_phase2_preliminary_parent as parent
from tests.deploy import current115_product_test_phase2_preliminary_child_observers as obs
from tests.deploy import current115_product_test_phase2_preliminary_child_custody as custody
from tests.deploy import current115_product_test_post_start_a01_identity_provenance as provenance
from tests.deploy import current115_product_test_post_start_a01_identity_custody_lock as lock

class Strict40GatePreconditionsTest(unittest.TestCase):
    def test_static_gate_precedes_kernel_profile(self):
        with patch.object(parent,"gate",side_effect=ValueError("mock static HOLD")),patch.object(m,"_self_profile") as profile:
            with self.assertRaises(ValueError):m.gate()
            profile.assert_not_called()
    def test_role_and_external_pair_exact(self):
        with patch.object(parent,"gate"),patch.object(m,"_self_profile",return_value=("child",(3,4,5,6,7),os.getpid(),9)):
            self.assertEqual(m._profile_preconditions(roles=("child",),intent_fds=(3,4))[0],"child")
            for roles,pair in ((("parent",),(3,4)),(("child",),(4,3)),(("child",),(3,5))):
                with self.assertRaises(ValueError):m._profile_preconditions(roles=roles,intent_fds=pair)
            with self.assertRaises(ValueError):m.gate()
    def test_child_and_parent_only_gates_still_hold(self):
        for module,roles in ((obs,("child",)),(custody,("child",)),(lock,("parent",))):
            with patch.object(m,"_profile_preconditions") as profile:
                with self.assertRaises(ValueError):module.gate()
                profile.assert_called_once_with(roles=roles)
    def test_provenance_recipe_precedes_final_hold(self):
        with patch.object(m,"_profile_preconditions") as profile,patch.object(provenance,"_reviewed_recipe_manifest") as recipe:
            with self.assertRaises(ValueError):provenance.observation_gate()
            profile.assert_called_once_with(roles=("parent","child"));recipe.assert_called_once_with()
    def test_wrong_intent_pair_no_protected_read(self):
        with patch.object(provenance,"observation_gate"),patch.object(m,"_profile_preconditions",side_effect=ValueError("mock wrong external FD pair")),patch.object(provenance,"_read_fd") as read:
            with self.assertRaises(ValueError):provenance.read_reviewed_intent_fds(3,8)
            read.assert_not_called()

if __name__=="__main__":unittest.main()
