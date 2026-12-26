"""Dormant final process/intent profile tests; no actual FD or process."""
import unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as m
class Cases(unittest.TestCase):
    def test_explicit_args_exact(self):
        for role,fds in (("parent",(3,4)),("child",(3,4,5))):
            raw=b"\\0".join(m.expected_argv(role,fds))+b"\\0"
            self.assertEqual(m.exact_args(raw,role),fds)
            with self.assertRaises(ValueError):m.exact_args(raw,"child" if role=="parent" else "parent")
            with self.assertRaises(ValueError):m.exact_args(raw.replace(b"--final-intent-fd",b"--intent-fd"),role)
        with self.assertRaises(ValueError):m.expected_argv("child",(3,3,5))
    def test_recipe_no_missing_duplicate_or_self(self):
        pins=tuple((p,"a"*40) for p in sorted(m.RECIPE_SOURCES))
        self.assertEqual(len(m.recipe_commitment(pins)),64)
        for bad in (pins[:-1],pins[:-1]+(pins[0],),tuple(reversed(pins))):
            with self.assertRaises(ValueError):m.recipe_commitment(bad)
    def test_gate_before_any_actual_read(self):
        with patch.object(m,"_proc") as proc,patch.object(m,"_read_fd") as read:
            with self.assertRaises(ValueError):m.observe_final_intent(5,3,4)
            with self.assertRaises(ValueError):m.observe_final_child_origin(5,3,4)
            proc.assert_not_called();read.assert_not_called()
if __name__=="__main__":unittest.main()
