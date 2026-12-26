"""Dormant final process/intent profile tests; no actual FD or process."""
import unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as m
class Cases(unittest.TestCase):
    def test_explicit_args_exact(self):
        for role,fds in (("parent",(3,4)),("child",(3,4,5,6,7,8))):
            raw=b"\0".join(m.expected_argv(role,fds))+b"\0"
            self.assertEqual(m.exact_args(raw,role),fds)
            with self.assertRaises(ValueError):m.exact_args(raw,"child" if role=="parent" else "parent")
            with self.assertRaises(ValueError):m.exact_args(raw.replace(b"--final-intent-fd",b"--intent-fd"),role)
        with self.assertRaises(ValueError):m.expected_argv("child",(3,3,5,6,7,8))
    def test_recipe_no_missing_duplicate_or_self(self):
        self.assertIn('tests/deploy/current115_product_test_post_start_a01_final_observer_profile.py',m.RECIPE_SOURCES)
        pins=tuple((p,"a"*40) for p in sorted(m.RECIPE_SOURCES))
        self.assertEqual(len(m.recipe_commitment(pins)),64)
        for bad in (pins[:-1],pins[:-1]+(pins[0],),tuple(reversed(pins))):
            with self.assertRaises(ValueError):m.recipe_commitment(bad)
    def test_new_resident_and_direct_material_sources_pinned(self):
        for path in ("tests/deploy/current115_product_test_post_start_a01_final_outer.py","tests/deploy/current115_product_test_post_start_a01_fresh_customer_browser_host.py","tests/deploy/current115_product_test_post_start_a01_fresh_auth_role_transition.py","tests/deploy/current115_product_test_phase1_handoff.py","tests/deploy/current115_product_test_continued_runtime_profile.py","tests/deploy/current115_product_test_phase2_native_identity_only_run.py","tests/deploy/current115_product_test_post_start_a01_source_import.py","internal/runtime/a01_source_plan.py","internal/runtime/a01_public_evidence.py"):
            self.assertIn(path,m.RECIPE_SOURCES)
    def test_real_kernel_null_and_known_git_sha(self):
        raw=bytes([0]).join(m.expected_argv("child",(3,4,5,6,7,8)))+bytes([0])
        self.assertEqual(m.exact_args(raw,"child"),(3,4,5,6,7,8))
        with self.assertRaises(ValueError):m.exact_args(raw.replace(bytes([0]),b"\\0"),"child")
        self.assertEqual(m.git_blob_sha(b""),"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")
        self.assertEqual(m.git_blob_sha(b"hello"+bytes([10])),"ce013625030ba8dba906f756967f9e9ca394464a")
    def test_manifest_external_exact_self_included(self):
        pins=tuple((p,"a"*40) for p in sorted(m.RECIPE_SOURCES))
        raw=m.canonical([list(x) for x in pins])
        self.assertEqual(m.parse_source_manifest(raw),(pins,m.recipe_commitment(pins)))
        with self.assertRaises(ValueError):m.parse_source_manifest(raw+bytes([10]))
    def test_gate_before_any_actual_read(self):
        with patch.object(m,"_proc") as proc,patch.object(m,"_read_fd") as read:
            with self.assertRaises(ValueError):m.observe_final_intent(5,3,4)
            with self.assertRaises(ValueError):m.observe_final_child_origin(5,3,4)
            proc.assert_not_called();read.assert_not_called()
if __name__=="__main__":unittest.main()
