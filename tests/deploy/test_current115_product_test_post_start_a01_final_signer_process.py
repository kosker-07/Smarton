"""Fixed final signer source-only profile and fail-closed tests."""
import unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_final_signer_process as m
class Cases(unittest.TestCase):
    def test_signer_exact_argv_real_nul_no_scope_arguments(self):
        fds=(3,4,5,6);raw=bytes([0]).join(m.expected_argv(fds))+bytes([0])
        self.assertEqual(m.exact_args(raw),fds)
        for bad in (raw.replace(bytes([0]),b"\\0"),raw.replace(b"--work-fd",b"--scope-fd"),raw+ b"unexpected"+bytes([0])):
            with self.assertRaises(ValueError):m.exact_args(bad)
        with self.assertRaises(ValueError):m.expected_argv((3,3,5,6))
    def test_positive_protocol_frames_not_scope(self):
        self.assertEqual((m.PUBLISHED,m.RETIRE,m.RETIRE_READY,m.EXIT_ACK),(b"FINAL_SIGNER_METADATA_PUBLICATION_COMPLETE"+bytes([10]),b"FINAL_SIGNER_RETIRE_ONLY"+bytes([10]),b"FINAL_SIGNER_RETIRE_READY"+bytes([10]),b"FINAL_SIGNER_EXIT_ACK"+bytes([10])))
        self.assertEqual(len(set((m.PUBLISHED,m.RETIRE,m.RETIRE_READY,m.EXIT_ACK))),4)
        self.assertEqual(m._fixed_env()[m.ENV],"yes")
        self.assertNotIn("OPENAI_API_KEY",m._fixed_env())
    def test_holds_before_actual_spawn_pipe_key_or_reap(self):
        with patch.object(m.subprocess,"Popen") as spawn,patch.object(m.os,"pipe2") as pipe,patch.object(m.custody,"issue_final_decision") as issue,patch.object(m.profile,"observe_final_child_origin") as origin:
            with self.assertRaises(ValueError):m.launch_and_reap_final_signer(5,3,4)
            with self.assertRaises(ValueError):m._signer_main()
            with self.assertRaises(ValueError):m.observe_exact_reaped_final_work(5)
            spawn.assert_not_called();pipe.assert_not_called();issue.assert_not_called();origin.assert_not_called()
if __name__=="__main__":unittest.main()
