"""Finite host-guard diagnostic only; no DB, role, network or authority."""
import subprocess,unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_continued_host as h
from tests.deploy.current115_product_test_continued_session_witness import WITNESS_PREFIX,canonical
class Cases(unittest.TestCase):
    def tearDown(self):h.reset_owner_host_diagnostic()
    def test_first_actual_failure_no_raw_or_cleanup_overwrite(self):
        h.reset_owner_host_diagnostic()
        @h._owner_host_observe("customer_witness","customer_scope")
        def customer():
            h._owner_host_mark("customer_parse");raise ValueError("private customer sentinel")
        @h._owner_host_observe("peer_identity","peer_scope")
        def retire():
            h._owner_host_mark("peer_rollback");raise OSError("private cleanup sentinel")
        with self.assertRaises(ValueError):customer()
        with self.assertRaises(OSError):retire()
        self.assertEqual(h.consume_owner_host_diagnostic(),{"operation":"customer_witness","stage":"customer_parse","category":"value_error"})
        self.assertIsNone(h.consume_owner_host_diagnostic())
        for v in (None,{"operation":"customer_witness","stage":"peer_scope","category":"value_error"},{"operation":"customer_witness","stage":"customer_parse","category":"raw"},{"operation":"customer_witness","stage":"customer_parse","category":"value_error","secret":"no"}):
            self.assertFalse(h.validate_owner_host_diagnostic(v))
    def test_exact_owned_witness_one_shot_command_and_child_category(self):
        h.reset_owner_host_diagnostic()
        cid="a"*64;pins=tuple("b"*64 for _ in range(7))
        call=("docker","exec","-u","65534:65534",cid,"/usr/bin/python3","-I","/deployment/current115-product-test-continued-session-witness.py",*pins)
        runner=h._owner_host_observe("customer_witness","customer_exec")(h._customer_witness_exec)
        with patch.object(h.subprocess,"run",return_value=subprocess.CompletedProcess(call,0,b"fixed-test-witness",b"")) as run:
            self.assertEqual(runner(cid,pins),b"fixed-test-witness");run.assert_called_once_with(call,input=None,capture_output=True,timeout=10)
        self.assertIsNone(h.consume_owner_host_diagnostic())
        ctx=dict(type_context=True,tenant_match=True,subject_match=True,mfa_true=True,can_submit_true=False,before_expiry=True)
        raw=WITNESS_PREFIX+canonical(dict(stage="context_exact",category="guard_hold",context=ctx))
        with patch.object(h.subprocess,"run",return_value=subprocess.CompletedProcess(call,78,b"",raw)) as run:
            with self.assertRaises(ValueError):runner(cid,pins)
            run.assert_called_once_with(call,input=None,capture_output=True,timeout=10)
        self.assertEqual(h.consume_owner_host_diagnostic(),{"operation":"customer_witness","stage":"customer_exec_can_submit_false","category":"value_error"})
        with patch.object(h.subprocess,"run",return_value=subprocess.CompletedProcess(call,78,b"",b"raw sentinel")):
            with self.assertRaises(ValueError):runner(cid,pins)
        self.assertEqual(h.consume_owner_host_diagnostic(),{"operation":"customer_witness","stage":"customer_exec","category":"value_error"})
        with patch.object(h.subprocess,"run",return_value=subprocess.CompletedProcess(call,0,b"x"*2049,b"")):
            with self.assertRaises(ValueError):runner(cid,pins)
        self.assertEqual(h.consume_owner_host_diagnostic()["stage"],"customer_exec")
if __name__=="__main__":unittest.main(verbosity=2)
