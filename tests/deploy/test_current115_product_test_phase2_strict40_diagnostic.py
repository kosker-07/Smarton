"""Strict40 bounded controller diagnostics, no actual child or IPC."""
import json,unittest
from unittest.mock import patch,Mock
from tests.deploy import current115_product_test_phase2_preliminary_observer as m

class Strict40DiagnosticTest(unittest.TestCase):
    def test_fixed_child_nonzero_codes(self):
        codes=set()
        for stage in m._CHILD_STAGES:
            for category in m._CATEGORIES:
                code=m._child_exit(stage,category)
                self.assertTrue(0<code<256);self.assertEqual(m._decode_child_exit(code),(stage,category));codes.add(code)
        self.assertEqual(len(codes),len(m._CHILD_STAGES)*len(m._CATEGORIES))
        for code in (0,78,-9,None,255):self.assertIsNone(m._decode_child_exit(code))
    def test_parent_diagnostic_no_exception_payload(self):
        budget=m.common.ObserverBudget(120000000,21000000000)
        with patch.object(m.common,"_clock",return_value=(100000000,1000000000)),patch("builtins.print") as out:
            m._report_parent_hold("started_ack",budget,0,ValueError("never export secret"))
        value=json.loads(out.call_args.args[0])
        self.assertEqual(value,dict(preliminary_parent_hold=True,stage="started_ack",category="value_error",elapsed_ms=1000,outer_remaining_ms=20000))
    def test_unknown_child_code_no_report(self):
        proc=Mock();proc.poll.return_value=78
        with patch("builtins.print") as out:
            m._report_child_hold(proc);out.assert_not_called()
        proc.poll.return_value=m._child_exit("retired_read","value_error")
        with patch("builtins.print") as out:m._report_child_hold(proc)
        self.assertEqual(json.loads(out.call_args.args[0]),dict(preliminary_child_hold=True,stage="retired_read",category="value_error"))

    def test_diagnostic_clock_failure_does_not_block_operation(self):
        with patch.object(m.time,"monotonic_ns",side_effect=OSError("mock clock unavailable")):
            with m._diagnostic_boundary("started_send",None):value=True
            self.assertTrue(value)
            with self.assertRaisesRegex(ValueError,"original failure"):
                with m._diagnostic_boundary("started_send",None):raise ValueError("original failure")

if __name__=="__main__":unittest.main()
