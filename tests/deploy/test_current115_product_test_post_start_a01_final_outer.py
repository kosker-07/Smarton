"""Pure exact inherited descriptor shape and hard-HOLD tests."""
import os,unittest
from unittest.mock import Mock,patch
from tests.deploy import current115_product_test_post_start_a01_final_outer as m
class Case(unittest.TestCase):
    def test_exact_distinct_endpoints(self):
        r=m.OwnedEndpoint(10,1,11,os.O_RDONLY);c=m.OwnedEndpoint(12,1,13,os.O_RDONLY);a=m.OwnedEndpoint(14,1,15,os.O_WRONLY)
        self.assertEqual(m.child_descriptor_tuple(3,4,5,r,c,a),(3,4,5,10,12,14))
        for args in ((3,4,5,r,r,a),(3,4,5,r,c,m.OwnedEndpoint(14,1,15,os.O_RDONLY)),(3,4,10,r,c,a),(3,4,5,r,c,m.OwnedEndpoint(14,1,11,os.O_WRONLY))):
            with self.assertRaises(Exception):m.child_descriptor_tuple(*args)
    def test_fixed_stage_order_and_no_outcome_input(self):
        self.assertEqual(m.fixed_stage_frame(0),(b"FINAL_OBSERVE_OLD_PUBLIC\n",b"FINAL_OLD_PUBLIC_CAPTURED\n"))
        self.assertEqual(m.fixed_stage_frame(4),(b"FINAL_OBSERVE_HOST_PRELOGIN\n",b"FINAL_HOST_PRELOGIN_CAPTURED\n"))
        self.assertEqual(len(set(m.STAGES)),5)
        for invalid in (-1,5,True,"0"):
            with self.assertRaises(Exception):m.fixed_stage_frame(invalid)
    def test_prelogin_complete_is_not_final_and_close_checks_all(self):
        st=object.__new__(m.FinalStageController);st._index=5;st._failed=False
        self.assertTrue(st.prelogin_complete)
        st._failed=True;self.assertFalse(st.prelogin_complete)
        st._failed=False;st._index=4;self.assertFalse(st.prelogin_complete)
        endpoints=[m.OwnedEndpoint(10,1,11,os.O_RDONLY),m.OwnedEndpoint(12,1,13,os.O_RDONLY)]
        with patch.object(m,"_close_exact",side_effect=[ValueError("drift"),None]) as close:
            with self.assertRaises(ValueError):m._close_all(endpoints)
            self.assertEqual(close.call_count,2)
    def test_no_actual_io_before_gate(self):
        trap=Mock()
        with patch.object(m.os,"pipe2") as pipe,patch.object(m.subprocess,"Popen") as spawn:
            with self.assertRaises(Exception):
                with m.resident_final_process(intent_fd=trap,intent_pin_fd=trap,work_fd=trap):pass
            pipe.assert_not_called();spawn.assert_not_called();self.assertFalse(trap.mock_calls)
    def test_close_does_not_close_reused_fd(self):
        e=m.OwnedEndpoint(10,1,11,os.O_RDONLY);other=m.OwnedEndpoint(10,1,12,os.O_RDONLY)
        with patch.object(m,"_endpoint",return_value=other),patch.object(m.os,"close") as close:
            with self.assertRaises(Exception):m._close_exact(e)
            close.assert_not_called()
if __name__=="__main__":unittest.main()
