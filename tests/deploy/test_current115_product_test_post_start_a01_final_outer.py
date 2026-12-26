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
        self.assertEqual(m.fixed_stage_frame(6),(b"FINAL_RETIRE_CHILD\n",b"FINAL_CHILD_RETIRE_READY\n"))
        self.assertEqual(len(set(m.STAGES)),7)
        for invalid in (-1,7,True,"0"):
            with self.assertRaises(Exception):m.fixed_stage_frame(invalid)
    def test_prelogin_complete_is_not_final_and_close_checks_all(self):
        st=object.__new__(m.FinalStageController);st._index=5;st._failed=False;st._retired=False
        self.assertTrue(st.prelogin_complete);self.assertFalse(st.complete)
        st._index=7;self.assertFalse(st.complete)
        st._retired=True;self.assertTrue(st.complete)
        st._failed=True;self.assertFalse(st.prelogin_complete)
        st._failed=False;st._index=4;self.assertFalse(st.prelogin_complete)
        endpoints=[m.OwnedEndpoint(10,1,11,os.O_RDONLY),m.OwnedEndpoint(12,1,13,os.O_RDONLY)]
        with patch.object(m,"_close_exact",side_effect=[ValueError("drift"),None]) as close:
            with self.assertRaises(ValueError):m._close_all(endpoints)
            self.assertEqual(close.call_count,2)
    def test_last_ack_requires_exact_eof_zero_exit_and_no_timeout(self):
        when,ack=m.fixed_stage_frame(6)
        for kind in ("positive","extra","nonzero","not_eof","timeout"):
            with self.subTest(kind=kind):
                st=object.__new__(m.FinalStageController);st._index=6;st._failed=False;st._retired=False;st._until=100
                st._child=Mock();st._child.pid=321;st._child.wait.return_value=7 if kind=="nonzero" else 0;st._child.poll.return_value=st._child.wait.return_value
                st._command=m.OwnedEndpoint(10,1,11,os.O_WRONLY);st._response=m.OwnedEndpoint(12,1,13,os.O_RDONLY);st._identity=(123,(3,4,5,6,7,8))
                with patch.object(m,"gate"),patch.object(m,"_control_origin",return_value=st._identity),patch.object(m.time,"time",return_value=90),patch.object(m.os,"write",return_value=len(when)),patch.object(m.select,"poll") as poll,patch.object(m.os,"read") as read,patch.object(m.Path,"exists",return_value=False):
                    poll.return_value.poll.side_effect=[[] if kind=="timeout" else [(12,m.select.POLLIN|m.select.POLLHUP)],[(12,m.select.POLLHUP)]]
                    read.side_effect=[ack+b"x" if kind=="extra" else ack,b"x" if kind=="not_eof" else b""]
                    if kind=="positive":
                        st.advance();self.assertTrue(st.complete);self.assertEqual(st._index,7)
                    else:
                        with self.assertRaises(Exception):st.advance()
                        self.assertTrue(st._failed);self.assertFalse(st.complete)
                        with self.assertRaises(Exception):st.advance()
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
