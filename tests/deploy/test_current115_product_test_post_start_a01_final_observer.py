"""Final observer hard HOLD before any actual live or browser observation."""
import unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_final_observer as m
class Cases(unittest.TestCase):
    def test_real_browser_event_newline(self):
        from tests.deploy.current115_product_test_reviewer_initial_browser_child import EVENT
        sha="a"*64
        self.assertEqual(m.browser_event_sha(sha),m.digest(EVENT+sha.encode("ascii")+bytes([10])))
        self.assertNotEqual(m.browser_event_sha(sha),m.digest(EVENT+sha.encode("ascii")+b"\\n"))
        self.assertEqual(m._exact_event(EVENT+sha.encode("ascii")+bytes([10]),sha),m.browser_event_sha(sha))
        for bad in (EVENT+sha.encode("ascii"),EVENT+sha.encode("ascii")+bytes([10,10]),EVENT+b"b"*64+bytes([10])):
            with self.assertRaises(ValueError):m._exact_event(bad,sha)
    def test_fixed_launcher_holds_before_spawn(self):
        from tests.deploy import current115_product_test_post_start_a01_final_entry as entry
        with patch.object(entry.subprocess,"Popen") as spawn:
            with self.assertRaises(ValueError):entry._launch_fixed_browser(native_token=None,plan_sha=None,uid=None,gid=None,event_read_fd=None,event_write_fd=None)
            spawn.assert_not_called()
    def test_new_leaves_hold_before_actual_io(self):
        with patch.object(m.os,"fstat") as fst,patch.object(m.os,"read") as rd:
            with self.assertRaises(ValueError):m._actual_browser_pipe(None,None,None)
            with self.assertRaises(ValueError):m._observe_or_read_final_browser_event(None,None,None,1)
            with self.assertRaises(ValueError):m._observe_expanded_original_current(None,None)
            with self.assertRaises(ValueError):m._pipe_writer_inventory(None)
            with self.assertRaises(ValueError):m._observe_installed_auth_only(None,None,None,None,None)
            with self.assertRaises(ValueError):m._observe_exact_expanded_native_peer(None,None,None,None)
            with self.assertRaises(ValueError):m._retained_live_context(None)
            fst.assert_not_called();rd.assert_not_called()
    def test_no_reads_before_final_gate(self):
        with patch.object(m.profile,"observe_final_intent") as intent,patch.object(m,"_observe_transport_and_current") as transport,patch.object(m,"_read_public_locator") as locator:
            with self.assertRaises(ValueError):m.observe_final_reviewer_session(5,3,4)
            intent.assert_not_called();transport.assert_not_called();locator.assert_not_called()
if __name__=="__main__":unittest.main()
