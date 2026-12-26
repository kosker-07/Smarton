"""Final customer observer source-only proof; no actual host/browser/DB."""
import unittest
from dataclasses import replace
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_final_customer_observer as m
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import FreshCustomerWitness
class Cases(unittest.TestCase):
    def test_db_expiry_actual_invariant_not_requested_ttl(self):
        witness=FreshCustomerWitness("a"*64,"b"*64,"c"*64,"d"*64,130)
        first=m.db.ObservedFreshCustomerSession(witness,100000000,900000000,110000000)
        second=replace(first,actual_db_observed_us=120000000)
        self.assertTrue(m._same_db_observation(first,second))
        for bad in (replace(second,actual_db_issued_us=99999999),replace(second,actual_db_expires_us=901000000),replace(second,actual_db_observed_us=130000000),replace(second,execution_authorized=True),replace(second,witness=replace(witness,expires_at=131))):
            with self.assertRaises(ValueError):m._same_db_observation(first,bad)
    def test_ack_exact_binding_phase_scope_and_real_lf(self):
        self.assertEqual(m.prelogin_ack_frame("a"*64,"b"*64,"c"*64),m.PRELOGIN_ACK+b"a"*64+b" "+b"b"*64+b" "+b"c"*64+bytes([10]))
        with self.assertRaises(ValueError):m.prelogin_ack_frame("a"*64,"b"*64,"c"*63)
    def test_exact_mount_inode_stat_uses_real_linefeed(self):
        import stat
        row=(7,19,65534,65534,stat.S_IFDIR|0o700,1)
        self.assertEqual(m._mounted_stat_line(row,0o700),b"7:19:65534:65534:700"+bytes([10]))
        with self.assertRaises(ValueError):m._mounted_stat_line(row,0o400)
    def test_hold_before_any_actual_browser_file_database_or_launch(self):
        from tests.deploy import current115_product_test_post_start_a01_final_entry as entry
        with patch.object(m.os,"open") as op,patch.object(m.os,"read") as rd,patch.object(m.db,"observe_fresh_customer_session") as pg,patch.object(entry.subprocess,"Popen") as spawn:
            for fn,args in ((m.observe_final_customer_session,(5,3,4)),(m._read_fixed,(5,"callback.json",65534,65534,0o400,8192)),(m._read_callback,(None,None)),(m._capture_prelogin_clock,(None,None,None,None,None)),(m.publish_prelogin_ack,(5,3,4)),(m._state_mount_peer,(None,None,None)),(m._require_prelogin,(None,None,None)),(m._locator,(None,)),(m._actual_customer_browser,(None,None,None)),(m._actual_pipe,(None,None,None)),(m._read_event,(None,None,None,1))):
                with self.assertRaises(ValueError):fn(*args)
            with self.assertRaises(ValueError):entry._launch_fixed_customer_browser(native_token=None,plan_sha=None,uid=None,gid=None,event_read_fd=None,event_write_fd=None)
            op.assert_not_called();rd.assert_not_called();pg.assert_not_called();spawn.assert_not_called()
if __name__=="__main__":unittest.main()
