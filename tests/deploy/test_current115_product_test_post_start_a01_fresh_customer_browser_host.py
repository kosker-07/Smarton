"""Pure fixed lifecycle metadata; no actual fixture process."""
import json,unittest,inspect
from unittest.mock import Mock,patch
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_browser_host as m
class Case(unittest.TestCase):
    def test_exact_locator_hash_only(self):
        kw=dict(binding_sha="a"*64,phase1_commitment="b"*64,native_token="1"*12,scope_sha="c"*64,policy_sha="d"*64,plan_sha="e"*64,pid=101,startticks=102,uid=103,gid=104,plan_dev=105,plan_ino=106,dir_dev=107,dir_ino=108)
        raw=m.locator_bytes(**kw);v=json.loads(raw)
        self.assertEqual(set(v),m.witness.FIELDS);self.assertEqual(v["browser_pid"],101)
        for k in ("session","password","otp","challenge","cookie"):
            self.assertNotIn(k,raw.decode())
        for edit in (dict(uid=0),dict(gid=65534),dict(native_token="../bad"),dict(plan_sha="bad")):
            with self.assertRaises(Exception):m.locator_bytes(**(kw|edit))
    def test_prelogin_ack_required_before_plan_or_spawn(self):
        src=inspect.getsource(m.launch_customer_only)
        self.assertLess(src.index("_customer_event_origin("),src.index("_wait_prelogin_ack("))
        self.assertLess(src.index("_wait_prelogin_ack("),src.index("plan_bytes("))
        self.assertNotIn("os.pipe2(",src)
        self.assertIn("writer_pid=proc.pid",src)
        self.assertLess(src.index("_wait_prelogin_ack("),src.index("os.mkdir("))
        self.assertLess(src.index("_wait_prelogin_ack("),src.index("subprocess.Popen("))
        self.assertEqual(m.witness.prelogin_ack_frame("a"*64,"b"*64,"c"*64),m.witness.PRELOGIN_ACK+("a"*64+" "+"b"*64+" "+"c"*64+"\n").encode())
    def test_hold_before_io(self):
        trap=Mock()
        with patch.object(m.os,"mkdir") as mkdir,patch.object(m.subprocess,"Popen") as spawn:
            with self.assertRaises(Exception):
                with m.launch_customer_only(work_fd=trap,native_token=trap,binding=trap,phase1=trap,identity=trap,projection=trap,scope_sha=trap,customer=trap,issuer_pin=trap,customer_pin=trap,uid=trap,gid=trap,final_child=trap,prelogin_read_fd=trap,customer_event_read_fd=trap,customer_event_write_fd=trap):pass
            mkdir.assert_not_called();spawn.assert_not_called();self.assertFalse(trap.mock_calls)
if __name__=="__main__":unittest.main()
