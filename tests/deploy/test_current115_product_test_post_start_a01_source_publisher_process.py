"""Pure process profile tests, no process spawn, file, key or DB."""
import os,sys,unittest
from unittest.mock import Mock,patch
from tests.deploy import current115_product_test_post_start_a01_source_publisher_process as m

class Cases(unittest.TestCase):
    def raw(self,role="child",fds=(3,4,5,6,7,8)):
        parts=[sys.executable,"-B",str(m.ENTRY),"--role",role]
        for n,f in zip(m.ROLE_FIELDS,fds):parts.extend(("--"+n+"-fd",str(f)))
        return b"\0".join(os.fsencode(x) for x in parts)+b"\0"
    def test_exact_fixed_args_and_distinct_fd(self):
        self.assertEqual(m.exact_args(self.raw(),"child"),(3,4,5,6,7,8))
        self.assertEqual(m.exact_args(self.raw("parent"),"parent"),(3,4,5,6,7,8))
        for raw in (self.raw(fds=(3,4,5,5,7,8)),self.raw(fds=(2,4,5,6,7,8)),self.raw("parent"),self.raw().replace(b"--private-fd",b"--work-fd"),self.raw()+b"x\0"):
            with self.assertRaises(Exception):m.exact_args(raw,"child")
    def test_exact_successful_reap_status(self):
        m._exit_ok((42,0),42)
        for wrong in ((43,0),(42,256),(42,9)):
            with self.assertRaises(Exception):m._exit_ok(wrong,42)
    def test_hard_gate_before_kernel_or_custody(self):
        trap=Mock()
        with patch.object(m.os,"waitpid") as wait,patch.object(m.os,"open") as op,patch.object(m.os,"unlink") as unlink:
            for f in (m.main,m.observe_child,m.reap_and_reread):
                with self.assertRaises(Exception):f()
            wait.assert_not_called();op.assert_not_called();unlink.assert_not_called()
        self.assertFalse(trap.mock_calls)

    def test_watchdog_uses_pidfd_and_nonblocking_wait(self):
        import inspect
        src=inspect.getsource(m._watchdog)
        self.assertIn("reg.pidfd",src);self.assertIn("os.WNOHANG",src)
        self.assertNotIn("_proc(",src);self.assertNotIn("waitpid(reg.child_pid,0)",src)
        self.assertIn("pidfd_send_signal",src)
    def test_registry_parent_only_and_private_fd_identity(self):
        import inspect
        self.assertEqual(tuple(inspect.signature(m.reap_and_reread).parameters),())
        src=inspect.getsource(m._register_spawn)+inspect.getsource(m._destroy_registered_private)
        self.assertIn("_private_identity(fds[3],private_dir_fd)",src)
        self.assertIn("reg.private_identity",src)
        self.assertIn("os.close(fd)",src)
