"""Source-only mocked fixed operation-lock tests; no actual custody/flock."""
import errno,fcntl,os,unittest
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch,call
from tests.deploy import current115_product_test_post_start_a01_identity_custody_lock as m
from tests.deploy import current115_product_test_phase2_identity_preliminary_handoff as handoff

class Cases(unittest.TestCase):
    def setUp(self):
        self.work=m.LockWork(Path("/synthetic-work"),1,2,"a"*64,"b"*64)
        self.ident=m.FileIdentity(3,4,64,1,1);self.pin_ident=m.FileIdentity(3,5,64,1,1)
        self.raw=m._lock_payload(self.work);self.pin=m._pin_payload(self.work,self.ident,self.raw)
        self.lease=m.OperationLock(self.work,11,12,self.ident,self.pin_ident,m.digest(self.raw),m.digest(self.pin),os.getpid())
    @contextmanager
    def fake_work_fd(self,work):yield 11

    def test_default_hold_and_exact_payload_inode_metadata(self):
        with patch.object(m.os,"open",side_effect=AssertionError("actual FD")),patch.object(m.fcntl,"flock",side_effect=AssertionError("actual flock")):
            with self.assertRaises(ValueError):m.prepare_identity_custody_lock(s=None,binding=None,scratch=None,runtime=None,retired=None)
            with self.assertRaises(ValueError):
                with m.hold_operation_lock(None,None,None,None):self.fail("entered")
        m._check_pair(self.work,self.ident,self.raw,self.pin)
        for work,ident,raw,pin in ((replace(self.work,ino=99),self.ident,self.raw,self.pin),(self.work,replace(self.ident,ino=99),self.raw,self.pin),
                                   (self.work,self.ident,b"foreign",self.pin),(self.work,self.ident,self.raw,b"foreign"),
                                   (replace(self.work,binding_sha="0"*64),self.ident,self.raw,self.pin)):
            with self.assertRaises(ValueError):m._check_pair(work,ident,raw,pin)

    def test_prepare_once_no_recreation_and_fixed_pin_order_mock_only(self):
        phase=SimpleNamespace(execution_authorized=False)
        retired=object.__new__(handoff.RetiredIdentityOnlyContext);object.__setattr__(retired,"execution_authorized",False)
        object.__setattr__(retired,"phase1",SimpleNamespace(phase1=phase))
        args=dict(s=None,binding=None,scratch=None,runtime=None,retired=retired)
        for names in ([m.LOCK_NAME],[m.PIN_NAME],["phase.lock"]):
            with patch.object(m,"gate"),patch.object(handoff,"verify_retired_identity_only_current",return_value=phase),patch.object(m,"_work",return_value=self.work),patch.object(m,"_work_fd",side_effect=self.fake_work_fd),patch.object(m.os,"listdir",return_value=names),patch.object(m,"_write_once_at") as write:
                with self.assertRaises(ValueError):m.prepare_identity_custody_lock(**args)
                write.assert_not_called()
        with patch.object(m,"gate"),patch.object(handoff,"verify_retired_identity_only_current",return_value=phase),patch.object(m,"_work",return_value=self.work),patch.object(m,"_work_fd",side_effect=self.fake_work_fd),patch.object(m.os,"listdir",return_value=[]),patch.object(m,"_write_once_at",side_effect=[self.ident,self.pin_ident]) as write,patch.object(m,"_open_bound",return_value=self.lease),patch.object(m,"_assert_identity"),patch.object(m.os,"close") as close:
            m.prepare_identity_custody_lock(**args)
            self.assertEqual(write.call_args_list,[call(self.work,11,m.LOCK_NAME,self.raw),call(self.work,11,m.PIN_NAME,self.pin)])
            close.assert_called_once_with(12)

    def test_nonblocking_mock_contention_and_release_on_failure(self):
        for case in ("success","body-failure","contended","unsupported","post-inode-failure"):
            with self.subTest(case=case):
                with patch.object(m,"gate"),patch.object(m,"_work",return_value=self.work),patch.object(m,"_work_fd",side_effect=self.fake_work_fd),patch.object(m,"_open_bound",return_value=self.lease),patch.object(m,"_assert_identity"),patch.object(m,"assert_current") as check,patch.object(m.fcntl,"flock") as flock,patch.object(m.os,"close") as close:
                    if case=="contended":flock.side_effect=OSError(errno.EWOULDBLOCK,"mock contention")
                    elif case=="unsupported":flock.side_effect=OSError(errno.ENOSYS,"mock unsupported")
                    elif case=="post-inode-failure":check.side_effect=[None,ValueError("mock changed inode")]
                    def run():
                        with m.hold_operation_lock(None,None,None,None) as lease:
                            self.assertIs(lease,self.lease);self.assertIs(m._HELD_OPERATION.get(),lease)
                            if case in ("contended","unsupported"):self.fail("contended/unsupported lock entered")
                            if case=="body-failure":raise ValueError("mock operation failure")
                    if case=="success":run()
                    else:
                        with self.assertRaises(ValueError):run()
                    expected=[call(12,fcntl.LOCK_EX|fcntl.LOCK_NB)]
                    if case not in ("contended","unsupported"):expected.append(call(12,fcntl.LOCK_UN))
                    self.assertEqual(flock.call_args_list,expected)
                    close.assert_called_once_with(12)
                    self.assertIsNone(m._HELD_OPERATION.get())

    def test_unheld_nested_and_fork_pid_denied(self):
        with patch.object(m,"_assert_identity",side_effect=AssertionError("unheld")):
            with self.assertRaises(ValueError):m.assert_current(self.lease)
        token=m._HELD_OPERATION.set(self.lease)
        try:
            with patch.object(m,"gate"),patch.object(m,"_work",side_effect=AssertionError("nested work")):
                with self.assertRaises(ValueError):
                    with m.hold_operation_lock(None,None,None,None):self.fail("nested entered")
            with patch.object(m.fcntl,"fcntl",side_effect=AssertionError("foreign pid FD")):
                with self.assertRaises(ValueError):m._assert_identity(replace(self.lease,pid=self.lease.pid+1))
        finally:m._HELD_OPERATION.reset(token)

    def test_readonly_nofollow_cloexec_and_inode_swap_no_retry(self):
        with patch.object(m,"_check_work_fd"),patch.object(m,"_fd_identity",return_value=self.ident),patch.object(m,"_path_identity",return_value=self.ident),patch.object(m.os,"open",return_value=12) as op,patch.object(m.fcntl,"fcntl",return_value=os.O_RDONLY),patch.object(m,"_read_fd",return_value=self.raw):
            self.assertEqual(m._open_read(self.work,11,m.LOCK_NAME),(12,self.ident,self.raw))
            op.assert_called_once_with(m.LOCK_NAME,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=11)
        with patch.object(m.fcntl,"fcntl",return_value=os.O_RDONLY),patch.object(m,"_fd_identity",return_value=self.ident),patch.object(m,"_path_identity",return_value=replace(self.ident,ino=99)),patch.object(m,"_read_fd",side_effect=AssertionError("read swapped inode")),patch.object(m.fcntl,"flock") as flock:
            with self.assertRaises(ValueError):m._assert_identity(self.lease)
            flock.assert_not_called()
        with patch.object(m,"_assert_identity",side_effect=AssertionError("unheld lease must not pass")):
            with self.assertRaises(ValueError):m.assert_current(self.lease)
if __name__=="__main__":unittest.main(verbosity=2)
