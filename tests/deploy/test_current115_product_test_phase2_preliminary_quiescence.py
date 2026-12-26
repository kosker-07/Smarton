"""Dormant quiescence source regressions, only nonsecret local lock/pipe primitives.

No actual controller child, custody, credentials, issuer, signing or authority.
"""
import errno,fcntl,os,tempfile,unittest
from unittest.mock import patch,Mock
from tests.deploy import current115_product_test_phase2_preliminary_observer as m

class PreliminaryQuiescenceTest(unittest.TestCase):
    def _leases(self,path,held_fd,probe_fd,work_fd):
        q=os.fstat(held_fd);i=m.operation_lock.FileIdentity(q.st_dev,q.st_ino,q.st_size,q.st_mtime_ns,q.st_ctime_ns)
        work=m.operation_lock.LockWork(m.Path(path),1,2,"a"*64,"b"*64)
        args=(work,work_fd,i,i,"c"*64,"d"*64,os.getpid())
        return (m.operation_lock.OperationLock(args[0],args[1],held_fd,*args[2:]),
                m.operation_lock.OperationLock(args[0],args[1],probe_fd,*args[2:]))

    def test_separate_local_open_description_contends(self):
        with tempfile.NamedTemporaryFile() as f:
            held=os.open(f.name,os.O_RDONLY|os.O_CLOEXEC);probe=os.open(f.name,os.O_RDONLY|os.O_CLOEXEC)
            lease,other=self._leases(f.name,held,probe,99)
            try:
                fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with patch.object(m.operation_lock,"assert_current"),patch.object(m.operation_lock,"_assert_identity"),patch.object(m.operation_lock,"_open_bound",return_value=other):
                    m._verify_kernel_operation_lock(lease)
                with self.assertRaises(OSError):os.fstat(probe)
                extra=os.open(f.name,os.O_RDONLY|os.O_CLOEXEC)
                try:
                    with self.assertRaises(BlockingIOError):fcntl.flock(extra,fcntl.LOCK_EX|fcntl.LOCK_NB)
                finally:os.close(extra)
                fcntl.flock(held,fcntl.LOCK_UN)
            finally:
                os.close(held)

    def test_unexpected_local_lock_availability_releases_and_refuses(self):
        with tempfile.NamedTemporaryFile() as f:
            held=os.open(f.name,os.O_RDONLY|os.O_CLOEXEC);probe=os.open(f.name,os.O_RDONLY|os.O_CLOEXEC)
            lease,other=self._leases(f.name,held,probe,99)
            try:
                with patch.object(m.operation_lock,"assert_current"),patch.object(m.operation_lock,"_assert_identity"),patch.object(m.operation_lock,"_open_bound",return_value=other):
                    with self.assertRaises(ValueError):m._verify_kernel_operation_lock(lease)
                with self.assertRaises(OSError):os.fstat(probe)
                extra=os.open(f.name,os.O_RDONLY|os.O_CLOEXEC)
                try:
                    fcntl.flock(extra,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(extra,fcntl.LOCK_UN)
                finally:os.close(extra)
            finally:os.close(held)

    def test_other_probe_error_closes_only_probe(self):
        with tempfile.NamedTemporaryFile() as f:
            held=os.open(f.name,os.O_RDONLY|os.O_CLOEXEC);probe=os.open(f.name,os.O_RDONLY|os.O_CLOEXEC)
            lease,other=self._leases(f.name,held,probe,99)
            try:
                with patch.object(m.operation_lock,"assert_current"),patch.object(m.operation_lock,"_assert_identity"),patch.object(m.operation_lock,"_open_bound",return_value=other),patch.object(m.fcntl,"flock",side_effect=OSError(errno.EPERM,"mock no permission")) as flock:
                    with self.assertRaises(ValueError):m._verify_kernel_operation_lock(lease)
                    flock.assert_called_once_with(probe,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(OSError):os.fstat(probe)
                os.fstat(held)
            finally:os.close(held)

    def test_duplicate_probe_never_closes_held_fd(self):
        with tempfile.NamedTemporaryFile() as f:
            held=os.open(f.name,os.O_RDONLY|os.O_CLOEXEC);lease,_=self._leases(f.name,held,held,99)
            try:
                with patch.object(m.operation_lock,"assert_current"),patch.object(m.operation_lock,"_open_bound",return_value=lease),patch.object(m.fcntl,"flock") as flock:
                    with self.assertRaises(ValueError):m._verify_kernel_operation_lock(lease)
                    flock.assert_not_called()
                os.fstat(held)
            finally:os.close(held)

    def test_local_pipe_queue_is_read_only_observed(self):
        r,w=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            self.assertEqual((m._queued_pipe_bytes(r),m._queued_pipe_bytes(w)),(0,0))
            os.write(w,b"x")
            self.assertEqual((m._queued_pipe_bytes(r),m._queued_pipe_bytes(w)),(1,1))
            self.assertEqual(os.read(r,1),b"x")
            self.assertEqual(m._queued_pipe_bytes(r),0)
        finally:os.close(r);os.close(w)

    def test_changed_snapshot_refuses_after_probe(self):
        work=m.Path("/mock-work");c=m.PreliminaryObserverController(None,None,7,8,9,None,4)
        entry=m._OwnedLaunch(work,(1,2),3,4,state="RUNNING")
        w=m.operation_lock.LockWork(work,1,2,"a"*64,"b"*64)
        i=m.operation_lock.FileIdentity(1,2,3,4,5)
        lease=m.operation_lock.OperationLock(w,10,11,i,i,"c"*64,"d"*64,3)
        with patch.object(m,"gate"),patch.object(m,"_controller_entry",return_value=entry),patch.object(m.operation_lock,"_HELD_OPERATION",Mock(get=Mock(return_value=lease))),patch.object(m,"_verify_lock_scope_lease") as scope,patch.object(m,"_unsealed_snapshot",side_effect=[("same",),("changed",)]),patch.object(m,"_verify_kernel_operation_lock") as probe:
            with self.assertRaises(ValueError):m.verify_preliminary_public_quiescent(c,work,sealed=False)
            probe.assert_called_once_with(lease);scope.assert_called_once_with(c,entry,lease)

    def test_wrong_stage_before_peer_or_probe(self):
        work=m.Path("/mock-work");c=m.PreliminaryObserverController(None,None,7,8,9,None,3)
        entry=m._OwnedLaunch(work,(1,2),3,4,state="RUNNING",launched=True)
        with patch.object(m.common,"_budget_check"),patch.object(m,"_controller_entry",return_value=entry),patch.object(m,"_current") as peer,patch.object(m,"_pipe") as pipe:
            with self.assertRaises(ValueError):m._unsealed_snapshot(c,entry)
            peer.assert_not_called();pipe.assert_not_called()

    def test_gate_before_lock_or_peer(self):
        with patch.object(m,"_controller_entry") as entry,patch.object(m,"_verify_kernel_operation_lock") as probe:
            with self.assertRaises(ValueError):m.verify_preliminary_public_quiescent(None,None,sealed=False)
            entry.assert_not_called();probe.assert_not_called()

if __name__=="__main__":unittest.main()
