"""Dormant strict40 distinct controller source mocks; no actual process or FD."""
import unittest
from unittest.mock import patch,Mock
from tests.deploy import current115_product_test_phase2_preliminary_observer as m
from tests.deploy import current115_product_test_phase2_preliminary_child_observers as obs

class PreliminaryLifecycleTest(unittest.TestCase):
    def test_distinct_fixed_profile(self):
        from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import FRAMES as strict37
        self.assertTrue(m.FRAMES.isdisjoint(strict37));self.assertTrue(m.FRAMES.isdisjoint(m.common.ALL_FRAMES))
        stage=1
        for i in range(1,len(m.WHEN)):stage=m.exact_exchange(stage,m.WHEN[i],m.ACK[i])
        self.assertEqual(stage,5)
        with self.assertRaises(ValueError):m.exact_exchange(5,m.FINAL_RELEASE,m.FINAL_RECEIVED)
        self.assertIn(b"current115_product_test_phase2_identity_preliminary_entry.py",m._expected_argv("parent",(3,4))[2])
    def test_no_actual_process_or_observer(self):
        with patch.object(m.subprocess,"Popen") as spawn,patch.object(m.os,"dup") as dup,patch.object(m,"_self_profile") as profile:
            for call in (lambda:m.start_preliminary_child(work_fd=5,intent_fd=3,intent_pin_fd=4),lambda:m.run_preliminary_child((3,4,5,6,7)),lambda:m.require_preliminary_child_origin(stages=(0,),work_fd=5),lambda:obs.observe_preliminary_old_public(5),lambda:obs.verify_preliminary_child_current_again(5,None),lambda:obs.observe_preliminary_stopped_reviewer(5,None)):
                with self.assertRaises(ValueError):call()
            spawn.assert_not_called();dup.assert_not_called();profile.assert_not_called()
    def test_preliminary_budget_rejects_strict37_intent(self):
        from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import FreshEvidenceIntent
        with patch.object(m.common,"_clock",return_value=(100000000,1000000000)):
            self.assertEqual(m._budget(m.custody.IntentMetadata("a"*64,"b"*64,900)).wall_limit_us,900000000)
            with self.assertRaises(ValueError):m._budget(FreshEvidenceIntent("a"*64,"b"*64,900))
    def test_unknown_startup_preserves_work(self):
        e=m._OwnedLaunch(m.Path("/mock"),(1,2),3,4,state="LAUNCH_UNKNOWN",launched=True,work_fd=8,owned={8:(1,),9:(2,)})
        def close(e,fds):self.assertEqual(fds,(9,));del e.owned[9]
        with patch.object(m,"_close_tracked_many",side_effect=close),patch.object(m,"_close_tracked") as work_close:
            with self.assertRaises(ValueError):m._failed_launch(e)
            work_close.assert_not_called()
        self.assertEqual((e.state,e.work_fd,e.owned),("HOLD",8,{8:(1,)}))
    def test_missing_registry_refuses_cleanup(self):
        work=m.Path("/mock-work")
        with patch.object(m,"gate"),patch.dict(m._OWNED_WORK,{},clear=True),patch.dict(m._OWNED_ROOTS,{},clear=True):
            with self.assertRaises(ValueError):m.verify_preliminary_child_absent(work)
            with self.assertRaises(ValueError):m.verify_preliminary_installer_absent(work)
    def test_scope_terminal_receipt_before_reap(self):
        process=Mock();order=[];process.wait.side_effect=lambda **kw:order.append("wait") or 0
        c=m.PreliminaryObserverController(process,None,8,9,10,None,5)
        entry=m._OwnedLaunch(m.Path("/mock"),(1,2),3,4,state="RUNNING",controller=c,work_fd=10)
        def finish(e):order.append(10);c.work_fd=-1;e.state="REAPED"
        with patch.object(m,"_controller_entry",return_value=entry),patch.object(m.common,"_stage_deadline",return_value=2),patch.object(m,"_exchange_frame",side_effect=lambda *a:order.append(a[2])),patch.object(m.common,"_stage_check"),patch.object(m.common,"_remaining",return_value=1),patch.object(m,"_close_tracked",side_effect=lambda e,fd:order.append(fd)),patch.object(m,"_exact_reaped"),patch.object(m,"_finish_registry",side_effect=finish):
            m._finish(c)
        self.assertEqual(order,[m.FINAL_RELEASE,m.FINAL_RECEIVED,9,"wait",8,10]);self.assertEqual(c.stage,6)

    def test_child_boot_cloexec_real_local_descriptors_only(self):
        import os,fcntl
        a,b=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC);c,d=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC);extras=[os.dup(a) for _ in range(3)]
        fds=tuple(extras)+(a,d)
        try:
            for fd in fds:fcntl.fcntl(fd,fcntl.F_SETFD,0)
            with patch.object(m,"_current"),patch.object(m,"_read_frame"),patch.object(m,"_pipe",side_effect=[m.common._pipe_metadata(a,os.O_RDONLY),m.common._pipe_metadata(d,os.O_WRONLY)]),patch.object(m.common,"_stage_check"):
                m._child_boot(Mock(),fds,None,1.0)
            self.assertTrue(all((fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC)!=0 for fd in fds))
        finally:
            for fd in (a,b,c,d,*extras):os.close(fd)

    def test_work_dup_real_cloexec_reaches_intent_mock_only(self):
        import os,tempfile
        entry=Mock(state="NOT_ATTEMPTED",inode=(1,2))
        with tempfile.TemporaryDirectory() as td:
            work_fd=os.open(td,os.O_RDONLY|os.O_DIRECTORY)
            try:
                with patch.object(m,"gate"),patch.object(m,"_self_profile",return_value=("parent",(901,902),3,4)),patch.object(m.common,"_scope_fd",return_value=(m.Path(td),(1,2))),patch.object(m,"_entry",return_value=entry),patch.object(m,"_track"),patch.object(m,"_failed_launch"),patch.object(m,"read_preliminary_intent_fds",side_effect=ValueError("mock after dup")) as intent,patch.object(m.subprocess,"Popen") as spawn:
                    with self.assertRaisesRegex(ValueError,"mock after dup"):m.start_preliminary_child(work_fd=work_fd,intent_fd=901,intent_pin_fd=902)
                    intent.assert_called_once_with(901,902);spawn.assert_not_called()
            finally:
                if isinstance(entry.work_fd,int):os.close(entry.work_fd)
                os.close(work_fd)

    def test_pipe_scan_unclassified_vanish_only_and_exact_recheck(self):
        import os,stat
        from types import SimpleNamespace
        a,b=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            ident=m.common._pipe_metadata(a,os.O_RDONLY)
            peer=m.PreliminaryPeer(321,11,99,"child",(3,4,5,6,7))
            root=m.Path("/proc/321/fd");fixed=root/"7";transient=root/"8";other=root/"9"
            expected="pipe:["+str(ident[1])+"]"
            remote=SimpleNamespace(st_mode=stat.S_IFIFO,st_dev=ident[0],st_ino=ident[1])
            def readlink(path):
                if path==transient:raise FileNotFoundError("mock transient unclassified")
                if path==fixed:return expected
                return "socket:[9]"
            with patch.object(m,"_current"),patch.object(m.Path,"iterdir",return_value=[transient,fixed,other]),patch.object(m.Path,"stat",return_value=remote),patch.object(m,"_remote_flags",return_value=os.O_WRONLY|os.O_NONBLOCK),patch.object(m.os,"readlink",side_effect=readlink) as link:
                self.assertEqual(m._pipe(peer,a,os.O_RDONLY),ident)
                self.assertGreaterEqual(sum(c.args==(fixed,) for c in link.call_args_list),3)
            def missing_fixed(path):
                if path==fixed:raise FileNotFoundError("mock missing exact endpoint")
                return readlink(path)
            with patch.object(m,"_current"),patch.object(m.Path,"iterdir",return_value=[transient,fixed,other]),patch.object(m.os,"readlink",side_effect=missing_fixed):
                with self.assertRaises(FileNotFoundError):m._pipe(peer,a,os.O_RDONLY)
            count=[0]
            def missing_recheck(path):
                if path==fixed:
                    count[0]+=1
                    if count[0]==3:raise FileNotFoundError("mock exact final recheck")
                return readlink(path)
            with patch.object(m,"_current"),patch.object(m.Path,"iterdir",return_value=[transient,fixed,other]),patch.object(m.Path,"stat",return_value=remote),patch.object(m,"_remote_flags",return_value=os.O_WRONLY|os.O_NONBLOCK),patch.object(m.os,"readlink",side_effect=missing_recheck):
                with self.assertRaises(FileNotFoundError):m._pipe(peer,a,os.O_RDONLY)
            with patch.object(m,"_current"),patch.object(m.Path,"iterdir",return_value=[fixed]),patch.object(m.Path,"stat",return_value=remote),patch.object(m,"_remote_flags",return_value=os.O_WRONLY),patch.object(m.os,"readlink",return_value=expected):
                with self.assertRaises(ValueError):m._pipe(peer,a,os.O_RDONLY)
        finally:os.close(a);os.close(b)

if __name__=="__main__":unittest.main()
