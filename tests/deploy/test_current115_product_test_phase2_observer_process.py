"""Mock and harmless local pipe protocol tests: no child, service or authority."""
import unittest
from unittest.mock import patch
from types import SimpleNamespace as NS
import os,stat,fcntl
from tests.deploy import current115_product_test_phase2_observer_process as m

class ObserverProcessTest(unittest.TestCase):
    def test_gates_before_actual_resources(self):
        with patch.object(m.os,"pipe2") as pipe,patch.object(m.os,"fstat") as fstat,patch.object(m.subprocess,"Popen") as spawn:
            for call in (m._new_pipes,lambda:m.run_parent_observer(intent_fd=3,intent_pin_fd=4,work_fd=5),lambda:m.run_child_observer((3,4,5,6,7)),lambda:m._validate_child_local_fds((3,4,5,6,7),None)):
                with self.assertRaises(ValueError):call()
            pipe.assert_not_called();fstat.assert_not_called();spawn.assert_not_called()

    def test_real_local_nonblocking_pipe_flag_and_wrong_direction(self):
        r,w=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            self.assertEqual(m._pipe_metadata(r,os.O_RDONLY),m._pipe_metadata(w,os.O_WRONLY))
            self.assertNotEqual(fcntl.fcntl(r,fcntl.F_GETFD)&fcntl.FD_CLOEXEC,0)
            with self.assertRaises(ValueError):m._pipe_metadata(r,os.O_WRONLY)
            fcntl.fcntl(r,fcntl.F_SETFL,fcntl.fcntl(r,fcntl.F_GETFL)&~os.O_NONBLOCK)
            with self.assertRaises(ValueError):m._pipe_metadata(r,os.O_RDONLY)
        finally:os.close(r);os.close(w)

    def test_both_peer_scans_tolerate_only_unclassified_disappearance(self):
        from tests.deploy import current115_product_test_phase2_fresh_evidence_observer as fresh
        for module,method in ((m,m._peer_pipe),(fresh,fresh._pipe)):
            for case in ("unclassified","permission","fixed_missing","identified_missing","duplicate","blocking","recheck_drift"):
                with self.subTest(module=module.__name__,case=case):
                    peer=NS(pid=100,role="child",fds=(3,4,5,9,10))
                    entries=[m.Path("/proc/100/fd/8"),m.Path("/proc/100/fd/9")]
                    counts={}
                    def link(path):
                        name=path.name;counts[name]=counts.get(name,0)+1
                        if name=="8":
                            if case=="duplicate":return "pipe:[2]"
                            if case=="permission":raise PermissionError("mock unrelated denied")
                            raise FileNotFoundError("mock unclassified close")
                        if case=="fixed_missing" or case=="identified_missing" and counts[name]==2:raise FileNotFoundError("mock known endpoint close")
                        if case=="recheck_drift" and counts[name]==3:return "pipe:[3]"
                        return "pipe:[2]"
                    flags=0 if case=="blocking" else os.O_NONBLOCK|os.O_RDONLY
                    info=("flags: "+format(flags,"o")+"\n").encode("ascii")
                    with patch.object(module,"_current"),patch.object(m,"_pipe_metadata",return_value=(1,2)),patch.object(m.Path,"iterdir",return_value=entries),patch.object(m.Path,"stat",return_value=NS(st_mode=stat.S_IFIFO,st_dev=1,st_ino=2)),patch.object(m.Path,"read_bytes",return_value=info),patch.object(os,"readlink",side_effect=link):
                        if case=="unclassified":
                            self.assertEqual(method(peer,12,os.O_WRONLY),(1,2));self.assertEqual(counts["9"],3)
                        else:
                            with self.assertRaises((ValueError,FileNotFoundError,PermissionError)):method(peer,12,os.O_WRONLY)

    def test_fd_shape_and_exact_argv(self):
        argv=["fixed",*(y for f,n in zip(m.FLAGS,range(3,8)) for y in (f,str(n)))]
        self.assertEqual(m.exact_fd_args(argv),(3,4,5,6,7))
        for bad in ("03","3","2","x","9999999999"):
            wrong=argv.copy();wrong[-1]=bad
            with self.assertRaises(ValueError):m.exact_fd_args(wrong)
        with self.assertRaises(ValueError):m.exact_fd_args(argv+["--arbitrary","value"])
        self.assertEqual(m._expected_argv("child",(3,4,5,6,7))[2],m.os.fsencode(m.CHILD))
        self.assertEqual(m._expected_argv("parent",(3,4))[2],m.os.fsencode(m.PARENT))

    def test_proc_shape(self):
        raw=b"55 (fixed name) x) S 7 "+b"0 "*17+b"12345 0\n"
        self.assertEqual(m._proc_stat(raw,55),(7,12345))
        for wrong in (raw.replace(b"S 7",b"Z 7"),raw.replace(b"55 (",b"56 ("),b"55 (x)"):
            with self.assertRaises(ValueError):m._proc_stat(wrong,55)
        m._root_status(b"Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n")
        with self.assertRaises(ValueError):m._root_status(b"Uid:\t0\t0\t0\t1\nGid:\t0\t0\t0\t0\n")

    def test_exact_order_metadata(self):
        stage=1
        for i in range(1,len(m.WHEN)):
            old=stage;stage=m.exact_exchange(stage,m.WHEN[i],m.ACK[i]);self.assertEqual(stage,old+1)
            with self.assertRaises(ValueError):m.exact_exchange(stage,m.WHEN[i],m.ACK[i])
        with self.assertRaises(ValueError):m.exact_exchange(1,m.WHEN[1],m.WHEN[1])
        with self.assertRaises(ValueError):m.exact_exchange(1,m.WHEN[2],m.ACK[2])

    def test_read_write_exact_no_retry(self):
        frame=m.WHEN[1]
        with patch.object(m,"_ready"),patch.object(m,"_stage_check"),patch.object(m.os,"read") as read,patch.object(m.os,"write") as write:
            read.return_value=frame;m._read_frame(3,frame,2,None);read.assert_called_once()
            for bad in (b"",frame[:-1],frame+frame,m.WHEN[2]):
                read.reset_mock();read.return_value=bad
                with self.assertRaises(ValueError):m._read_frame(3,frame,2,None)
                read.assert_called_once()
            write.return_value=len(frame);m._write_frame(4,frame,2,None);write.assert_called_once_with(4,frame)
            write.reset_mock();write.return_value=len(frame)-1
            with self.assertRaises(ValueError):m._write_frame(4,frame,2,None)
            write.assert_called_once_with(4,frame)

    def test_deadline_not_extended(self):
        with patch.object(m.time,"monotonic",return_value=10):
            self.assertEqual(m._remaining(11),1)
            for x in (10,9,float("inf"),911,True):
                with self.assertRaises(ValueError):m._remaining(x)

    def test_budget_survives_old_expiry_without_authority(self):
        from tests.deploy.current115_product_test_post_start_a01_identity_custody import IntentMetadata
        intent=IntentMetadata("a"*64,"b"*64,900)
        budget=m._initial_budget(intent,100000000,1000000000)
        # Old historical binding might expire at 110; it is not renewed and
        # not a source of read-only observer time. Outer intent bounds it.
        self.assertGreater(m._budget_check(budget,111000000,12000000000),0)
        with self.assertRaises(ValueError):m._budget_check(budget,900000000,12000000000)

    def test_start_clips_and_rollback_never_extends(self):
        from tests.deploy.current115_product_test_post_start_a01_identity_custody import IntentMetadata
        from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
        b=m._initial_budget(IntentMetadata("a"*64,"b"*64,900),100000000,1000000000)
        phase=PhaseOne("c"*64,"d"*64,"job",200000000)
        clipped=m._clip_started(b,phase,120000000,21000000000)
        self.assertEqual(clipped.wall_limit_us,200000000)
        self.assertEqual(clipped.mono_limit_ns,101000000000)
        self.assertLessEqual(m._budget_check(clipped,110000000,31000000000),70000000000)
        with self.assertRaises(ValueError):m._clip_started(clipped,phase,110000000,31000000000)
        m._same_started(clipped,phase,130000000,31000000000)
        for wrong in (PhaseOne("e"*64,"d"*64,"job",200000000),PhaseOne("c"*64,"d"*64,"job",201000000)):
            with self.assertRaises(ValueError):m._same_started(clipped,wrong,130000000,31000000000)
        with self.assertRaises(ValueError):m._same_started(clipped,phase,130000000,101000000000)
        later=PhaseOne("c"*64,"d"*64,"job",1000000000)
        longer=m._clip_started(b,later,110000000,31000000000)
        self.assertEqual(longer.wall_limit_us,b.wall_limit_us);self.assertEqual(longer.mono_limit_ns,b.mono_limit_ns)

    def test_peer_failure_prevents_ack(self):
        with patch.object(m,"gate"),patch.object(m,"_stage_check"),patch.object(m,"_peer_pipe",side_effect=ValueError("mock peer drift")),patch.object(m,"_write_frame") as write:
            with self.assertRaises(ValueError):m._send(None,3,m.ACK[1],2,None)
            write.assert_not_called()
        with patch.object(m,"gate"),patch.object(m,"_stage_check"),patch.object(m,"_peer_pipe",side_effect=[(1,2),(1,3)]),patch.object(m,"_write_frame") as write:
            with self.assertRaises(ValueError):m._send(None,3,m.ACK[1],2,None)
            write.assert_called_once()
        with self.assertRaises(ValueError):m._require_old_native_live(3,None)
        with self.assertRaises(ValueError):m.advance_parent_observer(None)

    def test_stage_cap_and_wall_check(self):
        from tests.deploy.current115_product_test_post_start_a01_identity_custody import IntentMetadata
        b=m._initial_budget(IntentMetadata("a"*64,"b"*64,900),100000000,1000000000)
        with patch.object(m,"_clock",return_value=(100000000,1000000000)):
            self.assertEqual(m._stage_deadline(b),41)
        with patch.object(m,"_clock",return_value=(900000000,1000000000)):
            with self.assertRaises(ValueError):m._stage_check(b,41)

    def test_boot_checks_complement_only_after_exact_frame(self):
        from unittest.mock import call
        order=[]
        local=((1,2),(1,3));fds=(3,4,5,6,7)
        def read(*args):
            order.append("boot");self.assertEqual(args[1],m.BOOT_READY)
        def peer(*args):
            order.append("peer");return local[0] if args[1]==6 else local[1]
        with patch.object(m,"gate"),patch.object(m,"_stage_check"),patch.object(m,"_current"),patch.object(m,"_pipe_metadata",side_effect=local),patch.object(m,"_read_frame",side_effect=read),patch.object(m,"_peer_pipe",side_effect=peer):
            m._child_boot(None,fds,local,None,2)
            self.assertEqual(order,["boot","peer","peer"])
        with patch.object(m,"gate"),patch.object(m,"_stage_check"),patch.object(m,"_current"),patch.object(m,"_pipe_metadata",side_effect=local),patch.object(m,"_read_frame",side_effect=ValueError("mock bad boot")),patch.object(m,"_peer_pipe") as peer_read:
            with self.assertRaises(ValueError):m._child_boot(None,fds,local,None,2)
            peer_read.assert_not_called()

    def test_final_release_receipt_precedes_eof_and_wait(self):
        from unittest.mock import Mock
        order=[];process=Mock();process.wait.side_effect=lambda **kw:order.append("wait") or 0
        handle=m.ParentObserver(process,None,9,10,11,None,len(m.WHEN))
        with patch.object(m,"gate"),patch.object(m,"_stage_deadline",return_value=2),patch.object(m,"_stage_check"),patch.object(m,"_remaining",return_value=1),patch.object(m,"_send",side_effect=lambda *a:order.append(a[2])),patch.object(m,"_receive",side_effect=lambda *a:order.append(a[2])),patch.object(m.os,"close",side_effect=lambda fd:order.append(fd)):
            m._finish_parent_observer(handle)
        self.assertEqual(order,[m.FINAL_RELEASE,m.FINAL_RECEIVED,10,"wait",9])
        self.assertEqual((handle.read_fd,handle.write_fd),(-1,-1))
        handle=m.ParentObserver(process,None,9,10,11,None,len(m.WHEN))
        with patch.object(m,"gate"),patch.object(m,"_stage_deadline",return_value=2),patch.object(m,"_send"),patch.object(m,"_receive",side_effect=ValueError("mock bad receipt")),patch.object(m.os,"close") as close:
            with self.assertRaises(ValueError):m._finish_parent_observer(handle)
            close.assert_not_called()

    def test_wall_jump_after_poll_blocks_write(self):
        with patch.object(m,"_stage_check",side_effect=[None,ValueError("mock wall expiry")]),patch.object(m,"_ready"),patch.object(m.os,"write") as write:
            with self.assertRaises(ValueError):m._write_frame(4,m.ACK[1],2,None)
            write.assert_not_called()
        with patch.object(m,"_stage_check",side_effect=[None,None,ValueError("mock wall expiry")]),patch.object(m,"_ready"),patch.object(m.os,"write",return_value=len(m.ACK[1])) as write:
            with self.assertRaises(ValueError):m._write_frame(4,m.ACK[1],2,None)
            write.assert_called_once()

if __name__=="__main__":unittest.main()

