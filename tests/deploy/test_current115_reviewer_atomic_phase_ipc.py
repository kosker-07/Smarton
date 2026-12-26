"""Actual root/nonroot filesystem-only race reproduction and atomic proof."""
import errno,json,os,stat,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import current115_native_reviewer_ipc as ipc
import current115_native_reviewer_browser_child as child
import current115_native_reviewer_e2e_host as host
UID=65534;GID=65534
class Case(unittest.TestCase):
    def child_call(self,fn):
        pid=os.fork()
        if not pid:
            try:
                os.setgroups([]);os.setgid(GID);os.setuid(UID);fn()
            except BaseException:os._exit(1)
            os._exit(0)
        self.assertEqual(os.waitpid(pid,0)[1],0)
    def test_actual_old_early_visible_eacces_and_fixed_atomic_ack(self):
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);root.chmod(0o755);acks=root/"acks";acks.mkdir();os.chown(acks,0,GID);acks.chmod(0o750)
            p=acks/"READY_FOR_NATIVE_CLAIM";raw=child.canonical({"phase":p.name,"accepted":True})
            fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            try:
                def old_reader():
                    assert p.exists()
                    try:child.read_file(p,uid=0,gid=GID,mode=0o440,limit=1024)
                    except OSError as exc:assert child.failure_errno_category(exc)=="EACCES"
                    else:raise AssertionError("old final path should not be readable")
                self.child_call(old_reader)
            finally:os.close(fd);p.unlink()
            original=ipc.ctypes.CDLL
            class Proxy:
                def __init__(self):
                    lib=original(None,use_errno=True)
                    self.real=lib.renameat2
                    class Rename:
                        def __call__(inner,*args):
                            self_outer.child_call(lambda: (_ for _ in ()).throw(AssertionError()) if p.exists() else None)
                            self.real.argtypes=inner.argtypes;self.real.restype=inner.restype
                            return self.real(*args)
                    self.renameat2=Rename()
            self_outer=self
            with patch.object(ipc.ctypes,"CDLL",side_effect=lambda *a,**k:Proxy()):
                ipc.publish_phase(p,raw,uid=0,gid=GID,mode=0o440)
            self.child_call(lambda: self.assertEqual(child.read_file(p,uid=0,gid=GID,mode=0o440,limit=1024),raw))
            self.assertEqual(set(x.name for x in acks.iterdir()),{p.name})
            with self.assertRaises(OSError) as e:ipc.publish_phase(p,b"other",uid=0,gid=GID,mode=0o440)
            self.assertEqual(e.exception.errno,errno.EEXIST);self.assertEqual(p.read_bytes(),raw)
            self.assertEqual(set(x.name for x in acks.iterdir()),{p.name})
    def test_actual_child_event_original_root_reader_and_existing_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);root.chmod(0o755);events=root/"events";events.mkdir();os.chown(events,UID,GID);events.chmod(0o700)
            p=events/"FORM_OPENED";raw=child.canonical({"phase":p.name})
            self.child_call(lambda:ipc.publish_phase(p,raw,uid=UID,gid=GID,mode=0o400))
            self.assertEqual(host.read_phase(p,UID,GID),"FORM_OPENED")
            q=events/"ACTION_STORED";target=root/"unchanged";target.write_bytes(b"unchanged");q.symlink_to(target)
            def denied():
                try:ipc.publish_phase(q,raw,uid=UID,gid=GID,mode=0o400)
                except OSError as e:assert e.errno==errno.EEXIST
                else:raise AssertionError("existing target")
            self.child_call(denied);self.assertTrue(q.is_symlink());self.assertEqual(target.read_bytes(),b"unchanged")
            self.assertEqual({x.name for x in events.iterdir()},{p.name,q.name})
    def test_errno_redacted(self):
        for n,v in [(errno.EACCES,"EACCES"),(errno.ENOENT,"ENOENT"),(errno.EEXIST,"EEXIST"),(9999,"other")]:
            self.assertEqual(child.failure_errno_category(OSError(n,"raw-secret","raw-path")),v)
        self.assertEqual(child.failure_errno_category(RuntimeError("raw-secret")),"not_os_error")
        self.assertEqual(child.REVIEWED_IPC_PINS,());self.assertEqual(host.REVIEWED_E2E_PINS,())
if __name__=="__main__":unittest.main(verbosity=2)
