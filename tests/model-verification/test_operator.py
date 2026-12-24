import json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from internal.skills import deepseek_smoke_operator as op
from internal.skills import deepseek_synthetic_smoke as m

# Child processes mimic only the transport. No real connection or credentials.
def child(path):
    fd=os.open(path,op._FLAGS)
    def fake(**kw):
        p=kw['consume'](m.PAYLOAD_SHA,m.CEILING)
        if p is None:return m.Result('NOT_SENT')
        key=kw['resolve'](p.credential_ref)
        assert key=='fixture-key-never-real'
        assert kw['reverify'](p)==p
        assert kw['finalize'](p,'a'*64,'b'*64,100,12,45)
        return m.Result('SYNTHETIC_DRAFT_ONLY','b'*64,100,12,45)
    def read_key():
        # Marker must exist, fully written before credential acquisition.
        assert json.loads((Path(path)/op.CONSUMED).read_text())['state']=='CONSUMED_BEFORE_KEY'
        with open(Path(path)/'test-key-reads','a') as f:f.write('1\n')
        return 'fixture-key-never-real'
    r=op.run_once(fd,mode=op.MODE,key_reader=read_key,probe=fake)
    os.close(fd);print(r.state)
class Test(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory();self.path=Path(self.d.name)
    def tearDown(self):self.d.cleanup()
    def launch(self):return subprocess.Popen([sys.executable,__file__,'child',str(self.path)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    def test_restart_and_concurrency(self):
        ps=[self.launch() for _ in range(8)]
        values=[]
        for p in ps:
            out,err=p.communicate(timeout=10);self.assertEqual(p.returncode,0,err);values.append(out.strip())
        self.assertEqual(values.count('SYNTHETIC_DRAFT_ONLY'),1);self.assertEqual(values.count('NOT_SENT'),7)
        p=self.launch();self.assertEqual(p.communicate(timeout=10)[0].strip(),'NOT_SENT')
        self.assertEqual((self.path/'test-key-reads').read_text(),'1\n')
        self.assertEqual(json.loads((self.path/op.RECEIPT).read_text())['upperBoundMicrousd'],45)
        for name in (op.RECEIPT,op.CONSUMED):
            self.assertEqual((self.path/name).stat().st_mode&0o777,0o600)
            self.assertNotIn('fixture-key', (self.path/name).read_text())
    def test_incomplete_and_symlink_block_before_key(self):
        (self.path/op.CONSUMED).touch()
        p=self.launch();self.assertEqual(p.communicate(timeout=10)[0].strip(),'NOT_SENT')
        (self.path/op.CONSUMED).unlink();(self.path/op.CONSUMED).symlink_to('absent')
        p=self.launch();self.assertEqual(p.communicate(timeout=10)[0].strip(),'NOT_SENT')
        self.assertFalse((self.path/'test-key-reads').exists())
    @unittest.skipUnless(os.geteuid()==0,'root-only disposable mount ownership check')
    def test_root_preparation_preserves_unrelated_entries_and_refuses_insecure_subdir(self):
        other=self.path/'lost+found';other.mkdir(mode=0o700);before=other.stat()
        with patch.object(op,'MOUNT',str(self.path)):
            fd=op.prepare_mount();os.close(fd)
            st=(self.path/op.SUBDIR).stat()
            self.assertEqual((st.st_uid,st.st_gid,st.st_mode&0o777),(65534,65534,0o700))
            fd=op.prepare_mount();os.close(fd)
            after=other.stat();self.assertEqual((before.st_ino,before.st_uid,before.st_mode),(after.st_ino,after.st_uid,after.st_mode))
            (self.path/op.SUBDIR).chmod(0o777)
            with self.assertRaises(ValueError):op.prepare_mount()
            (self.path/op.SUBDIR).rmdir();(self.path/op.SUBDIR).symlink_to(other)
            with self.assertRaises(OSError):op.prepare_mount()
    def test_unknown_does_not_retry(self):
        fd=os.open(self.path,op._FLAGS)
        def ambiguous(**kw):
            assert kw['consume'](m.PAYLOAD_SHA,m.CEILING)
            return m.Result('UNKNOWN_EXTERNAL')
        self.assertEqual(op.run_once(fd,mode=op.MODE,key_reader=lambda:None,probe=ambiguous).state,'UNKNOWN_EXTERNAL')
        self.assertEqual(op.run_once(fd,mode=op.MODE,key_reader=lambda:None,probe=lambda **_:self.fail()).state,'NOT_SENT')
        os.close(fd)
if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='child':child(sys.argv[2])
    else:unittest.main()
