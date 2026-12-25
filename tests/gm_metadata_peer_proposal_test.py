"""Actual disposable Linux distinct-UID Unix peer tests. No DB or files read."""
import os,socket,tempfile,time,json,unittest
from contextlib import contextmanager
from internal.runtime.gm_metadata_peer_proposal import MetadataPeer,MetadataWitness,_wire,_request,_response,load_binding,_start_ticks

class PeerTests(unittest.TestCase):
    def run_pair(self,mode):
        self.assertEqual(os.geteuid(),0,"disposable root fixture required")
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp,0o755)
            d=tmp+"/endpoint";os.mkdir(d,0o711);os.chown(d,42002,42002)
            path=d+"/sock"
            f=tmp+"/binding";write=os.open(f,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);read=os.open(f,os.O_RDONLY)
            start_r,start_w=os.pipe();ready_r,ready_w=os.pipe()
            result_r,result_w=os.pipe()
            def child(side,uid):
                try:
                    os.close(write)
                    os.setgroups([]);os.setgid(uid);os.setuid(uid)
                    os.read(start_r,1)
                    def report(v):os.write(result_w,(json.dumps([side,v])+"\n").encode())
                    conn=None
                    if side=="custody":
                        listener=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                        listener.bind(path);os.chmod(path,0o666);listener.listen(1);listener.settimeout(4)
                        os.write(ready_w,b"y")
                        conn,_=listener.accept();listener.close()
                    else:
                        os.read(ready_r,1)
                        conn=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);conn.settimeout(4);conn.connect(path)
                    b=load_binding(read)
                    calls=0
                    @contextmanager
                    def lock(binding):
                        def current():
                            nonlocal calls
                            calls+=1
                            if mode=="closed" and side=="custody" and calls==2:return None
                            return MetadataWitness(binding.enrollment_sha256,binding.custody_sha256,
                                binding.scope_sha256,binding.witness_sha256,binding.expires_at,
                                mode=="trueflag" and side=="custody",False)
                        yield current
                        if mode=="exitclosed" and side=="custody":raise RuntimeError("custody finish denied")
                    if mode in ("scope","raw") and side=="source":
                        msg=json.loads(_request(b))
                        if mode=="scope":msg["scope_sha256"]="9"*64
                        else:msg["path"]="/fictional/private"
                        conn.send(_wire(msg))
                        try:raw=conn.recv(4096)
                        except OSError:raw=b""
                        conn.close();report({"denied":not raw});os._exit(0)
                    p=MetadataPeer(read,side=side,lock=lock,enabled=(mode!="off" or side!="custody"))
                    result=p.exchange(conn)
                    report({"ok":result is not None,"both_false":result is not None and result.source_access_authorized is False and result.storage_read_authorized is False,
                        "calls":calls,"replay_denied":p.exchange(conn) is None})
                except BaseException as e:
                    os.write(result_w,(json.dumps([side,{"error":type(e).__name__}])+"\n").encode())
                    os._exit(1)
                os._exit(0)
            cp=os.fork()
            if cp==0:child("custody",42002)
            sp=os.fork()
            if sp==0:child("source",42001)
            try:
                binding=dict(source_uid=42001 if mode!="uid" else 42003,source_pid=sp if mode!="pid" else sp+1,
                    source_start_ticks=_start_ticks(sp)+(1 if mode=='ticks' else 0),custody_uid=42002,custody_pid=cp,custody_start_ticks=_start_ticks(cp),enrollment_sha256="1"*64,custody_sha256="2"*64,
                    scope_sha256="3"*64,witness_sha256="4"*64,request_sha256="5"*64,
                    expires_at=int(time.time())+(60 if mode!="expired" else -1))
                os.write(write,_wire(binding));os.close(write);os.chmod(f,0o400)
                os.write(start_w,b"yy")
                os.close(result_w)
                results={}
                with os.fdopen(result_r) as inp:
                    # exactly two bounded messages; no waiting on child inherited pipe ends.
                    for _ in range(2):
                        key,data=json.loads(inp.readline());results[key]=data
                for pid in (sp,cp):self.assertEqual(os.waitpid(pid,0)[1],0,results)
                self.assertEqual(set(results),{"source","custody"})
                self.assertNotIn("error",results["source"]);self.assertNotIn("error",results["custody"])
                return results
            finally:
                for fd in (read,start_r,start_w,ready_r,ready_w):os.close(fd)
    def test_distinct_uid_pid_current_metadata_and_replay(self):
        r=self.run_pair("ok")
        for v in r.values():self.assertTrue(v["ok"] and v["both_false"] and v["replay_denied"]);self.assertEqual(v["calls"],2)
    def test_default_off(self):
        r=self.run_pair("off");self.assertFalse(r["custody"]["ok"]);self.assertFalse(r["source"]["ok"])
    def test_wrong_uid(self):
        r=self.run_pair("uid");self.assertFalse(r["custody"]["ok"]);self.assertFalse(r["source"]["ok"])
    def test_wrong_pid(self):
        r=self.run_pair("pid");self.assertFalse(r["custody"]["ok"]);self.assertFalse(r["source"]["ok"])
    def test_wrong_process_start_ticks(self):
        r=self.run_pair('ticks');self.assertFalse(r['custody']['ok']);self.assertFalse(r['source']['ok'])
    def test_expired_binding(self):
        r=self.run_pair("expired");self.assertFalse(r["custody"]["ok"]);self.assertFalse(r["source"]["ok"])
    def test_closed_transaction(self):
        r=self.run_pair("closed");self.assertFalse(r["custody"]["ok"]);self.assertFalse(r["source"]["ok"]);self.assertEqual(r["custody"]["calls"],2)
    def test_failed_custody_context_exit_no_ack(self):
        r=self.run_pair("exitclosed");self.assertFalse(r["custody"]["ok"]);self.assertFalse(r["source"]["ok"])
        self.assertEqual(r["custody"]["calls"],2)
    def test_true_flag_denied(self):
        r=self.run_pair("trueflag");self.assertFalse(r["custody"]["ok"]);self.assertFalse(r["source"]["ok"])
    def test_wrong_scope_packet_no_bytes(self):
        r=self.run_pair("scope");self.assertTrue(r["source"]["denied"]);self.assertFalse(r["custody"]["ok"])
    def test_raw_path_packet_no_bytes(self):
        r=self.run_pair("raw");self.assertTrue(r["source"]["denied"]);self.assertFalse(r["custody"]["ok"])
    def test_untrusted_binding_file(self):
        with tempfile.TemporaryFile() as f:self.assertIsNone(load_binding(f.fileno()))
if __name__=="__main__":unittest.main()
