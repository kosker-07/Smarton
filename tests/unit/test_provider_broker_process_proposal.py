"""Disposable root supervisor for actual distinct-UID provider broker peers.
No real credential, canonical DB authority, real provider, or production route.
The worker's test seccomp filter denies non-AF_UNIX new sockets. No network
descriptors are inherited by worker; provisioner must enforce equivalent
production isolation separately. The broker uses prior literal TLS proof.
"""
from dataclasses import asdict,replace
import ctypes,errno,os,socket,sys,tempfile,time,unittest,subprocess,secrets,json
from pathlib import Path
from internal.runtime.provider_broker_process_proposal import (
    ProviderPeerBinding,ProviderBrokerServer,BrokerWorkerTransport,CanonicalProviderBrokerAdapter,_wire
)
from internal.runtime.gm_metadata_peer_proposal import _start_ticks
from internal.runtime.provider_transport_broker_proposal import TrustedProviderTransportBrokerProposal,exact_request_shape_sha256
from internal.skills.deepseek_strategy_transport import _payload
from test_provider_transport_broker_proposal import FixtureAuthority,LocalFixture,Clock,request_at,h

WORKER=42041
BROKER=42042

def drop(uid,*,group=None,supplementary=()):
    os.setgroups(list(supplementary));os.setgid(uid if group is None else group);os.setuid(uid)

def restrict_new_sockets():
    # Real Linux seccomp fixture: all nonlocal socket/socketpair creation
    # blocked. No worker provider DNS/IP socket. No inherited IP sockets.
    lib=ctypes.CDLL('libseccomp.so.2',use_errno=True)
    class ArgCmp(ctypes.Structure):
        _fields_=[('arg',ctypes.c_uint),('op',ctypes.c_int),('datum_a',ctypes.c_uint64),('datum_b',ctypes.c_uint64)]
    lib.seccomp_init.argtypes=[ctypes.c_uint32];lib.seccomp_init.restype=ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p];lib.seccomp_syscall_resolve_name.restype=ctypes.c_int
    lib.seccomp_rule_add_array.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint,ctypes.POINTER(ArgCmp)]
    lib.seccomp_load.argtypes=[ctypes.c_void_p];lib.seccomp_release.argtypes=[ctypes.c_void_p]
    ctx=lib.seccomp_init(0x7fff0000)
    if not ctx:raise RuntimeError('seccomp init')
    try:
        cmp=ArgCmp(0,1,socket.AF_UNIX,0) # SCMP_CMP_NE; forbid non-AF_UNIX domain
        for name in (b'socket',b'socketpair'):
            if lib.seccomp_rule_add_array(ctx,0x00050000|errno.EPERM,lib.seccomp_syscall_resolve_name(name),1,ctypes.byref(cmp))!=0:raise RuntimeError('seccomp rule')
        if lib.seccomp_load(ctx)!=0:raise RuntimeError('seccomp load')
    finally:lib.seccomp_release(ctx)

def denied_internet():
    out=[]
    for af in (socket.AF_INET,socket.AF_INET6):
        try:
            test=socket.socket(af,socket.SOCK_STREAM);test.close()
        except OSError as exc:out.append(exc.errno==errno.EPERM)
        else:out.append(False)
    return all(out)

def report(fd,side,values):
    os.write(fd,_wire(dict(side=side,**values))+b'\n')

def round_trip(mode):
    assert os.geteuid()==0
    now=int(time.time());req=request_at(now);clock=Clock(now)
    # Root's offline fictional plan (no credential included).
    static=FixtureAuthority(req,clock).launch
    with tempfile.TemporaryDirectory() as td:
        os.chmod(td,0o755);root=Path(td);endpoint=root/'endpoint';private=root/'private'
        endpoint.mkdir(mode=0o711);private.mkdir(mode=0o700)
        os.chown(endpoint,BROKER,BROKER);os.chown(private,BROKER,BROKER)
        # A fictional root-owned 0440 marker (not any real secret)
        # demonstrates the actual inherited broker-group exposure.
        group_marker=root/'fixture-group-only'
        group_marker.write_bytes(b'fixture-group-marker')
        os.chown(group_marker,0,BROKER);os.chmod(group_marker,0o440)
        cert=root/'cert.pem';certkey=root/'fixture-key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1','-keyout',str(certkey),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        os.chown(certkey,BROKER,BROKER);os.chmod(certkey,0o600)
        binding=root/'binding';write=os.open(str(binding),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);read=os.open(str(binding),os.O_RDONLY)
        start_r,start_w=os.pipe();ready_r,ready_w=os.pipe();ack_r,ack_w=os.pipe();result_r,result_w=os.pipe()
        def child(side):
            try:
                os.close(write);os.close(start_w);os.close(result_r)
                uid=BROKER if side=='broker' else WORKER
                drop(uid,group=(BROKER if mode=='worker_primary_group' and side=='worker' else None),
                     supplementary=((BROKER,) if mode=='worker_supplementary_group' and side=='worker' else
                                    (WORKER,) if mode=='broker_supplementary_group' and side=='broker' else ()))
                os.read(start_r,1)
                if side=='broker':
                    os.close(ready_r);os.close(ack_w)
                    secret=secrets.token_urlsafe(32)
                    fd=os.open(private/'fixture-decrypt',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.write(fd,secret.encode());os.close(fd)
                    gateway=FixtureAuthority(req,clock,secret=secret)
                    if mode=='revoked':gateway.on_handshake=lambda:setattr(gateway,'revoked',True)
                    listener=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                    listener.bind(str(endpoint/'sock'));os.chmod(endpoint/'sock',0o666);listener.listen(1);listener.settimeout(20)
                    with LocalFixture(cert,certkey,gateway) as wire:
                        os.write(ready_w,b'y');conn,_=listener.accept();listener.close()
                        adapter=TrustedProviderTransportBrokerProposal(gateway,wire,True,clock)
                        ok=ProviderBrokerServer(read,adapter=adapter,enabled=(mode!='server_off'),clock=clock).serve_once(conn)
                        conn.close()
                        report(result_w,side,dict(ok=ok,key_reads=gateway.secret_reads,handshakes=gateway.handshakes,bodies=gateway.bodies,bearer=gateway.bearer_verified,terminal=gateway.finished))
                        os.read(ack_r,1) # keep authenticated PID alive through worker response validation
                else:
                    os.close(ready_w);os.close(ack_r)
                    restrict_new_sockets()
                    ip_block=denied_internet()
                    os.read(ready_r,1)
                    try:(private/'fixture-decrypt').read_bytes();private_block=False
                    except PermissionError:private_block=True
                    try:certkey.read_bytes();tls_key_block=False
                    except PermissionError:tls_key_block=True
                    try:group_reachable=group_marker.read_bytes()==b'fixture-group-marker'
                    except PermissionError:group_reachable=False
                    conn=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);conn.connect(str(endpoint/'sock'))
                    if mode=='malformed':
                        conn.send(b'{"kind":"x","kind":"y"}');conn.close();outcome='MALFORMED';safe=False
                    else:
                        target=replace(req,request_sha256=h('forged worker request')) if mode=='forged' else req
                        reply=BrokerWorkerTransport(read,conn,enabled=(mode!='worker_off'),clock=clock)(target)
                        conn.close()
                        outcome=reply.outcome;safe=reply.raw_reply==b'{"draft":"safe fictional text"}'
                    report(result_w,side,dict(outcome=outcome,safe=safe,ip_block=ip_block,private_block=private_block,tls_key_block=tls_key_block,group_reachable=group_reachable))
                    os.write(ack_w,b'y')
                os._exit(0)
            except Exception as exc:
                report(result_w,side,dict(error=type(exc).__name__));os._exit(1)
        bp=os.fork()
        if bp==0:child('broker')
        wp=os.fork()
        if wp==0:child('worker')
        for fd in (start_r,ready_r,ready_w,ack_r,ack_w,result_w,read):os.close(fd)
        b=ProviderPeerBinding(WORKER if mode!='wrong_uid' else WORKER+1,wp,_start_ticks(wp),BROKER,bp,_start_ticks(bp),
            static.key.tenant,static.key.subject,static.key.worker_actor,static.key.job_id,static.key.lease_generation,
            static.launch_sha256,static.epoch,static.request_sha256,static.payload_sha256,static.request_shape_sha256,static.expires_at)
        os.write(write,_wire(asdict(b)));os.fchmod(write,0o400);os.close(write)
        os.write(start_w,b'yy');os.close(start_w)
        raw=b''
        while True:
            chunk=os.read(result_r,4096)
            if not chunk:break
            raw+=chunk
        os.close(result_r)
        codes=[os.waitpid(p,0)[1] for p in (bp,wp)]
        reports={x['side']:x for x in map(json.loads,raw.splitlines())}
        if codes!=[0,0] or set(reports)!= {'worker','broker'}:raise AssertionError(reports)
        return reports

class ActualPrivatePeer(unittest.TestCase):
    def checked(self,mode):
        r=round_trip(mode)
        self.assertTrue(r['worker']['ip_block'] and r['worker']['private_block'] and r['worker']['tls_key_block'])
        return r
    def test_actual_separate_uid_tls_and_worker_network_denied(self):
        r=self.checked('success');self.assertEqual((r['worker']['outcome'],r['worker']['safe']),('COMPLETE',True))
        self.assertEqual((r['broker']['ok'],r['broker']['key_reads'],r['broker']['handshakes'],r['broker']['bodies'],r['broker']['bearer']),(True,1,1,1,True))
    def test_wrong_bound_uid_no_broker_key(self):
        r=self.checked('wrong_uid');self.assertEqual(r['worker']['outcome'],'NOT_SENT');self.assertEqual(r['broker']['key_reads'],0)
    def test_forged_request_no_broker_key(self):
        r=self.checked('forged');self.assertEqual(r['worker']['outcome'],'NOT_SENT');self.assertEqual(r['broker']['key_reads'],0)
    def test_worker_default_off_no_broker_key(self):
        r=self.checked('worker_off');self.assertEqual(r['worker']['outcome'],'NOT_SENT');self.assertEqual(r['broker']['key_reads'],0)
    def test_broker_default_off_no_key(self):
        r=self.checked('server_off');self.assertIn(r['worker']['outcome'],('UNKNOWN','NOT_SENT'));self.assertEqual(r['broker']['key_reads'],0)
    def test_malformed_duplicate_wire_no_key(self):
        r=self.checked('malformed');self.assertFalse(r['broker']['ok']);self.assertEqual(r['broker']['key_reads'],0)
    def test_revoked_after_actual_TLS_no_provider_bytes(self):
        r=self.checked('revoked');self.assertEqual(r['worker']['outcome'],'NOT_SENT');self.assertEqual((r['broker']['handshakes'],r['broker']['bodies']),(1,0))
    def test_worker_primary_gid_of_broker_denied_before_key(self):
        r=self.checked('worker_primary_group')
        self.assertTrue(r['worker']['group_reachable'])
        self.assertEqual((r['worker']['outcome'],r['broker']['key_reads'],r['broker']['bodies']),('NOT_SENT',0,0))
    def test_worker_supplementary_broker_group_denied_before_key(self):
        r=self.checked('worker_supplementary_group')
        self.assertTrue(r['worker']['group_reachable'])
        self.assertEqual((r['worker']['outcome'],r['broker']['key_reads'],r['broker']['bodies']),('NOT_SENT',0,0))
    def test_broker_supplementary_worker_group_denied_before_key(self):
        r=self.checked('broker_supplementary_group')
        self.assertFalse(r['worker']['group_reachable'])
        self.assertEqual((r['worker']['outcome'],r['broker']['key_reads'],r['broker']['bodies']),('NOT_SENT',0,0))
    def test_real_product_adapter_default_off_no_gateway(self):
        self.assertEqual(CanonicalProviderBrokerAdapter().execute_bound(request_at(int(time.time())),None,lambda:True).outcome,'NOT_SENT')
        self.assertEqual(CanonicalProviderBrokerAdapter(enabled=True).execute_bound(request_at(int(time.time())),None,lambda:True).outcome,'NOT_SENT')

if __name__=='__main__':unittest.main(verbosity=2)
