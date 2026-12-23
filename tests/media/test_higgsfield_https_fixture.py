"""Actual local TLS fixture; no provider DNS, credentials or production I/O."""
import os, ssl, socket, threading, time, subprocess, re, unittest
from dataclasses import replace
from internal.skills.higgsfield_https_fixture import (
    FixedHiggsfieldHTTPS, ResolvedFixtureCredential, FIXTURE_HOST, FIXTURE_SCOPE,
    FIXTURE_ACCOUNT_SHA, FIXTURE_OWNER_CAP_SHA, FIXTURE_AUTHORIZATION, FIXTURE_BODY, FIXTURE_IMAGE_SCOPE, FIXTURE_IMAGE_BODY,
)
from internal.skills.higgsfield_bounded_transport import BoundedMediaTransport
from internal.skills.higgsfield_transport import HiggsfieldAdapter, Brief, WireReply, MODEL_VIDEO, MODEL_IMAGE
from test_higgsfield_transport import Repo, body, complete, RID

def ephemeral_tls(name):
    # Linux CI fixture-only key material; never write private keys or print them.
    pem=subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN='+name,'-addext','subjectAltName=DNS:'+name,'-keyout','/dev/stdout','-out','/dev/stdout'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True).stdout
    pems=[re.search(b'-----BEGIN '+n+b'-----.*?-----END '+n+b'-----',pem,re.S).group()+b'\n' for n in (b'PRIVATE KEY',b'CERTIFICATE')]
    fds=[os.memfd_create('cr18-fixture') for _ in pems]
    try:
        for f,v in zip(fds,pems):os.write(f,v)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain('/proc/self/fd/'+str(fds[1]),'/proc/self/fd/'+str(fds[0]))
    finally:
        for f in fds:os.close(f)
    return ctx,pems[1].decode()

class Server:
    def __init__(self,ctx,reply=None,raw=None,handler=None,stall_handshake=False):
        self.listener=socket.socket();self.listener.bind(('127.0.0.1',0));self.listener.listen(1);self.listener.settimeout(2)
        self.port=self.listener.getsockname()[1];self.data=b'';self.connected=threading.Event();self.done=threading.Event();self.error=None;self.handshake=False
        self.reply=reply;self.raw=raw;self.handler=handler;self.ctx=ctx;self.stall_handshake=stall_handshake
        self.th=threading.Thread(target=self.run,daemon=True);self.th.start()
    def run(self):
        try:
            c,_=self.listener.accept();self.connected.set();c.settimeout(2)
            if self.stall_handshake:
                with c:
                    while c.recv(4096):pass
                return
            with self.ctx.wrap_socket(c,server_side=True) as s:
                self.handshake=True
                while b'\r\n\r\n' not in self.data:
                    v=s.recv(4096)
                    if not v:return
                    self.data+=v
                h,b=self.data.split(b'\r\n\r\n',1)
                n=int(re.search(br'(?im)^content-length: ([0-9]+)\r?$',h).group(1))
                while len(b)<n:
                    v=s.recv(4096)
                    if not v:return
                    self.data+=v;b+=v
                if self.handler:self.handler(s);return
                if self.raw:s.sendall(self.raw)
                elif self.reply is not None:
                    r=self.reply;s.sendall(b'HTTP/1.1 '+str(r.status).encode()+b' OK\r\nContent-Type: application/json\r\nContent-Length: '+str(len(r.body)).encode()+b'\r\nConnection: close\r\n\r\n'+r.body)
        except (OSError,ValueError) as e:self.error=type(e).__name__
        finally:self.listener.close();self.done.set()
    def finish(self):
        if not self.done.wait(3):raise AssertionError('fixture server thread stuck')
        self.th.join(1)

class SequenceServer:
    """Actual separate TLS connections for an ordered cancel/status lifecycle."""
    def __init__(self,ctx,responses):
        self.ctx=ctx;self.responses=responses;self.requests=[];self.error=None
        self.listener=socket.socket();self.listener.bind(('127.0.0.1',0));self.listener.listen(1);self.listener.settimeout(3)
        self.port=self.listener.getsockname()[1];self.done=threading.Event()
        self.th=threading.Thread(target=self.run,daemon=True);self.th.start()
    def run(self):
        try:
            for response in self.responses:
                c,_=self.listener.accept();c.settimeout(2)
                with self.ctx.wrap_socket(c,server_side=True) as s:
                    request=b''
                    while b'\r\n\r\n' not in request:
                        data=s.recv(4096)
                        if not data:raise ValueError('empty request')
                        request+=data
                    self.requests.append(request)
                    s.sendall(b'HTTP/1.1 '+str(response.status).encode()+b' OK\r\nContent-Type: application/json\r\nContent-Length: '+str(len(response.body)).encode()+b'\r\nConnection: close\r\n\r\n'+response.body)
        except (OSError,ValueError) as e:self.error=type(e).__name__
        finally:self.listener.close();self.done.set()
    def finish(self):
        if not self.done.wait(4):raise AssertionError('sequence server stuck')
        self.th.join(1)

class ShortRepo(Repo):
    def authorize_io(self,r,op):
        ok=super().authorize_io(r,op)
        if ok:
            k=(r.idempotency_key,r.revision);self.permits[k]=replace(self.permits[k],expiry_ms=int(time.time()*1000)+300)
        return ok

def resolver(s,d,**kw):
    values=dict(scope=s,account_sha256=FIXTURE_ACCOUNT_SHA,owner_cap_sha256=FIXTURE_OWNER_CAP_SHA,expires_at_ms=int(d.clock()*1000)+30000,authorization=FIXTURE_AUTHORIZATION,cap_current=True);values.update(kw)
    return ResolvedFixtureCredential(**values)

class ActualFixtureTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx,cls.ca=ephemeral_tls(FIXTURE_HOST);cls.wrong_ctx,cls.wrong_ca=ephemeral_tls('wrong.fixture.invalid')
    def setUp(self):self.brief=Brief(MODEL_VIDEO,'CR18 synthetic fixture only',5,'9:16')
    def server(self,**kw):
        kw.setdefault('ctx',self.ctx);srv=Server(**kw);self.addCleanup(srv.finish);return srv
    def adapter(self,repo,server,resolve=resolver,ca=None,**kw):
        t=BoundedMediaTransport(exchange=FixedHiggsfieldHTTPS(enabled=True,fixture_port=server.port,fixture_ca_pem=ca or self.ca,resolve_fixture=resolve),**kw)
        return HiggsfieldAdapter(repository=repo,send=t,allowed_models=frozenset({MODEL_IMAGE,MODEL_VIDEO}),output_hosts=frozenset({'cdn.example.invalid'}),retention_seconds=3600,enabled=True,clock=kw.get('clock',time.time))
    def test_submit_and_poll_actual_tls_private(self):
        repo=Repo();srv=self.server(reply=WireReply(200,body()));r=self.adapter(repo,srv).submit(FIXTURE_SCOPE,self.brief);srv.finish()
        self.assertEqual(r.request_id,RID);self.assertIn(b'POST /'+MODEL_VIDEO.encode()+b' HTTP/1.1',srv.data);self.assertIn(FIXTURE_AUTHORIZATION.encode(),srv.data);self.assertTrue(srv.data.endswith(FIXTURE_BODY))
        srv=self.server(reply=WireReply(200,complete()));r=self.adapter(repo,srv).poll(FIXTURE_SCOPE);srv.finish()
        self.assertEqual((r.state,r.observation.output_count),('completed',1));self.assertIn(b'GET /requests/'+RID.encode()+b'/status HTTP/1.1',srv.data);self.assertFalse(hasattr(r.observation,'output_urls'))
    def test_image_submit_poll_and_output_privacy_actual_tls(self):
        from datetime import datetime,timezone,timedelta
        repo=Repo();srv=self.server(reply=WireReply(200,body()));brief=Brief(MODEL_IMAGE,'CR18 synthetic fixture image only')
        r=self.adapter(repo,srv).submit(FIXTURE_IMAGE_SCOPE,brief);srv.finish()
        self.assertEqual(r.request_id,RID);self.assertIn(b'POST /'+MODEL_IMAGE.encode()+b' HTTP/1.1',srv.data);self.assertTrue(srv.data.endswith(FIXTURE_IMAGE_BODY))
        raw=body('completed',images=[{'url':'https://cdn.example.invalid/fixture-image.jpg'}],expires_at=(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
        srv=self.server(reply=WireReply(200,raw));r=self.adapter(repo,srv).poll(FIXTURE_IMAGE_SCOPE);srv.finish()
        self.assertEqual((r.state,r.observation.output_count),('completed',1));self.assertFalse(hasattr(r.observation,'output_urls'))
    def test_full_cancel_status_sequence_actual_tls_no_refund_claim(self):
        repo=Repo();srv=self.server(reply=WireReply(200,body()));self.assertEqual(self.adapter(repo,srv).submit(FIXTURE_SCOPE,self.brief).request_id,RID);srv.finish()
        srv=SequenceServer(self.ctx,[WireReply(200,body()),WireReply(202,b''),WireReply(200,body('canceled'))]);self.addCleanup(srv.finish)
        repo.stopped=True # known-request polling/cancel allowed, new submissions blocked
        r=self.adapter(repo,srv).cancel(FIXTURE_SCOPE);srv.finish()
        self.assertEqual((r.state,r.cost_settled),('canceled',False));self.assertIsNone(srv.error)
        self.assertEqual([x.split(b'\r\n',1)[0] for x in srv.requests],[b'GET /requests/'+RID.encode()+b'/status HTTP/1.1',b'POST /requests/'+RID.encode()+b'/cancel HTTP/1.1',b'GET /requests/'+RID.encode()+b'/status HTTP/1.1'])
    def test_wrong_ca_and_san_never_resolve(self):
        for ctx in (self.ctx,self.wrong_ctx):
            called=[];srv=self.server(ctx=ctx,reply=WireReply(200,body()));r=self.adapter(Repo(),srv,resolve=lambda s,d:called.append(s),ca=self.wrong_ca).submit(FIXTURE_SCOPE,self.brief);srv.finish()
            self.assertEqual(r.outcome,'UNKNOWN_EXTERNAL');self.assertEqual(called,[]);self.assertEqual(srv.data,b'')
    def test_cap_scope_expiry_and_stop_presend_no_http(self):
        for f in (lambda s,d:resolver(s,d,cap_current=False),lambda s,d:resolver(s,d,scope=replace(s,tenant='other')),lambda s,d:resolver(s,d,expires_at_ms=0)):
            srv=self.server(reply=WireReply(200,body()));r=self.adapter(Repo(),srv,resolve=f).submit(FIXTURE_SCOPE,self.brief);srv.finish();self.assertEqual(r.outcome,'UNKNOWN_EXTERNAL');self.assertTrue(srv.handshake);self.assertEqual(srv.data,b'')
        repo=Repo();srv=self.server(reply=WireReply(200,body()))
        def stop(s,d):repo.stopped=True;return resolver(s,d)
        r=self.adapter(repo,srv,resolve=stop).submit(FIXTURE_SCOPE,self.brief);srv.finish();self.assertEqual(r.outcome,'UNKNOWN_EXTERNAL');self.assertEqual(srv.data,b'')
    def test_only_fixture_scope_and_body_and_live_denied(self):
        for scope,brief in ((replace(FIXTURE_SCOPE,tenant='other'),self.brief),(FIXTURE_SCOPE,replace(self.brief,prompt='nonfixture'))):
            srv=self.server(reply=WireReply(200,body()));r=self.adapter(Repo(),srv).submit(scope,brief);self.assertEqual(r.outcome,'UNKNOWN_EXTERNAL');self.assertFalse(srv.connected.wait(.08))
        with self.assertRaises(ValueError):FixedHiggsfieldHTTPS(live=True)
    def test_chunked_redirect_and_duplicate_framing(self):
        payload=body();raw=b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n'+hex(len(payload))[2:].encode()+b'\r\n'+payload+b'\r\n0\r\n\r\n'
        srv=self.server(raw=raw);self.assertEqual(self.adapter(Repo(),srv).submit(FIXTURE_SCOPE,self.brief).request_id,RID);srv.finish()
        for raw in (b'HTTP/1.1 302 Found\r\nLocation: https://other.invalid/\r\nContent-Length: 0\r\n\r\n',b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}'):
            srv=self.server(raw=raw);self.assertEqual(self.adapter(Repo(),srv).submit(FIXTURE_SCOPE,self.brief).outcome,'UNKNOWN_EXTERNAL');srv.finish()
    def test_stalled_handshake_deadline(self):
        srv=self.server(stall_handshake=True);called=[];t=time.monotonic();r=self.adapter(ShortRepo(),srv,resolve=lambda s,d:called.append(s)).submit(FIXTURE_SCOPE,self.brief);elapsed=time.monotonic()-t;srv.finish()
        self.assertEqual(r.outcome,'UNKNOWN_EXTERNAL');self.assertFalse(called);self.assertLess(elapsed,1.3);self.assertTrue(srv.connected.is_set());self.assertIsNone(srv.error);self.assertLess(time.monotonic()-t,1.3)
    def test_resolver_blocked_socket_closes_before_callback_exit(self):
        release=threading.Event();entered=threading.Event();exited=threading.Event()
        def stuck(s,d):
            entered.set();release.wait(3);exited.set();return resolver(s,d)
        srv=self.server(reply=WireReply(200,body()));t=time.monotonic()
        try:
            r=self.adapter(ShortRepo(),srv,resolve=stuck).submit(FIXTURE_SCOPE,self.brief);elapsed=time.monotonic()-t;srv.finish()
            self.assertEqual(r.outcome,'UNKNOWN_EXTERNAL');self.assertTrue(entered.is_set());self.assertFalse(exited.is_set());self.assertEqual(srv.data,b'');self.assertLess(elapsed,1.3);self.assertIn(srv.error,(None,'SSLEOFError','ConnectionResetError'));self.assertLess(time.monotonic()-t,1.3)
        finally:release.set()
        self.assertTrue(exited.wait(2))
    def test_slow_body_and_wall_jump_close_actual_socket(self):
        for jump_wall in (False,True):
            sent=threading.Event();closed=threading.Event();jump=[0.0];clock=lambda:time.time()+jump[0]
            def drip(s):
                s.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 300\r\n\r\n{');sent.set()
                if jump_wall:jump[0]=60.0
                try:
                    if s.recv(1)==b'':closed.set()
                except TimeoutError:pass  # a peer read timeout is not evidence of close
                except (ssl.SSLError,OSError):closed.set()
            srv=self.server(handler=drip);t=time.monotonic();r=self.adapter(Repo() if jump_wall else ShortRepo(),srv,clock=clock).submit(FIXTURE_SCOPE,self.brief);elapsed=time.monotonic()-t;srv.finish()
            self.assertEqual(r.outcome,'UNKNOWN_EXTERNAL');self.assertTrue(sent.is_set());self.assertTrue(closed.is_set());self.assertLess(elapsed,1.3);self.assertLess(time.monotonic()-t,1.3)

if __name__=='__main__':unittest.main()
