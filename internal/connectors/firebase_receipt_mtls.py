"""Fixed private receipt-only mTLS path; no provider credentials in owner app."""
import hashlib,hmac,http.client,json,re,socket,ssl,threading,os,time,stat
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from .firebase_owner_projection import status
from internal.contracts.provider_response import json_body_length,verified_body
HOST='smarton-firebase-receipt.railway.internal';PORT=8443;PATH='/internal/firebase-project-receipt';CLIENT_TIMEOUT=3
HEX=re.compile('[a-f0-9]{64}',re.ASCII)
def _pin(sock,expected):
    der=sock.getpeercert(binary_form=True)
    return bool(der and hmac.compare_digest(hashlib.sha256(der).hexdigest(),expected))
def _context(ctx,server=False):
    return isinstance(ctx,ssl.SSLContext) and ctx.verify_mode==ssl.CERT_REQUIRED and ctx.minimum_version>=ssl.TLSVersion.TLSv1_2 and (ctx.protocol==ssl.PROTOCOL_TLS_SERVER if server else ctx.protocol==ssl.PROTOCOL_TLS_CLIENT and ctx.check_hostname)
class ReceiptHandler(BaseHTTPRequestHandler):
    timeout=3
    def log_message(self,*args):pass
    def _reply(self,code,body=b''):
        self.send_response_only(code);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('Connection','close');self.end_headers()
        if body:self.wfile.write(body)
        self.close_connection=True
    def do_GET(self):
        if not _pin(self.connection,self.server.client_pin):return self._reply(403)
        if self.path!=PATH or self.headers.get_all('Host')!=[HOST] or any(self.headers.get_all(x) for x in ('Transfer-Encoding','Authorization','Cookie','Expect','Content-Type')) or (self.headers.get_all('Content-Length') or []) not in ([],['0']):return self._reply(400)
        return self._reply(200,json.dumps(status(self.server.reader),separators=(',',':')).encode('ascii'))
    def do_POST(self):self._reply(405)
    do_HEAD=do_POST;do_PUT=do_POST;do_DELETE=do_POST;do_PATCH=do_POST
class ReceiptServer(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,bind,ctx,client_pin,reader):
        if not _context(ctx,True) or type(client_pin) is not str or not HEX.fullmatch(client_pin) or not callable(reader):raise ValueError('receipt configuration')
        self.ctx=ctx;self.client_pin=client_pin;self.reader=reader;self.slots=threading.BoundedSemaphore(4)
        super().__init__(bind,ReceiptHandler)
    def handle_error(self,request,address):pass
    def get_request(self):
        raw,addr=super().get_request();raw.settimeout(3)
        try:return self.ctx.wrap_socket(raw,server_side=True),addr
        except BaseException:raw.close();raise
    def process_request(self,req,addr):
        if not self.slots.acquire(blocking=False):self.shutdown_request(req);return
        try:super().process_request(req,addr)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,req,addr):
        try:super().process_request_thread(req,addr)
        finally:self.slots.release()
def receipt_tls_context(root):
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);fds=[]
    try:
        st=os.fstat(d)
        if st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError('firebase receipt directory')
        expected=('ca.pem','client.crt','client.key')
        if set(os.listdir(d))!=set(expected):raise ValueError('firebase receipt inventory')
        for name in expected:
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=d);fds.append(fd);st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o400:raise ValueError('firebase receipt file')
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ca,cert,key=('/proc/self/fd/'+str(fd) for fd in fds);ctx.load_verify_locations(cafile=ca);ctx.load_cert_chain(cert,key)
        return ctx
    finally:
        for fd in fds:os.close(fd)
        os.close(d)
class ReceiptClient:
    def __init__(self,ctx,server_pin):
        if not _context(ctx) or type(server_pin) is not str or not HEX.fullmatch(server_pin):raise ValueError('receipt configuration')
        self.ctx=ctx;self.pin=server_pin
    def __call__(self):
        deadline=time.monotonic()+CLIENT_TIMEOUT;c=http.client.HTTPSConnection(HOST,PORT,context=self.ctx,timeout=CLIENT_TIMEOUT);r=watch=timer=None
        try:
            c.connect()
            if c.sock is None or time.monotonic()>=deadline or not _pin(c.sock,self.pin):return None
            watch=socket.socket(fileno=os.dup(c.sock.fileno()))
            def interrupt():
                try:watch.shutdown(socket.SHUT_RDWR)
                except OSError:pass
            timer=threading.Timer(max(0,deadline-time.monotonic()),interrupt);timer.daemon=True;timer.start()
            if time.monotonic()>=deadline:return None
            c.request('GET',PATH,headers={'Host':HOST,'Accept':'application/json','Accept-Encoding':'identity','Connection':'close'})
            r=c.getresponse()
            if r.status!=200:return None
            length=json_body_length(r,2048);out=verified_body(r.read(2049),length,2048)
            if time.monotonic()>=deadline:return None
            return json.loads(out)
        except Exception:return None
        finally:
            if timer is not None:timer.cancel()
            if watch is not None:watch.close()
            if r is not None:r.close()
            c.close()
def main():
    from .firebase_private_operator import _protected_path,inspect
    root='/run/smarton-firebase-receipt'
    def file(name):
        path=root+'/'+name;s=os.lstat(path)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o400:raise ValueError('private receipt configuration')
        return path
    try:
        if os.environ.get('SMARTON_FIREBASE_RECEIPT_SERVE')!='1':raise ValueError('disabled')
        st=os.lstat(root)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError('private receipt configuration')
        with open(file('owner-client.sha256'),encoding='ascii') as source:pin=source.read(66).strip()
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=file('ca.pem'));ctx.load_cert_chain(file('server.crt'),file('server.key'));dbpath=_protected_path()
        class IPv6ReceiptServer(ReceiptServer):address_family=socket.AF_INET6
        with IPv6ReceiptServer(('::',PORT),ctx,pin,lambda:inspect(dbpath)) as server:server.serve_forever()
    except Exception:return 2
    return 0
if __name__=='__main__':raise SystemExit(main())
