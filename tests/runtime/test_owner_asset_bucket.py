import hashlib,http.client,io,json,ssl,struct,unittest,zlib,socket,subprocess,tempfile,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from datetime import datetime,timezone
from internal.runtime.owner_asset_store import ASSETS,BUCKET_ENV,load_bucket_store,fetch_s3_object,sign_get

def chunk(kind,data):return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data)&0xffffffff)
PNG=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>II5B',1,1,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0\0\0\0'))+chunk(b'IEND',b'')
def manifest(*names):return json.dumps({'version':1,'assets':[{'id':n,'size':len(PNG),'sha256':hashlib.sha256(PNG).hexdigest()} for n in names]})
def env():return dict(zip(BUCKET_ENV,('test-bucket-123','https://t3.storageapi.dev','auto','fakeaccess1234','fakesecret1234')))
class Sock:
    def shutdown(self,*a):pass
class Response:
    def __init__(self,status=200,heads=None,data=PNG):
        self.status=status;self.heads=heads if heads is not None else [('Content-Length',str(len(PNG))),('Content-Type','image/png')];self.io=io.BytesIO(data);self.closed=False
    def getheaders(self):return self.heads
    def read1(self,n):return self.io.read(n)
    def read(self,n):return self.io.read(n)
    def close(self):self.closed=True
class Connection:
    def __init__(self,host,timeout,context,response):
        self.host=host;self.response=response;self.sock=Sock();self.calls=[];self.closed=False
        assert context.verify_mode==ssl.CERT_REQUIRED and context.check_hostname
    def connect(self):pass
    def request(self,*args,**kwargs):self.calls.append((args,kwargs))
    def getresponse(self):return self.response
    def close(self):self.closed=True

class BucketTest(unittest.TestCase):
    def test_inventory_and_closed_defaults(self):
        self.assertEqual(load_bucket_store(None,{}).metadata(),[])
        for bad in ({},dict(env(),SMARTON_OWNER_ASSET_S3_ENDPOINT='https://t3.storageapi.dev.evil.test'),dict(env(),SMARTON_OWNER_ASSET_S3_ENDPOINT='http://t3.storageapi.dev'),dict(env(),SMARTON_OWNER_ASSET_S3_BUCKET='bucket.example'),dict(env(),SMARTON_OWNER_ASSET_S3_REGION='us-east-1')):
            with self.assertRaises(ValueError):load_bucket_store(manifest('logo'),bad,fetch=lambda *a:self.fail('unexpected network'))
        with self.assertRaises(ValueError):load_bucket_store(None,env(),fetch=lambda *a:self.fail('unexpected network'))
    def test_fixed_keys_and_integrity(self):
        calls=[];e=env()
        def get(*args):calls.append(args);return PNG
        store=load_bucket_store(manifest('logo','banner_2'),e,fetch=get)
        self.assertEqual(e,{});self.assertEqual([x[1] for x in calls],['logo.png','banner_2.png']);self.assertEqual(calls[0][0],'test-bucket-123.t3.storageapi.dev');self.assertEqual(store.get('logo').body,PNG)
        with self.assertRaises(ValueError):load_bucket_store(manifest('logo'),env(),fetch=lambda *a:b'altered')
        with self.assertRaises(ValueError):load_bucket_store(manifest('../other'),env(),fetch=get)
    def test_signed_get_and_no_redirect(self):
        c=[]
        def run(r):
            def factory(*a,**k):obj=Connection(*a,**k,response=r);c.append(obj);return obj
            return fetch_s3_object('test-bucket-123.t3.storageapi.dev','logo.png','fakeaccess1234','fakesecret1234','auto',len(PNG),'image/png',connection_factory=factory,now=datetime(2026,12,24,tzinfo=timezone.utc))
        self.assertEqual(run(Response()),PNG)
        method,kwargs=c[0].calls[0];self.assertEqual(method,('GET','/logo.png'));self.assertNotIn('fakesecret1234',repr(kwargs));self.assertEqual(kwargs['headers']['x-amz-date'],'20261224T000000Z');self.assertTrue(c[0].closed and c[0].response.closed)
        for r in (Response(302,[('Location','https://evil.test/')]),Response(403),Response(heads=[('Content-Length',str(len(PNG)))]),Response(heads=[('Content-Length',str(len(PNG))),('Content-Length',str(len(PNG))),('Content-Type','image/png')]),Response(heads=[('Content-Length',str(len(PNG))),('Content-Type','image/png'),('Content-Encoding','gzip')]),Response(data=PNG[:-1])):
            with self.assertRaisesRegex(ValueError,'asset bucket GET rejected'):run(r)
            self.assertEqual(len(c[-1].calls),1);self.assertTrue(c[-1].closed and r.closed)
    def test_real_tls_transfer_and_absolute_cutoff(self):
        target='test-bucket-123.t3.storageapi.dev'
        requests=[];slow=[False]
        class Handler(BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*a):pass
            def do_GET(self):
                requests.append((self.path,self.headers.get('Host'),self.headers.get('Authorization')))
                self.send_response(200);self.send_header('Content-Length',str(len(PNG)));self.send_header('Content-Type','image/png');self.send_header('Connection','close');self.end_headers()
                try:
                    if slow[0]:
                        for b in PNG:self.wfile.write(bytes([b]));self.wfile.flush();time.sleep(0.08)
                    else:self.wfile.write(PNG)
                except OSError:pass
        with tempfile.TemporaryDirectory() as d:
            cert=Path(d)/'cert.pem';key=Path(d)/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+target,'-addext','subjectAltName=DNS:'+target,'-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            class LocalConnection(http.client.HTTPSConnection):
                def connect(self):
                    self.sock=socket.create_connection(('127.0.0.1',server.server_port),self.timeout)
                    self.sock=self._context.wrap_socket(self.sock,server_hostname=self.host)
            def factory(host,timeout,context):
                self.assertEqual(host,target);context.load_verify_locations(cafile=cert)
                return LocalConnection(host,timeout=timeout,context=context)
            def run():return fetch_s3_object(target,'logo.png','fakeaccess1234','fakesecret1234','auto',len(PNG),'image/png',connection_factory=factory,now=datetime(2026,12,24,tzinfo=timezone.utc))
            try:
                self.assertEqual(run(),PNG);self.assertEqual(requests[0][:2],('/logo.png',target));self.assertIn('AWS4-HMAC-SHA256 Credential=fakeaccess1234/',requests[0][2])
                slow[0]=True;t=time.monotonic()
                with patch('internal.runtime.owner_asset_store.S3_OBJECT_TIMEOUT',0.30):
                    with self.assertRaisesRegex(ValueError,'asset bucket GET rejected'):run()
                self.assertLess(time.monotonic()-t,1.0)
            finally:server.shutdown();server.server_close();thread.join()
    def test_signature_fixed_vector(self):
        now=datetime(2026,12,24,tzinfo=timezone.utc)
        header=sign_get('test-bucket-123.t3.storageapi.dev','logo.png','fakeaccess1234','fakesecret1234','auto',now)['Authorization']
        self.assertEqual(header,'AWS4-HMAC-SHA256 Credential=fakeaccess1234/20261224/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=f37b715fc6f6273817c7ad0d63758e56e9c550db8230865d7df5a644699c14f2')
        with self.assertRaises(ValueError):sign_get('test-bucket-123.t3.storageapi.dev','../evil','fakeaccess1234','fakesecret1234','auto',now)
if __name__=='__main__':unittest.main()
