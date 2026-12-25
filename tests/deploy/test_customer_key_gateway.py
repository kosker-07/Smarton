"""Actual TLS transport tests; no vault key, database or provider operation."""
import hashlib
import http.client
import json
import ssl
import tempfile
import threading
import sys
import unittest
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from internal.runtime import customer_key_gateway as g
from internal.runtime import customer_private_tls as tls
from internal.runtime.railway_customer_mtls_main import CustomerEdge

COOKIE='__Host-smarton-browser-session=fixture-session-token'
VIEW='a'*64
class Peer(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*_):pass
    def run(self):
        body=self.rfile.read(int(self.headers.get('Content-Length','0')))
        self.server.receipts.append((self.command,self.path,self.headers.get('Cookie'),self.headers.get('X-Smarton-Key-View'),body))
        if self.server.corrupt:payload=b'{"forbidden":"synthetic-key"}'
        elif self.path==g.STATUS:payload=json.dumps({'configured':False,'monthlyCapMinor':None,'viewTag':VIEW}).encode()
        elif self.path in g.WRITES:payload=b'{"configured":true}'
        else:payload=b'fixture page'
        self.send_response_only(200)
        self.send_header('Content-Type',g.PAGES.get(self.path,'application/json; charset=utf-8'))
        self.send_header('Content-Length',str(len(payload)))
        for k,v in {'cache-control':'no-store, private','pragma':'no-cache','x-content-type-options':'nosniff','x-frame-options':'DENY','referrer-policy':'no-referrer','cross-origin-resource-policy':'same-origin','content-security-policy':"default-src 'none'",'permissions-policy':'camera=()'}.items():self.send_header(k,v)
        self.send_header('Connection','close');self.end_headers();self.wfile.write(payload);self.close_connection=True
    do_GET=run;do_POST=run

class PeerServer(ThreadingHTTPServer):
    def handle_error(self,request,address):
        # Exact wrong-pin handshake closes before bytes; no credential logs.
        if not isinstance(sys.exc_info()[1],(BrokenPipeError,ConnectionResetError,ssl.SSLError)):super().handle_error(request,address)

class GatewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();old=tls.SNI;tls.SNI=g.SNI
        try:
            directory=Path(cls.tmp.name);server_ctx,cls.client_ctx,_=tls.tls_contexts(directory)
        finally:tls.SNI=old
        der=ssl.PEM_cert_to_DER_cert((directory/'server.pem').read_text());cls.pin=hashlib.sha256(der).hexdigest()
        cls.up=PeerServer(('127.0.0.1',8444),Peer);cls.up.receipts=[];cls.up.corrupt=False
        cls.up.socket=server_ctx.wrap_socket(cls.up.socket,server_side=True)
        threading.Thread(target=cls.up.serve_forever,daemon=True).start()
    @classmethod
    def tearDownClass(cls):cls.up.shutdown();cls.up.server_close();cls.tmp.cleanup()
    def setUp(self):
        self.up.receipts.clear();self.up.corrupt=False
        self.gateway=g.KeyGateway('127.0.0.1',self.client_ctx,self.pin)
        self.edge=CustomerEdge(('127.0.0.1',0),g.ORIGIN,9999,self.client_ctx,(),key_gateway=self.gateway)
        threading.Thread(target=self.edge.serve_forever,daemon=True).start()
    def tearDown(self):self.edge.shutdown();self.edge.server_close()
    def call(self,path,method='GET',headers=None,body=None):
        c=http.client.HTTPConnection('127.0.0.1',self.edge.server_port,timeout=5)
        try:
            h={'Host':g.HOST,'Cookie':COOKIE};h.update(headers or {})
            c.request(method,path,headers=h,body=body);r=c.getresponse();return r.status,r.read()
        finally:c.close()
    def post(self,**kw):
        headers={'Origin':g.ORIGIN,'Sec-Fetch-Site':'same-origin','Content-Type':'application/json','X-Smarton-Key-CSRF':'1','X-Smarton-Key-View':VIEW};headers.update(kw.get('headers',{}))
        return self.call(g.PREFIX+'rotate','POST',headers,kw.get('body',b'{"apiKey":"synthetic-only","monthlyCapMinor":100,"consent":true}'))
    def test_status_actual_tls(self):
        code,body=self.call(g.STATUS);self.assertEqual(code,200);self.assertFalse(json.loads(body)['configured']);self.assertEqual(len(self.up.receipts),1)
    def test_page(self):self.assertEqual(self.call(g.PREFIX),(200,b'fixture page'))
    def test_write_exact_bytes(self):
        self.assertEqual(self.post()[0],200);self.assertEqual(self.up.receipts[0][3],VIEW);self.assertIn(b'synthetic-only',self.up.receipts[0][4])
    def test_wrong_host(self):self.assertEqual(self.call(g.STATUS,headers={'Host':'other.example'})[0],421);self.assertFalse(self.up.receipts)
    def test_wrong_pin_no_bytes(self):
        self.gateway.pin='0'*64;self.assertEqual(self.post()[0],503);self.assertFalse(self.up.receipts)
    def test_wrong_route_no_fallback(self):
        for path in (g.PREFIX+'unknown',g.STATUS+'?x=1',g.PREFIX+'%72otate',g.PREFIX+'../status','/'+g.STATUS):
            with self.subTest(path=path):self.assertEqual(self.call(path)[0],404)
        self.assertFalse(self.up.receipts)
    def test_method(self):self.assertEqual(self.call(g.PREFIX+'rotate')[0],405);self.assertFalse(self.up.receipts)
    def test_cross_origin(self):self.assertEqual(self.post(headers={'Origin':'https://other.example'})[0],403);self.assertFalse(self.up.receipts)
    def test_no_csrf(self):self.assertEqual(self.post(headers={'X-Smarton-Key-CSRF':'0'})[0],403);self.assertFalse(self.up.receipts)
    def test_spoof(self):self.assertEqual(self.post(headers={'X-Tenant':'fake'})[0],400);self.assertFalse(self.up.receipts)
    def test_corrupt_response_no_secret(self):
        self.up.corrupt=True;code,body=self.post();self.assertEqual(code,503);self.assertNotIn(b'synthetic-key',body);self.assertEqual(len(self.up.receipts),1)
    def test_large_body(self):self.assertEqual(self.post(body=b'x'*16385)[0],400);self.assertFalse(self.up.receipts)
    def test_disabled_route(self):self.edge.key_gateway=None;self.assertEqual(self.call(g.STATUS)[0],404);self.assertFalse(self.up.receipts)
    def test_reader_route_not_forwarded(self):self.assertEqual(self.call('/health')[0],503);self.assertFalse(self.up.receipts)

if __name__=='__main__':unittest.main()
