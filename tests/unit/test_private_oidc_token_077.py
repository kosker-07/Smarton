"""Actual loopback TLS network tests; no production destination or credentials."""
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from internal.runtime import private_oidc_token as route

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_POST(self):
        n=int(self.headers.get('Content-Length','0'))
        body=self.rfile.read(n)
        self.server.received.append((self.path,self.headers.get('Host'),body))
        payload=b'{"id_token":"controlled-local-test-token"}'
        if self.server.redirect:
            self.send_response(302)
            self.send_header('Location','https://example.invalid/unapproved')
        else:self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(payload)))
        self.end_headers();self.wfile.write(payload)

def cert(root,name,hostname):
    key=root/(name+'.key');pem=root/(name+'.pem')
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1',
        '-keyout',str(key),'-out',str(pem),'-subj','/CN='+hostname,'-addext','subjectAltName=DNS:'+hostname],
        check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    return key,pem

class PrivateIdentityTokenTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)
        key,pem=cert(root,'approved','smarton-owner-idp.localhost')
        self.pem=pem.read_text();self.ctx=ssl.create_default_context(cadata=self.pem)
        self.server=http.server.HTTPServer(('127.0.0.1',0),Handler)
        self.server.received=[];self.server.redirect=False
        server_ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server_ctx.load_cert_chain(pem,key)
        self.server.socket=server_ctx.wrap_socket(self.server.socket,server_side=True)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.server.server_close);self.addCleanup(self.server.shutdown)
        self.port=self.server.server_address[1]
        # Tests call only the low-level exact-path transport with a local
        # loopback address. The deployable OwnerPrivateTokenRoute cannot
        # accept these test overrides and always selects fixed edge .4:443.
        self.payload=b'grant_type=authorization_code&code=local-fixture'
    def post(self,endpoint=route.TOKEN_ENDPOINT,context=None):
        return route._post_exact(endpoint,'127.0.0.1',self.port,context or self.ctx,self.payload)
    def test_actual_tls_exact_host_path_and_token(self):
        prior=socket.getaddrinfo
        def numeric_only(host,*args,**kwargs):
            self.assertEqual(host,'127.0.0.1')
            return prior(host,*args,**kwargs)
        with patch('socket.getaddrinfo',side_effect=numeric_only):
            raw=self.post()
        self.assertEqual(json.loads(raw),{'id_token':'controlled-local-test-token'})
        self.assertEqual(self.server.received,[('/token','smarton-owner-idp.localhost:8444',self.payload)])
    def test_ssrf_and_wrong_path_rejected_before_socket(self):
        for u in ('https://example.invalid/token','https://127.0.0.1/token',route.ISSUER+'/admin',
          route.TOKEN_ENDPOINT+'?next=https://example.invalid','https://smarton-owner-idp.localhost:444/token','https://smarton-owner-idp.localhost/token','http://smarton-owner-idp.localhost/token'):
            with self.subTest(u=u),patch('socket.create_connection',side_effect=AssertionError('must not connect')):
                with self.assertRaises(ValueError):self.post(u)
        self.assertEqual(self.server.received,[])
    def test_actual_redirect_refused_no_second_connection(self):
        self.server.redirect=True
        original=socket.create_connection
        with patch('socket.create_connection',wraps=original) as spy:
            with self.assertRaises(ValueError):self.post()
            self.assertEqual(spy.call_count,1)
        self.assertEqual(len(self.server.received),1)
    def test_actual_untrusted_tls_denied_before_http(self):
        _,foreign=cert(Path(self.temp.name),'foreign','wrong-idp.localhost')
        with self.assertRaises(ValueError):self.post(context=ssl.create_default_context(cadata=foreign.read_text()))
        self.assertEqual(self.server.received,[])
    def test_actual_trusted_certificate_for_wrong_host_denied(self):
        key,pem=cert(Path(self.temp.name),'wrong-host','wrong-idp.localhost')
        server=http.server.HTTPServer(('127.0.0.1',0),Handler)
        server.received=[];server.redirect=False
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(pem,key)
        server.socket=tls.wrap_socket(server.socket,server_side=True)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            with self.assertRaises(ValueError):
                route._post_exact(route.TOKEN_ENDPOINT,'127.0.0.1',server.server_address[1],
                                  ssl.create_default_context(cadata=pem.read_text()),self.payload)
            self.assertEqual(server.received,[])
        finally:server.shutdown();server.server_close()
    def test_insecure_context_rejected_before_socket(self):
        with patch('socket.create_connection',side_effect=AssertionError('must not connect')):
            with self.assertRaises(ValueError):self.post(context=ssl._create_unverified_context())
    def test_deployable_route_immutable_address_port_and_endpoint(self):
        r=route.OwnerPrivateTokenRoute(self.pem)
        with patch.object(route,'_post_exact',return_value=b'ok') as spy:
            self.assertEqual(r.post(route.TOKEN_ENDPOINT,self.payload),b'ok')
            self.assertEqual(spy.call_args.args[:3],(route.TOKEN_ENDPOINT,'172.29.241.4',443))
    def test_disabled_or_unapproved_policy_cannot_connect(self):
        p=SimpleNamespace(issuer=route.ISSUER,authorization_endpoint=route.AUTH_ENDPOINT,
                          token_endpoint=route.TOKEN_ENDPOINT,jwks_endpoint=route.JWKS_ENDPOINT)
        root=Path(self.temp.name)
        with self.assertRaises(ValueError):route.load_owner_private_route(p,env={},root=root)
        unrelated=SimpleNamespace(issuer='https://example.invalid',authorization_endpoint='https://example.invalid/authorize',
                         token_endpoint='https://example.invalid/token',jwks_endpoint='https://example.invalid/jwks')
        self.assertIsNone(route.load_owner_private_route(unrelated,env={},root=root))
        bad={'SMARTON_PRIVATE_IDP_ROUTE_ENABLE':'1','SMARTON_LOCAL_074_ENABLE':'1',
          'SMARTON_RUNTIME_PROFILE':'local','SMARTON_PROVIDER_MODE':'local_chatgpt',
          'SMARTON_DELIVERY_AUTHORIZED':'0','SMARTON_GA4_ENABLE':'0'}
        p.token_endpoint='https://example.invalid/token'
        with self.assertRaises(ValueError):route.load_owner_private_route(p,env=bad,root=root)
        p.token_endpoint=route.TOKEN_ENDPOINT
        with self.assertRaises(ValueError):route.load_owner_private_route(p,env={**bad,'SMARTON_RUNTIME_PROFILE':'production'},root=root)
        (root/route.CA.name).write_text(self.pem)
        with self.assertRaises(ValueError):route.load_owner_private_route(p,env={},root=root)

if __name__=='__main__':unittest.main()

