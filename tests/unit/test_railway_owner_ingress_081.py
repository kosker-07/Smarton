import hashlib
import http.client
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.runtime import railway_owner_ingress_081 as gw
from internal.runtime import railway_owner_oidc_token_081 as oidc
from internal.runtime.public_oidc import ProviderPolicy,PinnedTokenExchange

def openssl(*args):
    subprocess.run(['openssl',*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def certs(root):
    ca=root/'ca.pem';key=root/'ca.key'
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',key,'-out',ca,'-subj','/CN=Disposable Root',
       '-addext','basicConstraints=critical,CA:TRUE')
    result={}
    for name,host,usage in [('public',gw.PANEL_HOST,'serverAuth'),('private','private.localhost','serverAuth'),
         ('gateway','gateway.localhost','clientAuth'),('rogue','rogue.localhost','clientAuth')]:
        k=root/(name+'.key');q=root/(name+'.csr');p=root/(name+'.pem');ext=root/(name+'.ext')
        ext.write_text('subjectAltName=DNS:'+host+'\nextendedKeyUsage='+usage+'\nbasicConstraints=CA:FALSE\n')
        openssl('req','-new','-newkey','rsa:2048','-nodes','-keyout',k,'-out',q,'-subj','/CN='+host)
        openssl('x509','-req','-in',q,'-CA',ca,'-CAkey',key,'-CAcreateserial','-days','1','-out',p,'-extfile',ext)
        result[name]=(p,k)
    return ca,result

def server_ctx(pair,ca=None):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(*pair)
    if ca:ctx.load_verify_locations(cafile=ca);ctx.verify_mode=ssl.CERT_REQUIRED
    return ctx

def client_ctx(ca,pair=None):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.load_verify_locations(cafile=ca)
    if pair:ctx.load_cert_chain(*pair)
    return ctx

class VerifiedTransport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.ca,cls.pairs=certs(Path(cls.tmp.name))
        cls.seen=[]
        def app(env,start):
            cls.seen.append((env.get('wsgi.url_scheme'),env.get('HTTP_HOST'),env.get('smarton.gateway.peer_verified'),
                 env.get('HTTP_X_FORWARDED_PROTO'),env.get('HTTP_X_SMARTON_GATEWAY'),env.get('HTTP_COOKIE'),env.get('QUERY_STRING')))
            b=json.dumps({'authenticated':False,'fixture':True}).encode()
            start('200 OK',[('Content-Length',str(len(b))),('Content-Type','application/json')]);return [b]
        pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cls.pairs['gateway'][0].read_text())).hexdigest()
        cls.app=gw.PrivateApp(('127.0.0.1',0),server_ctx(cls.pairs['private'],cls.ca),pin,app,{'/customer/main.mjs'})
        cls.edge=gw.PublicGateway(('127.0.0.1',0),server_ctx(cls.pairs['public']),app_address='127.0.0.1',
          app_port=cls.app.server_address[1],app_sni='private.localhost',app_tls=client_ctx(cls.ca,cls.pairs['gateway']),assets={'/customer/main.mjs'})
        for srv in (cls.app,cls.edge):threading.Thread(target=srv.serve_forever,daemon=True).start()
    @classmethod
    def tearDownClass(cls):
        for srv in (cls.edge,cls.app):srv.shutdown();srv.server_close()
        cls.tmp.cleanup()
    def request(self,path='/v1/session/status',host=gw.PANEL_HOST,headers=None,private=False,pair=None):
        srv=self.app if private else self.edge
        c=gw.NumericHTTPS('127.0.0.1',srv.server_address[1],'private.localhost' if private else gw.PANEL_HOST,client_ctx(self.ca,pair))
        try:
            c.request('GET',path,headers={'Host':host,**(headers or {})})
            r=c.getresponse();b=r.read();return r.status,b
        finally:c.close()
    def test_actual_verified_gateway_path_strips_spoof(self):
        before=len(self.seen)
        code,b=self.request(headers={'X-Forwarded-Proto':'http','X-Smarton-Gateway':'forged','Cookie':'test=fixture'})
        self.assertEqual(code,200);self.assertFalse(json.loads(b)['authenticated'])
        self.assertEqual(self.seen[before:], [('https',gw.PANEL_HOST,True,None,None,'test=fixture','')])
    def test_wrong_host_and_unsafe_routes_never_reach_app(self):
        before=len(self.seen)
        self.assertEqual(self.request(host='wrong.example')[0],421)
        for p in ('/v1/jobs','/v1/admin/provider-key/status','/customer/%2e%2e/admin','/v1/session/status?x=1','/v1/session/logout'):
            self.assertEqual(self.request(path=p)[0],404)
        self.assertEqual(len(self.seen),before)
    def test_direct_without_valid_gateway_cert_and_wrong_pinned_cert(self):
        before=len(self.seen)
        with self.assertRaises((ssl.SSLError,ConnectionResetError,http.client.RemoteDisconnected)):
            self.request(private=True,headers={'X-Forwarded-Proto':'https','X-Smarton-Gateway':'true'})
        self.assertEqual(self.request(private=True,pair=self.pairs['rogue'],headers={'X-Smarton-Gateway':'true'})[0],403)
        self.assertEqual(len(self.seen),before)
    def test_real_direct_pinned_peer_wrong_host_denied(self):
        before=len(self.seen)
        self.assertEqual(self.request(private=True,pair=self.pairs['gateway'],host='wrong.example')[0],403)
        self.assertEqual(len(self.seen),before)

class SignedMFA(unittest.TestCase):
    def test_actual_production_verifier_crypto_positive_and_forged_negative(self):
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        attacker=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        nonce='n'*43;seen=[];now=int(time.time())
        verifier=OIDCIdentityVerifier(issuer=oidc.ISSUER,audience='fixture-client',keys={'fixture':k.public_key()},
            bindings={'fixture-sub':SubjectBinding('fixture-tenant','fixture-subject')},mfa_acr={'2'},
            redeem_nonce=lambda n:seen.append(n) or True,clock=lambda:now)
        claims={'iss':oidc.ISSUER,'aud':'fixture-client','sub':'fixture-sub','iat':now-1,'auth_time':now-2,
          'exp':now+120,'nonce':nonce,'acr':'2','amr':['pwd','mfa']}
        def signed(changes={},key=k):
            return jwt.encode({**claims,**changes},key,algorithm='RS256',headers={'kid':'fixture','typ':'JWT'})
        self.assertIsNone(verifier.verify(signed({'amr':['pwd']}),expected_nonce=nonce))
        self.assertIsNone(verifier.verify(signed({'acr':'0'}),expected_nonce=nonce))
        self.assertIsNone(verifier.verify(signed(key=attacker),expected_nonce=nonce))
        self.assertIsNone(verifier.verify(signed({'sub':'foreign'}),expected_nonce=nonce))
        self.assertIsNone(verifier.verify(signed({'aud':'foreign'}),expected_nonce=nonce))
        self.assertIsNone(verifier.verify(signed({'auth_time':now-400}),expected_nonce=nonce))
        self.assertIsNone(verifier.verify(signed(),expected_nonce='x'*43))
        self.assertEqual(seen,[])
        self.assertIsNotNone(verifier.verify(signed(),expected_nonce=nonce));self.assertEqual(seen,[nonce])
    def test_native_tuple_and_no_fallback(self):
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        args={'client_id':'fixture','provider_ref':oidc.PROVIDER_REF,'keys':{'fixture':k.public_key()},
          'bindings':{'test-sub':SubjectBinding('fixture-tenant','fixture-sub')},'mfa_acr':frozenset({'2'})}
        q=ProviderPolicy(*oidc.ENDPOINTS,**args)
        with self.assertRaises(ValueError):PinnedTokenExchange(q,client_secret='fixture-test')
        with self.assertRaises(ValueError):ProviderPolicy(oidc.ISSUER,oidc.AUTH,'https://example.invalid/token',oidc.JWKS,**args)
        with patch.object(oidc,'_read',side_effect=AssertionError('must not read')):
            with self.assertRaises(ValueError):oidc.load_railway_owner_route(q,{},Path('/nonexistent'))
    def test_dns_fails_closed_on_public_mixed_or_ambiguous_network(self):
        networks=oidc._networks('10.7.4.0/24')
        def addr(ip):return (socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',(ip,oidc.PRIVATE_PORT))
        for result in ([addr('1.1.1.1')],[addr('10.7.4.8'),addr('1.1.1.1')],[addr('10.7.4.8'),addr('10.7.4.9')]):
            with patch.object(oidc.socket,'getaddrinfo',return_value=result):
                with self.assertRaises(ValueError):oidc._resolve(networks)
        with patch.object(oidc.socket,'getaddrinfo',return_value=[addr('10.7.4.8')]) as dns:
            self.assertEqual(oidc._resolve(networks),'10.7.4.8')
            self.assertEqual(dns.call_args.args,(oidc.PRIVATE_DNS,oidc.PRIVATE_PORT))
        for bad in ('0.0.0.0/0','10.0.0.0/8','127.0.0.0/24','1.1.1.0/24','::/0','fd00::/8'):
            with self.assertRaises(ValueError):oidc._networks(bad)
if __name__=='__main__':unittest.main()
