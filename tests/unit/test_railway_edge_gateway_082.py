"""Disposable real private mTLS boundary + original session gate, fake store only.
Not a live public TLS, actual PostgreSQL/session or Keycloak acceptance test.
"""
import hashlib,http.client,json,ssl,tempfile,threading,unittest
from pathlib import Path
from types import SimpleNamespace
from test_railway_owner_ingress_081 import certs,server_ctx,client_ctx
from internal.runtime import railway_owner_ingress_081 as gw
from internal.runtime.railway_edge_gateway_082 import RailwayEdgeGateway
from internal.runtime.public_oidc import GenerationOIDC
from internal.runtime.session_http import SessionCookieBridge

class EdgeDirect(unittest.TestCase):
    def test_same_host_untrusted_plain_ingress_does_not_authenticate(self):
        with tempfile.TemporaryDirectory() as td:
            ca,pairs=certs(Path(td));seen=[];reads=[]
            # Use the existing production session gate itself, with a deliberate
            # no-session fixture backend. No positive login is manufactured.
            generation=object.__new__(GenerationOIDC)
            bridge=object.__new__(SessionCookieBridge)
            bridge._origin=gw.ORIGIN;bridge._host=gw.PANEL_HOST
            bridge._enabled=lambda:True
            bridge._runtime=SimpleNamespace(_identity_ready=lambda:True)
            generation._bridge=bridge
            generation._generations=SimpleNamespace(read=lambda binding:reads.append(binding) or None)
            def app(env,start):
                seen.append((env['wsgi.url_scheme'],env['smarton.gateway.peer_verified'],env.get('HTTP_X_FORWARDED_PROTO'),env.get('HTTP_X_SMARTON_GATEWAY'),env.get('HTTP_X_USER_ID')))
                return generation._session(env,start)
            pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert(pairs['gateway'][0].read_text())).hexdigest()
            private=gw.PrivateApp(('127.0.0.1',0),server_ctx(pairs['private'],ca),pin,app,set())
            opts=dict(app_address='127.0.0.1',app_port=private.server_address[1],app_sni='private.localhost',app_tls=client_ctx(ca,pairs['gateway']),assets=set())
            with self.assertRaises(ValueError):RailwayEdgeGateway(('127.0.0.1',0),**opts)
            edge=RailwayEdgeGateway(('127.0.0.1',0),**opts,external_https_reviewed=True)
            for srv in (private,edge):threading.Thread(target=srv.serve_forever,daemon=True).start()
            def req(path='/v1/session/status',headers=None):
                c=http.client.HTTPConnection('127.0.0.1',edge.server_address[1],timeout=4)
                try:
                    c.request('GET',path,headers={'Host':gw.PANEL_HOST,**(headers or {})});r=c.getresponse();return r.status,r.read()
                finally:c.close()
            try:
                code,b=req(headers={'X-Forwarded-Proto':'https','X-Smarton-Gateway':'true','X-User-ID':'admin'})
                self.assertEqual(code,401);self.assertFalse(json.loads(b)['authenticated']);self.assertEqual(reads,[])
                code,b=req(headers={'Cookie':'__Host-smarton-browser-session='+'x'*43,'X-Forwarded-Proto':'https','X-Smarton-Gateway':'true','X-User-ID':'admin'})
                self.assertEqual(code,401);self.assertFalse(json.loads(b)['authenticated']);self.assertEqual(reads,['x'*43])
                self.assertEqual(seen, [('https',True,None,None,None)]*2)
                self.assertEqual(req(headers={'Host':'wrong.example'})[0],421)
                self.assertEqual(req('/v1/jobs')[0],404)
                self.assertEqual(req('/v1/admin/provider-key/status')[0],404)
                self.assertEqual(req(headers={'Authorization':'Bearer forged'})[0],400)
                self.assertEqual(len(seen),2)
            finally:
                for srv in (edge,private):srv.shutdown();srv.server_close()
if __name__=='__main__':unittest.main()
