"""Private disposable, real HTTPS authorization-code/PKCE test issuer.
No discovery, refresh, provider calls or real accounts.
"""
import base64, hashlib, hmac, json, os, secrets, ssl, time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit, urlencode
from http.server import HTTPServer, BaseHTTPRequestHandler
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

ROOT=Path('/run/oidc076')
PRIVATE=os.environ.get('SMARTON_078_CI_DISPOSABLE')=='yes'
ISS='https://smarton-owner-idp.localhost:8444' if PRIVATE else 'https://smarton-local-issuer.test'
CLIENT='local-076'
REDIRECT='https://smarton.localhost/oidc/callback'
def secret(name):return (ROOT/name).read_text().strip()
def b64(x):return base64.urlsafe_b64encode(x).decode().rstrip('=')
def one(s):
    v=parse_qs(s,strict_parsing=True,keep_blank_values=True,max_num_fields=16)
    if any(len(z)!=1 for z in v.values()):raise ValueError()
    return {k:x[0] for k,x in v.items()}
key=load_pem_private_key((ROOT/'sign-key.pem').read_bytes(),None)
requests={}; codes={}
class Server(BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def respond(self,status,body=b'',location=None,content='application/json'):
        self.send_response(status);self.send_header('Content-Type',content);self.send_header('Cache-Control','no-store')
        if location:self.send_header('Location',location)
        self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def do_GET(self):
        try:
            if PRIVATE and self.headers.get('Host')!='smarton-owner-idp.localhost:8444':raise ValueError()
            p=urlsplit(self.path);q=one(p.query)
            if p.path!='/authorize' or set(q)!={'response_type','scope','client_id','redirect_uri','state','nonce','code_challenge','code_challenge_method','prompt','max_age','acr_values'}:raise ValueError()
            if [q[k] for k in ('response_type','scope','client_id','redirect_uri','code_challenge_method','prompt','max_age','acr_values')]!=['code','openid',CLIENT,REDIRECT,'S256','login','300','mfa']:raise ValueError()
            if not all(x and len(x)<=256 for x in (q['state'],q['nonce'],q['code_challenge'])):raise ValueError()
            r=secrets.token_urlsafe(32);requests[r]=(time.monotonic()+120,q)
            self.respond(200,json.dumps({'challenge':r,'mfaRequired':True}).encode())
        except Exception:self.respond(400)
    def do_POST(self):
        try:
            if PRIVATE and self.headers.get('Host')!='smarton-owner-idp.localhost:8444':raise ValueError()
            n=int(self.headers['Content-Length']);assert 0<n<16384
            q=one(self.rfile.read(n).decode())
            if self.path=='/authenticate':
                assert set(q)=={'challenge','user','password','otp'}
                auth=requests.pop(q['challenge'],None)
                if not auth or auth[0]<time.monotonic() or not hmac.compare_digest(q['password'],secret('password')) or not hmac.compare_digest(q['otp'],secret('otp')) or q['user'] not in ('owner-fixture','foreign-fixture'):
                    return self.respond(401)
                code=secrets.token_urlsafe(32);codes[code]=(time.monotonic()+60,auth[1],q['user'])
                return self.respond(303,location=REDIRECT+'?'+urlencode({'state':auth[1]['state'],'code':code,'iss':ISS}))
            assert self.path=='/token' and set(q)=={'grant_type','code','redirect_uri','client_id','client_secret','code_verifier'}
            c=codes.pop(q['code'],None)
            assert c and c[0]>=time.monotonic() and q['grant_type']=='authorization_code' and q['redirect_uri']==REDIRECT and q['client_id']==CLIENT and hmac.compare_digest(q['client_secret'],secret('client-secret'))
            assert hmac.compare_digest(b64(hashlib.sha256(q['code_verifier'].encode()).digest()),c[1]['code_challenge'])
            now=int(time.time()); claims={'iss':ISS,'sub':c[2],'aud':CLIENT,'iat':now,'auth_time':now,'exp':now+120,'nonce':c[1]['nonce'],'acr':'mfa','amr':['pwd','otp','mfa']}
            head=b64(json.dumps({'alg':'RS256','kid':'fixture076','typ':'JWT'},separators=(',',':')).encode())
            body=b64(json.dumps(claims,separators=(',',':')).encode()); signed=(head+'.'+body).encode()
            token=head+'.'+body+'.'+b64(key.sign(signed,padding.PKCS1v15(),hashes.SHA256()))
            self.respond(200,json.dumps({'id_token':token,'token_type':'Bearer'},separators=(',',':')).encode())
        except Exception:self.respond(400)
if __name__=='__main__':
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(ROOT/'tls-cert.pem',ROOT/'tls-key.pem')
    server=HTTPServer(('0.0.0.0',443),Server);server.socket=ctx.wrap_socket(server.socket,server_side=True);server.serve_forever()

