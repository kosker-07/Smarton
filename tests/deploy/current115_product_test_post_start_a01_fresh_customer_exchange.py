"""Exact archived native customer OIDC exchange projection; no requester or business operation.
Class body and auth-only utility functions match the existing canonical customer
source. The distinct fresh-auth gate remains dormant.
"""
from dataclasses import dataclass
from urllib.parse import urlsplit,parse_qs,urlencode
from http.client import HTTPSConnection
import json,re,secrets,socket,ssl
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from internal.auth.oidc_callback import ExchangeRequest,ExchangeResult
from internal.runtime.current115_product_test_profile import ISSUER
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,need,digest

def gate():
    from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import gate as auth_gate
    auth_gate()

AUTH=ISSUER+"/protocol/openid-connect/auth"
TOKEN_PATH=urlsplit(ISSUER).path+"/protocol/openid-connect/token"
def token():return secrets.token_urlsafe(32)
def opaque(x):return type(x) is str and re.fullmatch(r"[A-Za-z0-9_-]{43}",x) is not None
def cookie(k,v,age):return k+"="+v+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="+str(age)
def fields(raw,required,limit):
    need(type(raw) is str and 0<len(raw)<=limit)
    p=parse_qs(raw,strict_parsing=True,keep_blank_values=True,max_num_fields=len(required),encoding="ascii",errors="strict")
    need(set(p)==set(required) and all(len(v)==1 for v in p.values()));return {k:v[0] for k,v in p.items()}
@dataclass(frozen=True,slots=True,repr=False)
class Reply:
    status:int
    state:str
    body:str=""
    location:str|None=None
    cookies:tuple=()

class CustomerCodeExchange:
    """One fixed private synthetic issuer endpoint; customer client only.
    No reviewer secret in customer process, no external URL/credentials/route.
    """
    def __init__(self,identity,*,native_policy_sha,ca_pem,cert_pem,client_secret):
        gate();need(type(identity) is NativePrecursorApproval and type(native_policy_sha) is str and re.fullmatch(r"[a-f0-9]{64}",native_policy_sha) is not None)
        v=identity.record();need(digest(ca_pem)==v["issuer_ca_sha"] and digest(cert_pem)==v["issuer_cert_sha"] and type(client_secret) is str and re.fullmatch(r"[A-Za-z0-9_-]{43,120}",client_secret) is not None)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_verify_locations(cadata=ca_pem.decode("ascii"));need(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED)
        self._ctx=ctx;self._ip=v["issuer_ui_ip"];self._cert=digest(x509.load_pem_x509_certificate(cert_pem).public_bytes(Encoding.DER));self._secret=client_secret
        self.provider_ref="product-test-customer-"+native_policy_sha[:32]
    def __call__(self,request):
        need(type(request) is ExchangeRequest and request.provider_ref==self.provider_ref and request.redirect_uri==CUSTOMER_CALLBACK and type(request.code) is str and re.fullmatch(r"[A-Za-z0-9_.-]{16,2048}",request.code) is not None and opaque(request.pkce_verifier))
        owner=self
        class Fixed(HTTPSConnection):
            def connect(self):
                s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(5)
                try:
                    s.connect((owner._ip,443));self.sock=owner._ctx.wrap_socket(s,server_hostname=urlsplit(ISSUER).hostname);need(digest(self.sock.getpeercert(binary_form=True))==owner._cert)
                except BaseException:
                    if self.sock:self.sock.close()
                    s.close();raise
        c=Fixed(urlsplit(ISSUER).hostname,443,context=self._ctx,timeout=5)
        try:
            body=urlencode(dict(grant_type="authorization_code",code=request.code,client_id=CUSTOMER_AUDIENCE,client_secret=self._secret,redirect_uri=CUSTOMER_CALLBACK,code_verifier=request.pkce_verifier)).encode("ascii")
            c.request("POST",TOKEN_PATH,body=body,headers={"Accept":"application/json","Content-Type":"application/x-www-form-urlencoded","Cache-Control":"no-store","Connection":"close"})
            r=c.getresponse();need(r.status==200 and r.getheader("Content-Type","").split(";")[0].strip().lower()=="application/json")
            raw=r.read(65537);need(0<len(raw)<=65536)
            def unique(items):
                o={}
                for k,v in items:need(k not in o);o[k]=v
                return o
            d=json.loads(raw.decode("utf-8"),object_pairs_hook=unique);need(type(d) is dict and type(d.get("id_token")) is str and 0<len(d["id_token"])<=16384 and type(d.get("token_type")) is str and d["token_type"].lower()=="bearer")
            return ExchangeResult(d["id_token"])
        finally:c.close()

