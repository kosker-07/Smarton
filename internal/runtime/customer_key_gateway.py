"""Review-only dedicated same-origin route to the key-enrollment service.
This edge has only a transport identity, never a vault credential or provider key.
"""
import hashlib
import hmac
import ipaddress
import http.client
import json
import re
import ssl
from .railway_owner_ingress_081 import NumericHTTPS, _tls_client

HOST='smarton.4you-tech.com'
ORIGIN='https://'+HOST
SNI='smarton-customer-key-enrollment.railway.internal'
PORT=8444
PREFIX='/customer/keys/'
PAGES={PREFIX:'text/html; charset=utf-8', PREFIX+'app.mjs':'text/javascript; charset=utf-8', PREFIX+'style.css':'text/css; charset=utf-8'}
WRITES=frozenset(PREFIX+x for x in ('rotate','cap','revoke'))
STATUS=PREFIX+'status'
ALL=frozenset(PAGES)|WRITES|{STATUS}
HEX=re.compile(r'[0-9a-f]{64}',re.ASCII)
LEN=re.compile(r'[1-9][0-9]{0,4}',re.ASCII)
SEC_HEADERS=frozenset(('cache-control','pragma','x-content-type-options','x-frame-options','referrer-policy','content-security-policy','permissions-policy','cross-origin-resource-policy'))
MAX_BODY=16384
MAX_RESPONSE=32768

class KeyGateway:
    def __init__(self,address,context,server_pin):
        ip=ipaddress.IPv4Address(address)
        if str(ip)!=address or not any(ip in ipaddress.IPv4Network(n) for n in ('127.0.0.0/8','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')) or not _tls_client(context) or type(server_pin) is not str or not HEX.fullmatch(server_pin):
            raise ValueError('key route configuration')
        self.address=address;self.context=context;self.pin=server_pin
    def serve(self,request):
        # Exact path, method and host; no wildcard or alternate upstream.
        p=request.path;m=request.command;h=request.headers
        if h.get_all('Host')!=[HOST]:return request._reject(421)
        if p not in ALL or request.requestline.split()[1:2]!=[p]:return request._reject(404)
        if m!=('POST' if p in WRITES else 'GET'):return request._reject(405)
        def one(name,limit=4096):
            vals=h.get_all(name) or []
            if len(vals)>1 or (vals and (len(vals[0])>limit or any(ord(c)<32 or ord(c)>126 for c in vals[0]))):raise ValueError('headers')
            return vals[0] if vals else None
        try:
            if any(h.get_all(k) for k in ('Transfer-Encoding','Authorization','Expect','Forwarded','X-Forwarded-User','X-Forwarded-Email','X-Tenant','X-Tenant-Id','X-Subject','X-User','X-User-Id','X-MFA','X-Can-Submit','X-Grant','X-Grant-Id','X-Grant-Generation','X-Budget-Grant','X-Budget-Scope')):raise ValueError('headers')
            if any(k.lower().startswith('x-smarton-') and k.lower() not in ('x-smarton-key-view','x-smarton-key-csrf') for k in h.keys()):raise ValueError('headers')
            cookie=one('Cookie');origin=one('Origin');site=one('Sec-Fetch-Site');length=one('Content-Length');media=one('Content-Type');csrf=one('X-Smarton-Key-CSRF');view=one('X-Smarton-Key-View')
            if not cookie:return request._reject(403)
            headers={'Host':HOST,'Connection':'close','Cookie':cookie}
            for k,v in (('Origin',origin),('Sec-Fetch-Site',site)):
                if v is not None:headers[k]=v
            body=None
            if m=='POST':
                if origin!=ORIGIN or site!='same-origin' or csrf!='1' or not view or not HEX.fullmatch(view):return request._reject(403)
                if not length or not LEN.fullmatch(length) or int(length)>MAX_BODY or media not in ('application/json','application/json; charset=utf-8'):return request._reject(400)
                # Read once; no automatic retry, log, conversion or fallback.
                body=request.rfile.read(int(length))
                if len(body)!=int(length):return request._reject(400)
                headers.update({'Content-Length':length,'Content-Type':media,'X-Smarton-Key-CSRF':csrf,'X-Smarton-Key-View':view})
            elif length not in (None,'0') or media is not None or csrf is not None or view is not None or origin not in (None,ORIGIN) or site not in (None,'same-origin','none'):
                return request._reject(400)
        except (ValueError,OSError):return request._reject(400)
        c=None
        try:
            c=NumericHTTPS(self.address,PORT,SNI,self.context)
            # Explicit handshake & exact server pin before sending cookies/key bytes.
            c.connect();cert=c.sock.getpeercert(binary_form=True)
            if not cert or not hmac.compare_digest(hashlib.sha256(cert).hexdigest(),self.pin):raise ValueError('key upstream identity')
            c.request(m,p,body=body,headers=headers)
            r=c.getresponse()
            if r.status not in (200,400,403,404,405,409,503):raise ValueError('status')
            if r.headers.get_all('Transfer-Encoding') or r.headers.get_all('Content-Encoding') or r.headers.get_all('Set-Cookie') or r.headers.get_all('Location'):raise ValueError('response')
            if r.headers.get_all('Content-Type')!=[PAGES.get(p,'application/json; charset=utf-8') if r.status==200 else 'application/json; charset=utf-8']:raise ValueError('media')
            lengths=r.headers.get_all('Content-Length') or []
            if len(lengths)!=1 or not LEN.fullmatch(lengths[0]) or int(lengths[0])>MAX_RESPONSE:raise ValueError('response length')
            expected={'cache-control':'no-store, private','pragma':'no-cache','x-content-type-options':'nosniff','x-frame-options':'DENY','referrer-policy':'no-referrer','cross-origin-resource-policy':'same-origin'}
            for name,value in expected.items():
                if r.headers.get_all(name)!=[value]:raise ValueError('response security')
            for name in SEC_HEADERS:
                vals=r.headers.get_all(name) or []
                if len(vals)!=1 or len(vals[0])>4096 or any(ord(x)<32 for x in vals[0]):raise ValueError('response security')
            payload=r.read(int(lengths[0])+1)
            if len(payload)!=int(lengths[0]):raise ValueError('response framing')
            if r.status!=200 or p not in PAGES:
                def unique(pairs):
                    d=dict(pairs)
                    if len(d)!=len(pairs):raise ValueError('duplicate response')
                    return d
                doc=json.loads(payload,object_pairs_hook=unique)
                if type(doc) is not dict:raise ValueError('response shape')
                if r.status!=200:
                    if doc!={}:raise ValueError('error payload')
                elif p==STATUS:
                    if set(doc)!={'configured','monthlyCapMinor','viewTag'} or type(doc['configured']) is not bool or (doc['monthlyCapMinor'] is not None and (type(doc['monthlyCapMinor']) is not int or not 1<=doc['monthlyCapMinor']<=2**53-1)) or (not doc['configured'] and doc['monthlyCapMinor'] is not None) or type(doc['viewTag']) is not str or not HEX.fullmatch(doc['viewTag']):raise ValueError('status payload')
                elif set(doc)!={'configured'} or type(doc['configured']) is not bool:raise ValueError('write payload')
            code=r.status;response_headers=[(name,r.headers.get_all(name)[0]) for name in sorted(SEC_HEADERS|{'content-type','content-length'})]
        except (ValueError,OSError,http.client.HTTPException):return request._reject(503)
        finally:
            if c is not None:c.close()
        # Once any response is sent, a disconnect is never retried or re-framed.
        try:
            request.send_response_only(code)
            for name,value in response_headers:request.send_header(name,value)
            request.send_header('Connection','close');request.end_headers();request.close_connection=True;request.wfile.write(payload)
        except OSError:request.close_connection=True

# Root-provisioned dedicated TLS transport inventory, not a vault or DB secret.
# No ambient key discovery, dynamic URL, variable hostname or fallback.
GATE='SMARTON_CUSTOMER_KEY_GATEWAY_ENABLE'

def load_key_gateway(directory=None):
    import os,stat
    from pathlib import Path
    from cryptography import x509
    from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
    root=Path('/run/smarton-key-gateway') if directory is None else Path(directory)
    def directory_ok(p):
        st=p.lstat()
        return stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode) in (0o700,0o750,0o755)
    if not directory_ok(root) or not directory_ok(root.parent) or set(p.name for p in root.iterdir())!={'route.json','server-ca.pem','gateway.pem','gateway.key'}:
        raise ValueError('key gateway inventory')
    def read(name,maximum):
        fd=os.open(root/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or stat.S_IMODE(st.st_mode) not in (0o400,0o440) or not 0<st.st_size<=maximum:raise ValueError('key gateway file')
            b=os.read(fd,maximum+1)
            if len(b)!=st.st_size:raise ValueError('key gateway file')
            return b
        finally:os.close(fd)
    def unique(pairs):
        d=dict(pairs)
        if len(d)!=len(pairs):raise ValueError('duplicate route')
        return d
    route=json.loads(read('route.json',1024),object_pairs_hook=unique)
    if type(route) is not dict or set(route)!={'privateAddress','serverCertificateSha256'}:raise ValueError('key gateway route')
    ca=read('server-ca.pem',65536);cert=x509.load_pem_x509_certificate(read('gateway.pem',65536));read('gateway.key',65536)
    n=cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cert.subject)!=1 or len(n)!=1 or n[0].value!='customer-key-gateway' or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)!={ExtendedKeyUsageOID.CLIENT_AUTH}:
        raise ValueError('key gateway certificate purpose')
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=ca.decode('ascii'));context.load_cert_chain(root/'gateway.pem',root/'gateway.key')
    return KeyGateway(route['privateAddress'],context,route['serverCertificateSha256'])
