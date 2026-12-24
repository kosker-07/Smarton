"""Review prototype: real TLS browser ingress -> fixed mTLS app TLS hop.

No deployment entrypoint. An ordinary Railway HTTP edge cannot satisfy the
TLS browser listener; direct TLS or independently reviewed equivalent needed.
This deliberately admits owner viewer screens only, not queue/provider writes.
"""
import hashlib
import hmac
import http.client
import ipaddress
import re
import socket
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer

PANEL_HOST='smarton-app-production.up.railway.app'
ORIGIN='https://'+PANEL_HOST
_HEX=re.compile('[0-9a-f]{64}',re.ASCII)
_PUBLIC_HEADERS=frozenset({'cookie','origin','sec-fetch-site','sec-fetch-mode','sec-fetch-dest',
    'x-smarton-csrf','x-smarton-session-view','accept','accept-language','user-agent'})
_REPLY_HEADERS=frozenset({'content-type','content-length','cache-control','content-security-policy',
    'referrer-policy','x-frame-options','permissions-policy','x-content-type-options',
    'strict-transport-security','location','set-cookie','x-smarton-session-view','vary','pragma','x-smarton-owner-generation'})
_ROUTES=frozenset({'/customer','/customer/','/login','/login/status','/oidc/callback',
    '/v1/session/status','/v1/customer/connections/status','/health','/ready',
    '/v1/customer/strategy/final-status','/v1/customer/strategy/approved-draft',
    '/v1/observations/gm/readiness','/v1/observations/a13/latest','/v1/observations/ga4/latest',
    '/v1/observations/ga4/reports/overview','/v1/observations/ga4/reports/channels',
    '/v1/observations/ga4/reports/daily'})
_MAX_BODY=2*1024*1024
_CB_QUERY=re.compile(r'[^\x00-\x20\x7f#]{1,4096}',re.ASCII)

OWNER_FORMS=frozenset(('/owner/login','/owner/setup','/owner/logout'))
OWNER_READS=OWNER_FORMS|{'/owner/source-register','/owner/status','/customer','/customer/','/health','/ready'}

def route_ok(target,method,assets,owner_only=False):
    if type(target) is not str or not target.startswith('/') or target.startswith('//') or '\\' in target or len(target)>8192:return False
    if not target.isascii() or any(ord(c)<33 or ord(c)==127 for c in target):return False
    u=urlsplit(target)
    if u.scheme or u.netloc or u.fragment or '%' in u.path or '//' in u.path or '/.' in u.path:return False
    if owner_only:return '?' not in target and ((u.path in OWNER_FORMS and method=='POST') or (method in ('GET','HEAD') and (u.path in OWNER_READS or u.path in assets or (u.path=='/' and method=='GET'))))
    if u.path=='/oidc/callback':return method=='GET' and bool(_CB_QUERY.fullmatch(u.query))
    if '?' in target:return False
    if u.path=='/v1/session/logout':return method=='POST'
    if u.path=='/':return method=='GET'
    if u.path in _ROUTES or u.path in assets:return method in ('GET','HEAD') and (method!='HEAD' or u.path in assets or u.path in ('/health','/ready'))
    return method=='GET' and bool(re.fullmatch(r'/v1/profiles/[a-z]+/(?:latest|versions/[1-9][0-9]{0,15})',u.path,re.ASCII))

def pins_ok(sock,expected):
    if not isinstance(sock,ssl.SSLSocket) or sock.context.verify_mode!=ssl.CERT_REQUIRED or not _HEX.fullmatch(expected):return False
    peer=sock.getpeercert(binary_form=True)
    return bool(peer and hmac.compare_digest(hashlib.sha256(peer).hexdigest(),expected))

def _tls_server(ctx,*,mtls):
    if not isinstance(ctx,ssl.SSLContext) or ctx.protocol!=ssl.PROTOCOL_TLS_SERVER:return False
    if mtls and ctx.verify_mode!=ssl.CERT_REQUIRED:return False
    return ctx.minimum_version>=ssl.TLSVersion.TLSv1_2

def _tls_client(ctx):
    return isinstance(ctx,ssl.SSLContext) and ctx.protocol==ssl.PROTOCOL_TLS_CLIENT and ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED and ctx.minimum_version>=ssl.TLSVersion.TLSv1_2

def _host_ok(headers):
    return headers.get_all('Host')==[PANEL_HOST]

def _extract_headers(headers,method='GET',target='',owner_only=False,healthcheck=False):
    if not (_host_ok(headers) or (healthcheck and headers.get_all('Host')==['healthcheck.railway.app'])) or any(headers.get_all(h) for h in ('Transfer-Encoding','Authorization','Expect')):raise ValueError('request')
    lengths=headers.get_all('Content-Length') or []
    form=owner_only and method=='POST' and target in OWNER_FORMS
    if form:
        if len(lengths)!=1 or not re.fullmatch(r'[1-9][0-9]{0,3}',lengths[0]) or int(lengths[0])>2048 or headers.get_all('Content-Type') not in (['application/x-www-form-urlencoded'],['application/x-www-form-urlencoded; charset=UTF-8']) or headers.get_all('Origin')!=[ORIGIN] or headers.get_all('Sec-Fetch-Site') not in (None,['same-origin']):raise ValueError('form')
    elif lengths not in ([],['0']) or (owner_only and headers.get_all('Content-Type')):raise ValueError('request body')
    out={'Host':PANEL_HOST,'Connection':'close'}
    for name in _PUBLIC_HEADERS:
        vals=headers.get_all(name) or []
        if len(vals)>1 or (vals and (len(vals[0])>8192 or any(ord(c)<32 for c in vals[0]))):raise ValueError('header')
        if vals:out[name]=vals[0]
    if form:out.update({'Content-Length':lengths[0],'Content-Type':'application/x-www-form-urlencoded'})
    return out

class NumericHTTPS(http.client.HTTPSConnection):
    def __init__(self,address,port,sni,ctx):
        self.address=str(ipaddress.ip_address(address))
        if type(port) is not int or not 1<=port<=65535:raise ValueError('port')
        if not _tls_client(ctx):raise ValueError('client TLS')
        super().__init__(sni,port,timeout=5,context=ctx)
    def connect(self):
        if self._tunnel_host is not None:raise ValueError('tunnel unavailable')
        raw=socket.create_connection((self.address,self.port),timeout=5)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:raw.close();raise

class AuthenticatedPrivateRequest(WSGIRequestHandler):
    timeout=5
    def log_message(self,*args):pass
    def get_environ(self):
        # This field is server-internal. Peer certificate verified by the
        # real TLS handshake, then pinned to the specific gateway, never a
        # request header. No raw forwarded headers retained.
        env=super().get_environ()
        auth=pins_ok(self.connection,self.server.gateway_pin)
        env['smarton.gateway.peer_verified']=auth
        if auth:env['HTTPS']='on';env['wsgi.url_scheme']='https'
        else:env.pop('HTTPS',None);env['wsgi.url_scheme']='http'
        admitted={'HTTP_HOST','HTTP_CONNECTION'}|{'HTTP_'+k.upper().replace('-','_') for k in _PUBLIC_HEADERS}
        for key in list(env):
            if key.startswith('HTTP_') and key not in admitted:env.pop(key,None)
        if not _host_ok(self.headers):env['HTTP_HOST']=''
        try:
            _extract_headers(self.headers,self.command,self.path,self.server.owner_only)
            if not route_ok(self.path,self.command,self.server.assets,self.server.owner_only):raise ValueError('route')
            if self.server.owner_only:
                env['CONTENT_TYPE']=self.headers.get('Content-Type','');env['CONTENT_LENGTH']=self.headers.get('Content-Length','')
        except ValueError:env['smarton.gateway.peer_verified']=False
        return env

class PrivateApp(WSGIServer):
    def __init__(self,bind,ctx,gateway_pin,app,assets,owner_only=False):
        if not _tls_server(ctx,mtls=True) or type(gateway_pin) is not str or not _HEX.fullmatch(gateway_pin):raise ValueError('private TLS')
        self.gateway_pin=gateway_pin;self.assets=frozenset(assets);self.owner_only=owner_only is True
        # wsgiref's scheme calculation happens in WSGI handler; HTTPS is set
        # only by AuthenticatedPrivateRequest after verified peer certificate.
        super().__init__(bind,AuthenticatedPrivateRequest)
        self.socket=ctx.wrap_socket(self.socket,server_side=True)
        def guarded(env,start):
            if (env.get('smarton.gateway.peer_verified') is not True or
                env.get('wsgi.url_scheme')!='https' or env.get('HTTP_HOST')!=PANEL_HOST):
                start('403 Forbidden',[('Content-Length','0')]);return [b'']
            target=env.get('PATH_INFO','');query=env.get('QUERY_STRING','')
            if query:target+='?'+query
            if not route_ok(target,env.get('REQUEST_METHOD'),self.assets,self.owner_only):
                start('404 Not Found',[('Content-Length','0')]);return [b'']
            return app(env,start)
        self.set_app(guarded)

class PublicGateway(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,bind,ctx,*,app_address,app_port,app_sni,app_tls,assets,owner_only=False):
        if not _tls_server(ctx,mtls=False) or not _tls_client(app_tls):raise ValueError('gateway TLS')
        self.app_address=str(ipaddress.ip_address(app_address));self.app_port=app_port
        self.app_sni=app_sni;self.app_tls=app_tls;self.assets=frozenset(assets);self.owner_only=owner_only is True
        super().__init__(bind,PublicRequest)
        self.socket=ctx.wrap_socket(self.socket,server_side=True)

class PublicRequest(BaseHTTPRequestHandler):
    timeout=5
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass
    def _reject(self,status):
        owner_form=self.server.owner_only and self.command=='POST' and self.path in OWNER_FORMS
        body=(b'<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SMARTon</title><main><h1>Giris tamamlanamadi / Sign-in could not be completed</h1><p>Baglantiyi yeniden ac ve tekrar dene. / Reopen the link and try again.</p><a href="/owner/login">Girise don / Return to sign-in</a></main></html>' if owner_form else b'')
        self.send_response_only(status);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store')
        if owner_form:
            self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','same-origin');self.send_header('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header('Connection','close');self.end_headers();self.close_connection=True
        if body:self.wfile.write(body)
    def _forward(self):
        if not isinstance(self.connection,ssl.SSLSocket):return self._reject(403)
        return self._forward_untrusted()
    def _forward_untrusted(self):
        healthcheck=self.server.owner_only and self.path=='/health' and self.command=='GET' and self.headers.get_all('Host')==['healthcheck.railway.app']
        if not (_host_ok(self.headers) or healthcheck):return self._reject(421)
        if not route_ok(self.path,self.command,self.server.assets,self.server.owner_only):return self._reject(404)
        try:
            headers=_extract_headers(self.headers,self.command,self.path,self.server.owner_only,healthcheck)
            body=None
            if 'Content-Type' in headers:
                self.connection.settimeout(5);body=self.rfile.read(int(headers['Content-Length']))
                if len(body)!=int(headers['Content-Length']):return self._reject(400)
        except (ValueError,OSError):return self._reject(400)
        if self.path=='/' and not self.server.owner_only:
            self.send_response_only(303);self.send_header('Location','/customer/');self.send_header('Content-Length','0')
            self.send_header('Connection','close');self.end_headers();self.close_connection=True;return
        c=NumericHTTPS(self.server.app_address,self.server.app_port,self.server.app_sni,self.server.app_tls)
        try:
            c.request(self.command,self.path,body=body,headers=headers)
            r=c.getresponse()
            if r.status<200 or r.status>599:raise ValueError('status')
            hdrs=[(k,v) for k,v in r.getheaders() if k.lower() in _REPLY_HEADERS and len(v)<=8192 and all(ord(x)>=32 for x in v)]
            body=r.read(_MAX_BODY+1)
            if len(body)>_MAX_BODY:raise ValueError('response size')
            self.send_response_only(r.status)
            for k,v in hdrs:
                if k.lower()!='content-length':self.send_header(k,v)
            lengths=[v for k,v in hdrs if k.lower()=='content-length']
            length=str(len(body))
            if self.command=='HEAD' and len(lengths)==1 and lengths[0].isdigit() and int(lengths[0])<=_MAX_BODY:length=lengths[0]
            self.send_header('Content-Length',length);self.send_header('Connection','close')
            self.end_headers()
            if self.command!='HEAD':self.wfile.write(body)
            self.close_connection=True
        except (OSError,ValueError,http.client.HTTPException):
            self._reject(503)
        finally:c.close()
    do_GET=_forward
    do_HEAD=_forward
    do_POST=_forward
