"""Owner-local OIDC token transport only; never a general HTTP proxy.

No external address, hostname resolution, redirects or system CA fallback.
The real owner issuer and browser-private authorization route are prerequisites.
"""
import http.client
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import stat
import time
from urllib.parse import urlsplit
from internal.contracts.provider_response import json_body_length, verified_body

ISSUER='https://smarton-owner-idp.localhost:8444'
TOKEN_ENDPOINT=ISSUER+'/token'
AUTH_ENDPOINT=ISSUER+'/authorize'
JWKS_ENDPOINT=ISSUER+'/jwks'
EDGE_ADDRESS='172.29.241.4'
CA=Path('/run/secrets/smarton-private-idp-ca.pem')
FLAG='SMARTON_PRIVATE_IDP_ROUTE_ENABLE'

def _private_ca(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))!=(0,65534,0o440) or not 0<s.st_size<=16384:
            raise ValueError('private identity CA unavailable')
        with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(16385)
        if len(raw)!=s.st_size:raise ValueError('private identity CA unavailable')
        return raw.decode('ascii')
    finally:os.close(fd)

class _PinnedTLS(http.client.HTTPSConnection):
    # This class never resolves the server hostname. SNI/certificate checks
    # still use the exact policy host; no user-supplied proxy or tunnel.
    def __init__(self,host,address,port,context):
        super().__init__(host,port,timeout=5,context=context)
        self._fixed_address=str(ipaddress.IPv4Address(address))
    def connect(self):
        if self._tunnel_host is not None:raise ValueError('relay unavailable')
        raw=socket.create_connection((self._fixed_address,self.port),timeout=5)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:raw.close();raise

def _post_exact(endpoint,address,port,context,payload):
    # All endpoints, paths, headers and destination IP are controlled by
    # trusted server config. The endpoint is not taken from auth code input.
    if endpoint!=TOKEN_ENDPOINT or type(payload)is not bytes or not 0<len(payload)<=16384:
        raise ValueError('identity token endpoint unavailable')
    u=urlsplit(endpoint)
    if (u.scheme,u.netloc,u.path,u.query,u.fragment)!=('https','smarton-owner-idp.localhost:8444','/token','',''):
        raise ValueError('identity token endpoint unavailable')
    if context.verify_mode!=ssl.CERT_REQUIRED or not context.check_hostname:
        raise ValueError('identity TLS unavailable')
    c=_PinnedTLS(u.hostname,address,port,context)
    deadline=time.monotonic()+10
    try:
        c.request('POST',u.path,body=payload,headers={'Host':u.netloc,
            'Accept':'application/json','Accept-Encoding':'identity',
            'Content-Type':'application/x-www-form-urlencoded','Connection':'close'})
        r=c.getresponse()
        # http.client never follows redirects. Do not return raw errors,
        # request bodies, URLs, token fragments or response diagnostics.
        if r.status!=200:raise ValueError('identity token exchange unavailable')
        size=json_body_length(r,65536);raw=bytearray()
        while True:
            if time.monotonic()>=deadline:raise ValueError('identity timeout')
            part=r.read1(4096)
            if time.monotonic()>=deadline:raise ValueError('identity timeout')
            if not part:break
            raw.extend(part)
            if len(raw)>65536:raise ValueError('identity response')
        return verified_body(raw,size,65536)
    except Exception:raise ValueError('identity token exchange unavailable') from None
    finally:c.close()

class OwnerPrivateTokenRoute:
    endpoint=TOKEN_ENDPOINT
    def __init__(self,ca_pem):
        # No global trust store, environment CA, or caller-specific hostname.
        self.__context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.__context.load_verify_locations(cadata=ca_pem)
        if self.__context.verify_mode!=ssl.CERT_REQUIRED or not self.__context.check_hostname:
            raise ValueError('identity TLS unavailable')
    def post(self,endpoint,payload):
        # This public entrypoint cannot accept a route, port or alternate IP.
        return _post_exact(endpoint,EDGE_ADDRESS,443,self.__context,payload)

def load_owner_private_route(policy,env=os.environ,root=CA.parent):
    flag=env.get(FLAG,'0')
    path=root/CA.name
    if flag=='0':
        if os.path.lexists(path) or any(urlsplit(x).hostname=='smarton-owner-idp.localhost' for x in
              (policy.issuer,policy.authorization_endpoint,policy.token_endpoint,policy.jwks_endpoint)):
            raise ValueError('private identity route disabled')
        return None
    if (flag!='1' or env.get('SMARTON_LOCAL_074_ENABLE')!='1' or env.get('SMARTON_RUNTIME_PROFILE')!='local'
        or env.get('SMARTON_PROVIDER_MODE')!='local_chatgpt' or env.get('SMARTON_DELIVERY_AUTHORIZED')!='0'
        or env.get('SMARTON_GA4_ENABLE','0')!='0'
        or (policy.issuer,policy.authorization_endpoint,policy.token_endpoint,policy.jwks_endpoint)!=(ISSUER,AUTH_ENDPOINT,TOKEN_ENDPOINT,JWKS_ENDPOINT)):
        raise ValueError('private identity policy unavailable')
    return OwnerPrivateTokenRoute(_private_ca(path))

