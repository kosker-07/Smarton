"""Review-only fixed public owner Keycloak issuer with private TLS backchannel."""
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import stat
import time
from internal.contracts.provider_response import json_body_length,verified_body
from .railway_owner_ingress_081 import NumericHTTPS,ORIGIN

ISSUER_HOST='smarton-identity-production.up.railway.app' # reserved domain; actual HTTPS acceptance still required
ISSUER='https://'+ISSUER_HOST+'/realms/smarton-owner'
AUTH=ISSUER+'/protocol/openid-connect/auth'
TOKEN=ISSUER+'/protocol/openid-connect/token'
JWKS=ISSUER+'/protocol/openid-connect/certs'
ENDPOINTS=(ISSUER,AUTH,TOKEN,JWKS)
PATH='/realms/smarton-owner/protocol/openid-connect/token'
PRIVATE_DNS='smarton-identity.railway.internal'
PRIVATE_PORT=8443
PROVIDER_REF='owner-railway-keycloak-081'
GATE='SMARTON_RAILWAY_OWNER_OIDC_081'
CA_NAME='smarton-railway-idp-ca.pem'
NET_NAME='smarton-railway-idp-network.txt'
_NETWORKS=tuple(ipaddress.ip_network(s) for s in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','fd00::/8'))

def _networks(raw):
    if type(raw) is not str or not 1<=len(raw)<=512:raise ValueError('private network')
    parsed=tuple(ipaddress.ip_network(n,strict=True) for n in raw.splitlines())
    if not 1<=len(parsed)<=2 or len(set(parsed))!=len(parsed):raise ValueError('private network')
    if len({n.version for n in parsed})!=len(parsed):raise ValueError('private network')
    if any(n.prefixlen<(24 if n.version==4 else 64) or not any(n.version==root.version and n.subnet_of(root) for root in _NETWORKS) for n in parsed):
        raise ValueError('private network')
    return parsed

def _read(root,name,limit):
    fd=os.open(root/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or (s.st_uid,s.st_gid,s.st_mode&0o777)!=(os.geteuid(),os.getegid(),0o400) or s.st_nlink!=1 or not 0<s.st_size<=limit:
            raise ValueError('private token file')
        with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(limit+1)
        if len(raw)!=s.st_size:raise ValueError('private token file')
        return raw.decode('ascii')
    finally:os.close(fd)

def _resolve(networks):
    answers=socket.getaddrinfo(PRIVATE_DNS,PRIVATE_PORT,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP)
    ips=set()
    for family,stype,proto,_,address in answers:
        if family not in (socket.AF_INET,socket.AF_INET6) or stype!=socket.SOCK_STREAM or proto!=socket.IPPROTO_TCP:raise ValueError('identity DNS')
        if address[1]!=PRIVATE_PORT or (family==socket.AF_INET6 and (address[2] or address[3])):raise ValueError('identity DNS')
        ip=ipaddress.ip_address(address[0])
        if not any(ip.version==n.version and ip in n for n in networks):raise ValueError('identity DNS')
        ips.add(ip)
    # One reviewed peer, not ambiguous DNS plus random failover. During
    # deployment DNS changes must fail closed until independently accepted.
    if len(ips)!=1:raise ValueError('ambiguous identity DNS')
    return str(ips.pop())

class RailwayOwnerTokenRoute:
    endpoint=TOKEN
    def __init__(self,ca,networks):
        self.__networks=_networks(networks)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(cadata=ca)
        self.__ctx=ctx
    def post(self,endpoint,payload):
        if endpoint!=TOKEN or type(payload) is not bytes or not 0<len(payload)<=16384:raise ValueError('token endpoint')
        c=None
        try:
            address=_resolve(self.__networks)
            c=NumericHTTPS(address,PRIVATE_PORT,ISSUER_HOST,self.__ctx)
            c.request('POST',PATH,body=payload,headers={'Host':ISSUER_HOST,'Accept':'application/json',
                'Content-Type':'application/x-www-form-urlencoded','Accept-Encoding':'identity','Connection':'close'})
            r=c.getresponse()
            if r.status!=200:raise ValueError('token response')
            size=json_body_length(r,65536);raw=bytearray();end=time.monotonic()+10
            while True:
                if time.monotonic()>=end:raise ValueError('token timeout')
                part=r.read1(4096)
                if time.monotonic()>=end:raise ValueError('token timeout')
                if not part:break
                raw.extend(part)
                if len(raw)>65536:raise ValueError('token response')
            return verified_body(raw,size,65536)
        except Exception:raise ValueError('identity token exchange unavailable') from None
        finally:
            if c is not None:c.close()

def load_railway_owner_route(policy,env=os.environ,root=Path('/run/secrets')):
    fields=(policy.issuer,policy.authorization_endpoint,policy.token_endpoint,policy.jwks_endpoint)
    from urllib.parse import urlsplit
    uses_issuer=any(urlsplit(x).hostname==ISSUER_HOST for x in fields)
    gate=env.get(GATE,'0')
    if gate=='0':
        if uses_issuer or any(os.path.lexists(root/name) for name in (CA_NAME,NET_NAME)):raise ValueError('owner route disabled')
        return None
    if (gate!='1' or fields!=ENDPOINTS or getattr(policy,'provider_ref',None)!=PROVIDER_REF or
        env.get('SMARTON_ORIGIN')!=ORIGIN or env.get('SMARTON_OIDC_ENABLE')!='1' or
        env.get('SMARTON_PROVIDER_MODE')!='local_chatgpt' or env.get('SMARTON_DELIVERY_AUTHORIZED')!='0' or
        env.get('SMARTON_GA4_ENABLE','0')!='0' or env.get('SMARTON_PRIVATE_IDP_ROUTE_ENABLE','0')!='0' or
        any(env.get(k) for k in ('SMARTON_075_CI_DISPOSABLE','SMARTON_076_CI_DISPOSABLE','SMARTON_078_CI_DISPOSABLE'))):
        raise ValueError('owner token route unavailable')
    return RailwayOwnerTokenRoute(_read(root,CA_NAME,16384),_read(root,NET_NAME,512))
