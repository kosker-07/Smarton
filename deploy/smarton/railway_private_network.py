"""Review-only private PostgreSQL network configuration, never auto-applied.
Input networks must come from a verified isolated Railway environment.
Do not substitute generic RFC1918/ULA ranges for the actual private network.
"""
from ipaddress import ip_network
import re

_PRIVATE_HOST=re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.railway\.internal',re.ASCII)
_IPV4=tuple(ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
_IPV6=ip_network('fc00::/7')

def validate_host(host):
    if type(host) is not str or not _PRIVATE_HOST.fullmatch(host):raise ValueError('verified private Railway hostname required')
    return host

def render_hba(cidrs):
    if not isinstance(cidrs,(tuple,list)) or not 1<=len(cidrs)<=8:raise ValueError('verified private CIDR list required')
    networks=[]
    for item in cidrs:
        if type(item) is not str:raise ValueError('CIDR')
        n=ip_network(item,strict=True)
        if str(n)!=item:raise ValueError('canonical CIDR')
        if n.version==4:
            if n.prefixlen<24 or not any(n.subnet_of(parent) for parent in _IPV4):raise ValueError('narrow private IPv4 only')
        elif n.prefixlen<64 or not n.subnet_of(_IPV6):raise ValueError('narrow private IPv6 only')
        if any(n.version==old.version and n.overlaps(old) for old in networks):raise ValueError('ambiguous CIDR')
        networks.append(n)
    lines=['# Isolated database container only. Actual platform network independently verified.',
           'local all all trust','hostnossl all all 0.0.0.0/0 reject','hostnossl all all ::/0 reject']
    lines.extend('hostssl smarton all '+str(n)+' scram-sha-256' for n in networks)
    lines.extend(('host all all 0.0.0.0/0 reject','host all all ::/0 reject'))
    return '\n'.join(lines)+'\n'
