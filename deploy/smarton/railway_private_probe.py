"""Secret-free, no listener, no auth or SQL. Correlate current service with RailQL.
Configuration has exactly two locally authorized service DNS names; no private IPs logged.
"""
import os,sys,socket,struct,json
from railway_flow_evidence import HOST,dns_ips,digest,private_ip

def addresses(name):
    if not isinstance(name,str) or not HOST.fullmatch(name):raise ValueError('DNS name')
    rows=socket.getaddrinfo(name,5432,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP)
    out=[]
    for fam,stype,proto,_,addr in rows:
        if fam not in (socket.AF_INET,socket.AF_INET6) or stype!=socket.SOCK_STREAM or proto!=socket.IPPROTO_TCP or addr[1]!=5432 or (fam==socket.AF_INET6 and (addr[2] or addr[3])):raise ValueError('DNS result')
        out.append(private_ip(addr[0]))
    return dns_ips(out)

def probe(source,target):
    if source==target:raise ValueError('source/target')
    src,dst=addresses(source),addresses(target)
    if len(src)!=len(dst):raise ValueError('DNS families')
    flows=[];offers=0
    for dest in dst:
        with socket.create_connection((dest,5432),timeout=5) as sock:
            local=sock.getsockname();remote=sock.getpeername();ip=private_ip(local[0]);peer=private_ip(remote[0]);port=local[1]
            if ip not in src or dest!=peer or remote[1]!=5432 or not 0<port<65536:raise ValueError('socket identity')
            sock.settimeout(5);sock.sendall(struct.pack('!II',8,80877103))
            if sock.recv(1)!=b'S':raise ValueError('expected TLS offered')
            offers+=1;flows.append((ip,port,peer,5432))
    if addresses(source)!=src or addresses(target)!=dst:raise ValueError('DNS changed')
    if len(set(flows))!=len(dst) or dns_ips([x[0] for x in flows])!=src:raise ValueError('flow set')
    return {'kind':'smarton_private_probe_v1','source_dns':source,'target_dns':target,'source_address_count':len(src),'target_address_count':len(dst),'source_dns_sha':digest(src),'target_dns_sha':digest(dst),'flow_sha':digest(sorted(flows)),'flow_count':len(flows),'tls_offer_count':offers}

def main():
    if any(k.startswith(('PG','POSTGRES_','DATABASE_','OPENAI_','HIGGSFIELD_')) for k in os.environ):raise ValueError('unexpected environment')
    allowed={'SMARTON_PROBE_SOURCE','SMARTON_PROBE_TARGET','SMARTON_PROBE_ENABLE'}
    if {k for k in os.environ if k.startswith('SMARTON_')}!=allowed or os.environ['SMARTON_PROBE_ENABLE']!='1':raise ValueError('probe disabled')
    print(json.dumps(probe(os.environ['SMARTON_PROBE_SOURCE'],os.environ['SMARTON_PROBE_TARGET']),sort_keys=True),flush=True)
if __name__=='__main__':
    try:main()
    except Exception:print('SMARTon private probe rejected',file=sys.stderr);sys.exit(1)
