"""Review-only formatter/verifier for trusted Railway control-plane flow rows.
No API calls, no external credentials, no HBA application. Claims must come
from exact authorized MCP response, not app logs alone or untrusted JSON.
"""
from dataclasses import dataclass
from datetime import datetime,timezone,timedelta
from ipaddress import ip_address,ip_network
import hashlib,json,re

HOST=re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.railway\.internal',re.ASCII)
ID=re.compile(r'[a-zA-Z0-9_-]{1,128}',re.ASCII)
V4=tuple(ip_network(v) for v in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
V6=ip_network('fc00::/7')
COLUMNS=('timestamp','service','deployment','replica','direction','peer_kind','peer','src_addr','src_port','dst_addr','dst_port')
RUNTIME=tuple(sorted(('snapshot_reader','queue_runtime','queue_reviewer','session_resolver','session_issuer','session_revoker','connector_reader','connector_audit')))
DENY_HEAD='# Isolated database container only. Actual platform network independently verified.\nlocal all all trust\nhostnossl all all 0.0.0.0/0 reject\nhostnossl all all ::/0 reject\n'
DENY_TAIL='host all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n'

def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()
def private_ip(value):
    if type(value) is not str or '%' in value:raise ValueError('private IP')
    ip=ip_address(value)
    if not ((ip.version==4 and any(ip in n for n in V4)) or (ip.version==6 and ip in V6 and ip.ipv4_mapped is None)):raise ValueError('private IP')
    return str(ip)
def dns_ips(values):
    if not isinstance(values,(set,list,tuple)) or not values:raise ValueError('DNS')
    ips=sorted({private_ip(v) for v in values})
    if any(sum(ip_address(a).version==v for a in ips)>1 for v in (4,6)):raise ValueError('ambiguous DNS')
    return ips

def port(value):
    if type(value) is str and value.isascii() and value.isdecimal():value=int(value)
    if type(value) is not int or not 0<value<=65535:raise ValueError('port')
    return value

def moment(value):
    if type(value) is not str:raise ValueError('timestamp')
    parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
    if parsed.tzinfo is None:raise ValueError('timestamp')
    return parsed.astimezone(timezone.utc)

@dataclass(frozen=True)
class Service:
    service: str
    deployment: str
    replica: str
    dns: str
    def __post_init__(self):
        if not all(type(x) is str and ID.fullmatch(x) for x in (self.service,self.deployment,self.replica)) or not isinstance(self.dns,str) or not HOST.fullmatch(self.dns):raise ValueError('service identity')

@dataclass(frozen=True)
class Candidate:
    # These addresses are private review material only, never public logs.
    source: Service
    target: Service
    addresses: tuple
    proof_sha: str
    expires_at: datetime


def _rows(response,environment,start,end):
    if type(response) is not dict or response.get('resultType')!='rows' or response.get('warnings')!=[] or response.get('environment',{}).get('id')!=environment:raise ValueError('flow response scope')
    span=response.get('range')
    if type(span) is not dict or moment(span.get('start'))!=start or moment(span.get('end'))!=end:raise ValueError('flow range')
    payload=response.get('rows')
    if type(payload) is not dict or payload.get('hasMore')!={'older':False,'newer':False}:raise ValueError('flow pagination')
    columns=payload.get('columns');values=payload.get('rows')
    if type(columns) is not list or tuple(c.get('name') for c in columns)!=COLUMNS or type(values) is not list or not 1<=len(values)<=500:raise ValueError('flow columns/rows')
    out=[]
    for row in values:
        if type(row) is not list or len(row)!=len(COLUMNS):raise ValueError('flow row')
        out.append(dict(zip(COLUMNS,row)))
    return out


def correlate(*,project,received_project,environment,source,target,source_after,target_after,egress,ingress,probe_event,probe_log_time,window_start,window_end,now,direction_out,direction_in,peer_kind):
    """Fail closed on stale, ambiguous, changed deployment or missing proof.
    `received_project` and event log timestamp must originate from the trusted
    platform request context. This function does not authenticate MCP itself.
    Direction/peer labels must be independently observed in actual schema rows,
    never guessed. Probe event supplies only digests and counts, not addresses.
    """
    if not isinstance(source,Service) or not isinstance(target,Service) or source==target or source.service==target.service or source.dns==target.dns or source!=source_after or target!=target_after:raise ValueError('service identity changed')
    if project!=received_project or not all(isinstance(x,str) and ID.fullmatch(x) for x in (project,environment)):raise ValueError('project scope')
    if (direction_out,direction_in) not in (('egress','ingress'),('outbound','inbound'),('out','in')) or peer_kind!='service':raise ValueError('verified platform vocabulary required')
    start,end,now,logtime=map(moment,(window_start,window_end,now,probe_log_time))
    if not start<end<=now or (end-start).total_seconds()>120 or (now-start).total_seconds()>120 or not start<=logtime<=end or (now-logtime).total_seconds()>60:raise ValueError('fresh flow window')
    if type(probe_event) is not dict or set(probe_event)!={'kind','source_dns','target_dns','source_address_count','target_address_count','source_dns_sha','target_dns_sha','flow_sha','flow_count','tls_offer_count'} or probe_event['kind']!='smarton_private_probe_v1' or probe_event['source_dns']!=source.dns or probe_event['target_dns']!=target.dns:raise ValueError('probe event scope')
    for k in ('source_dns_sha','target_dns_sha','flow_sha'):
        if type(probe_event[k]) is not str or not re.fullmatch(r'[a-f0-9]{64}',probe_event[k]):raise ValueError('probe digest')
    for k in ('source_address_count','target_address_count','flow_count','tls_offer_count'):
        if type(probe_event[k]) is not int or not 1<=probe_event[k]<=2:raise ValueError('probe counts')
    if probe_event['source_address_count']!=probe_event['target_address_count'] or probe_event['flow_count']!=probe_event['target_address_count'] or probe_event['tls_offer_count']!=probe_event['flow_count']:raise ValueError('incomplete probe')
    def extract(response,expected,peer,direction):
        rows={}
        for row in _rows(response,environment,start,end):
            if (row['service'],row['deployment'],row['replica'],row['direction'],row['peer_kind'],row['peer'])!=(expected.service,expected.deployment,expected.replica,direction,peer_kind,peer.service):raise ValueError('flow peer or epoch mismatch')
            t=moment(row['timestamp'])
            if not start<=t<=end or abs((t-logtime).total_seconds())>30:raise ValueError('flow timestamp')
            src,dst=private_ip(row['src_addr']),private_ip(row['dst_addr']);sport,dport=port(row['src_port']),port(row['dst_port'])
            if dport!=5432 or ip_address(src).version!=ip_address(dst).version or src==dst:raise ValueError('flow endpoint')
            key=(src,sport,dst,dport)
            rows.setdefault(key,set()).add(t)
        return rows
    out=extract(egress,source,target,direction_out);ins=extract(ingress,target,source,direction_in)
    if set(out)!=set(ins) or len(out)!=probe_event['flow_count']:raise ValueError('unpaired flow')
    for key in out:
        if not any(abs((a-b).total_seconds())<=10 for a in out[key] for b in ins[key]):raise ValueError('unpaired timestamp')
    pairs=sorted(out);src_ips=dns_ips([p[0] for p in pairs]);dst_ips=dns_ips([p[2] for p in pairs])
    if (len(src_ips)!=probe_event['source_address_count'] or len(dst_ips)!=probe_event['target_address_count'] or digest(src_ips)!=probe_event['source_dns_sha'] or digest(dst_ips)!=probe_event['target_dns_sha'] or digest(pairs)!=probe_event['flow_sha']):raise ValueError('DNS/flow mismatch')
    expiry=min(logtime.replace(microsecond=0)+timedelta(seconds=60),end+timedelta(seconds=30))
    if expiry<=now:raise ValueError('probe expired')
    return Candidate(source,target,tuple(src_ips),digest({'project':project,'environment':environment,'source':source.__dict__,'target':target.__dict__,'pairs':pairs,'logtime':logtime.isoformat()}),expiry)


def reviewed_hba(candidate,phase,now):
    """Exact candidate only; no automatic application or authorization.
    Bootstrap/migrate are separate one-shot reviewed scopes; never runtime admin.
    """
    if type(candidate) is not Candidate or moment(now)>=candidate.expires_at:raise ValueError('expired candidate')
    roles={'bootstrap':('smarton_admin',),'migrate':('snapshot_owner',),'runtime':RUNTIME}.get(phase)
    if roles is None:raise ValueError('phase')
    addresses=dns_ips(candidate.addresses)
    return DENY_HEAD+''.join(f'hostssl smarton {role} {ip}/{32 if ip_address(ip).version==4 else 128} scram-sha-256\n' for role in roles for ip in addresses)+DENY_TAIL
