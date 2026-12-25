"""Default-OFF private AF_UNIX provider broker process boundary, review only.

The worker adapter is a narrow TransportRequest -> TransportReply callable for
RoleExecutionCoordinator. It has no provider key, database, network transport,
resolver or callback. The broker side is a different uid/pid, independently
root-bound launch. A real provisioner and canonical DB gateway are still
required; original worker/SQL/dispatch stops are not modified or enabled.
"""
from dataclasses import dataclass
from hashlib import sha256
import base64,binascii,fcntl,json,os,re,socket,stat,struct,time
from internal.runtime.gm_metadata_peer_proposal import _start_ticks
from internal.runtime.provider_transport_broker_proposal import (
    BrokerLaunch,TrustedProviderGateway,TrustedProviderTransportBrokerProposal,
    exact_request_shape_sha256,_exact_launch,_exact_permit,
)
from internal.skills.deepseek_strategy_transport import DeepSeekStrategyTransport,_payload
from internal.skills.role_execution import TransportRequest,TransportReply,ApprovedEvidence,Usage,_sha,_key_ok,ExecutionKey
from internal.skills.loader import _hex

_MAX=131072
_BIND_MAX=4096

@dataclass(frozen=True,slots=True,repr=False)
class ProviderPeerBinding:
    worker_uid:int
    worker_pid:int
    worker_start_ticks:int
    broker_uid:int
    broker_pid:int
    broker_start_ticks:int
    tenant:str
    subject:str
    worker_actor:str
    job_id:str
    generation:int
    launch_sha256:str
    launch_epoch:int
    request_sha256:str
    payload_sha256:str
    request_shape_sha256:str
    expires_at:int

def _wire(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def _parse(raw,limit):
    def unique(items):
        if len(items)!=len(dict(items)):raise ValueError()
        return dict(items)
    if type(raw) is not bytes or not 0<len(raw)<=limit:raise ValueError()
    obj=json.loads(raw.decode('ascii'),object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    if type(obj) is not dict or _wire(obj)!=raw:raise ValueError()
    return obj

def _now(b,clock):
    n=clock()
    return type(n) in (int,float) and 0<n<b.expires_at

def _binding_valid(b,clock):
    return (type(b) is ProviderPeerBinding and all(type(x) is int and x>0 for x in (b.worker_uid,b.worker_pid,b.worker_start_ticks,b.broker_uid,b.broker_pid,b.broker_start_ticks,b.generation,b.launch_epoch,b.expires_at))
      and b.worker_uid!=b.broker_uid and b.worker_pid!=b.broker_pid
      and _key_ok(ExecutionKey(b.tenant,b.subject,b.job_id,b.worker_actor,b.generation))
      and all(_hex(x) for x in (b.launch_sha256,b.request_sha256,b.payload_sha256,b.request_shape_sha256))
      and _now(b,clock) and b.expires_at<=clock()+120)

def _load_binding(fd,clock):
    # Only inherited root-owned immutable read-only descriptor, never caller
    # path, mutable environment, peer supplied ids or arbitrary secret file.
    try:
        if type(fd) is not int or fd<0 or fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE!=os.O_RDONLY:return None
        a=os.fstat(fd)
        def shape(s):return (stat.S_ISREG(s.st_mode),s.st_uid,stat.S_IMODE(s.st_mode),s.st_nlink,s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if not stat.S_ISREG(a.st_mode) or a.st_uid!=0 or stat.S_IMODE(a.st_mode) not in (0o400,0o440,0o444) or a.st_nlink!=1 or not 0<a.st_size<=_BIND_MAX:return None
        raw=os.pread(fd,_BIND_MAX+1,0)
        if len(raw)!=a.st_size or shape(os.fstat(fd))!=shape(a):return None
        b=ProviderPeerBinding(**_parse(raw,_BIND_MAX))
        return b if _binding_valid(b,clock) else None
    except Exception:return None

def _isolated_process_identity(pid,uid):
    # Distinct effective UIDs alone do not protect a group-readable private
    # broker DSN. Check *current* real/effective/saved/filesystem UID/GID,
    # supplementary groups, and effective/permitted/ambient capabilities.
    # If procfs visibility is unavailable, there is no peer authority.
    rows={}
    with open('/proc/'+str(pid)+'/status','r',encoding='ascii') as fp:
        for line in fp:
            name,sep,value=line.partition(':')
            if not sep:continue
            if name in ('Uid','Gid','Groups'):
                if name in rows:return False
                rows[name]=[int(x) for x in value.split()]
            elif name in ('CapPrm','CapEff','CapAmb'):
                if name in rows:return False
                rows[name]=int(value.strip(),16)
    return rows=={'Uid':[uid]*4,'Gid':[uid]*4,'Groups':[],
                  'CapPrm':0,'CapEff':0,'CapAmb':0}


def _peer(conn,b,side,clock):
    try:
        if side not in ('worker','broker') or type(conn) is not socket.socket or conn.family!=socket.AF_UNIX or conn.type!=socket.SOCK_SEQPACKET or not _binding_valid(b,clock):return False
        mine=(b.worker_pid,b.worker_uid,b.worker_start_ticks) if side=='worker' else (b.broker_pid,b.broker_uid,b.broker_start_ticks)
        other=(b.broker_pid,b.broker_uid,b.broker_start_ticks) if side=='worker' else (b.worker_pid,b.worker_uid,b.worker_start_ticks)
        pid,uid,gid=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
        return ((os.getpid(),os.geteuid(),_start_ticks(os.getpid()))==mine and
                (pid,uid,_start_ticks(pid))==other and gid==other[1] and
                _isolated_process_identity(mine[0],mine[1]) and
                _isolated_process_identity(other[0],other[1]) and
                _start_ticks(mine[0])==mine[2] and _start_ticks(other[0])==other[2])
    except Exception:return False

def _send(conn,obj):
    raw=_wire(obj)
    if not 0<len(raw)<=_MAX or conn.send(raw)!=len(raw):raise ValueError()

def _recv(conn):
    raw,anc,flags,_=conn.recvmsg(_MAX+1,0)
    if anc or flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC):raise ValueError()
    return _parse(raw,_MAX)

def _b64(value):return base64.b64encode(value).decode('ascii')
def _bytes(value):
    if type(value) is not str:raise ValueError()
    raw=base64.b64decode(value,validate=True)
    if _b64(raw)!=value:raise ValueError()
    return raw

def _request(req,b):
    if type(req) is not TransportRequest or not _exact_request(req,b):raise ValueError()
    return dict(kind='provider-exact-request-v1',launch_sha256=b.launch_sha256,launch_epoch=b.launch_epoch,
      route=req.route,model=req.model,request_sha256=req.request_sha256,idempotency_key=req.idempotency_key,
      contract_sha256=req.contract_sha256,envelope_sha256=req.envelope_sha256,role=req.role,steps=list(req.steps),
      evidence=[dict(tenant=e.tenant,artifact_id=e.artifact_id,sha256=e.sha256,content=_b64(e.content),
                      model_input_authorized=e.model_input_authorized,approved_provider=e.approved_provider,scope_grant_id=e.scope_grant_id) for e in req.evidence],
      schema_json=_b64(req.schema_json),max_input_tokens=req.max_input_tokens,max_output_tokens=req.max_output_tokens,
      max_cost_microusd=req.max_cost_microusd,deadline=req.deadline,provider=req.provider)

def _exact_request(req,b):
    return (type(req) is TransportRequest and req.request_sha256==b.request_sha256
       and _sha(_payload(req))==b.payload_sha256 and exact_request_shape_sha256(req)==b.request_shape_sha256
       and all(e.tenant==b.tenant for e in req.evidence))

def _decode_request(obj,b):
    data=dict(obj)
    if (data.pop('kind',None),data.pop('launch_sha256',None),data.pop('launch_epoch',None))!=('provider-exact-request-v1',b.launch_sha256,b.launch_epoch):raise ValueError()
    if type(data.get('steps')) is not list or type(data.get('evidence')) is not list:raise ValueError()
    data['steps']=tuple(data['steps'])
    evidence=[]
    for item in data['evidence']:
        if type(item) is not dict:raise ValueError()
        row=dict(item);row['content']=_bytes(row['content']);evidence.append(ApprovedEvidence(**row))
    data['evidence']=tuple(evidence);data['schema_json']=_bytes(data['schema_json'])
    req=TransportRequest(**data)
    if _request(req,b)!=obj:raise ValueError()
    return req

def _response(reply,b):
    if type(reply) is not TransportReply or reply.outcome not in ('COMPLETE','NOT_SENT','UNKNOWN'):raise ValueError()
    val=dict(kind='provider-exact-response-v1',launch_sha256=b.launch_sha256,launch_epoch=b.launch_epoch,
             request_sha256=b.request_sha256,outcome=reply.outcome,reply=None,usage=None)
    if reply.outcome=='COMPLETE':
        if type(reply.raw_reply) is not bytes or not 1<=len(reply.raw_reply)<=65536 or type(reply.usage) is not Usage:raise ValueError()
        usage=[reply.usage.input_tokens,reply.usage.output_tokens,reply.usage.cost_microusd]
        if not all(type(x) is int and 0<=x<=100000000 for x in usage):raise ValueError()
        val.update(reply=_b64(reply.raw_reply),usage=usage)
    elif reply.raw_reply is not None or reply.usage is not None:raise ValueError()
    return val

def _decode_response(obj,b):
    reply=TransportReply(obj['outcome'],None if obj['reply'] is None else _bytes(obj['reply']),None if obj['usage'] is None else Usage(*obj['usage']))
    if _response(reply,b)!=obj:raise ValueError()
    return reply

def _bound_launch(launch,b,req,clock):
    return (type(launch) is BrokerLaunch and launch.key==ExecutionKey(b.tenant,b.subject,b.job_id,b.worker_actor,b.generation)
      and (launch.launch_sha256,launch.epoch,launch.request_sha256,launch.payload_sha256,launch.request_shape_sha256)==
          (b.launch_sha256,b.launch_epoch,b.request_sha256,b.payload_sha256,b.request_shape_sha256)
      and launch.expires_at>=b.expires_at and _exact_launch(launch,req,b.payload_sha256,clock()))

class IndependentCanonicalBrokerGateway(TrustedProviderGateway):
    """Reserved contract for separate DB/credential authority.
    No concrete production implementation in this source. Original runtime
    identity checks cannot be bypassed by SET ROLE, GUCs, or caller IDs.
    An authorized migration and independent provisioner are prerequisites."""

@dataclass(frozen=True,slots=True,repr=False)
class CanonicalProviderBrokerAdapter:
    """Actual existing product DeepSeek transport, composed only INSIDE broker.
    Default off; no production gateway exists in this proposal. Do not pass
    ordinary worker SQL role, decrypt environment or fixture gateway here.
    Existing DB send fences remain unchanged, including on enabled composition."""
    gateway:IndependentCanonicalBrokerGateway|None=None
    enabled:bool=False
    clock:object=time.time

    def execute_bound(self,req,b,peer_current):
        g=self.gateway
        if self.enabled is not True or not isinstance(g,IndependentCanonicalBrokerGateway) or not callable(peer_current):return TransportReply('NOT_SENT')
        try:
            launch=g.authenticated_launch()
            if not peer_current() or not _bound_launch(launch,b,req,self.clock):return TransportReply('NOT_SENT')
        except Exception:return TransportReply('NOT_SENT')
        consumed=None;attempted=False;uncertain=False;secret=None
        def consume(request,digest):
            nonlocal consumed,attempted,uncertain
            if attempted or not peer_current() or digest!=b.payload_sha256:return None
            attempted=True
            try:consumed=g.consume_exact(launch,request,digest)
            except Exception:uncertain=True;raise
            return consumed if _exact_permit(consumed,launch,request,digest,self.clock()) else None
        def count(body,model,config):
            if not peer_current() or consumed is None or config!=launch.configuration_sha256:return None
            return g.count(launch,consumed,body)
        def resolve(ref,config):
            nonlocal secret
            if not peer_current() or consumed is None or (ref,config)!=(launch.credential_ref,launch.configuration_sha256):return None
            secret=g.resolve_credential_current(launch,consumed)
            return secret
        def reverify(request,digest):
            nonlocal uncertain
            # Existing DeepSeekStrategyTransport invokes this only after
            # its real TLS connect, just before bytes. Canonical DB remains
            # the final authority and one-shot guard.
            if not peer_current() or consumed is None or digest!=b.payload_sha256:return None
            try:return g.reverify_after_tls(launch,request,digest,consumed)
            except Exception:uncertain=True;raise
        def usage(evidence):
            return g.verify_usage(launch,evidence) if peer_current() else None
        transport=DeepSeekStrategyTransport(consume_permit=consume,reverify_permit=reverify,resolve_credential=resolve,verify_usage=usage,token_count=count,enabled=True,clock=self.clock)
        reply=transport(req)
        if uncertain or (type(secret) is str and reply.raw_reply is not None and secret.encode('ascii') in reply.raw_reply):reply=TransportReply('UNKNOWN')
        secret=None
        if consumed is not None:
            try:
                if g.record_terminal(launch,reply.outcome,_sha(reply.raw_reply) if reply.outcome=='COMPLETE' else None) is not True:return TransportReply('UNKNOWN')
            except Exception:return TransportReply('UNKNOWN')
        return reply

class _BoundReviewGateway(TrustedProviderGateway):
    """Keep fixture gateway exact peer/launch binding throughout the call."""
    def __init__(self,g,b,req,current,clock):self.g=g;self.b=b;self.req=req;self.current=current;self.clock=clock
    def authenticated_launch(self):
        a=self.g.authenticated_launch()
        return a if self.current() and _bound_launch(a,self.b,self.req,self.clock) else None
    def _ok(self,a):return self.current() and _bound_launch(a,self.b,self.req,self.clock)
    def consume_exact(self,a,r,d):return self.g.consume_exact(a,r,d) if self._ok(a) else None
    def count(self,a,p,body):return self.g.count(a,p,body) if self._ok(a) else None
    def resolve_credential_current(self,a,p):return self.g.resolve_credential_current(a,p) if self._ok(a) else None
    def reverify_after_tls(self,a,r,d,p):return self.g.reverify_after_tls(a,r,d,p) if self._ok(a) else None
    def verify_usage(self,a,e):return self.g.verify_usage(a,e) if self._ok(a) else None
    def record_terminal(self,a,outcome,sha):return self.g.record_terminal(a,outcome,sha)

class ProviderBrokerServer:
    """Trusted provisioner passes accepted local socket and immutable root fd.
    No listener/path authority or deployment is created by this class."""
    def __init__(self,fd,*,adapter=None,enabled=False,clock=time.time):
        self._binding=_load_binding(fd,clock);self._adapter=adapter;self._enabled=enabled is True;self._clock=clock;self._used=False
    def serve_once(self,conn):
        if not self._enabled or self._used or self._binding is None:return False
        self._used=True;b=self._binding
        try:
            current=lambda:_peer(conn,b,'broker',self._clock)
            if not current():return False
            conn.settimeout(min(30,max(.1,b.expires_at-self._clock())))
            req=_decode_request(_recv(conn),b)
            if not current():return False
            if type(self._adapter) is CanonicalProviderBrokerAdapter:
                reply=self._adapter.execute_bound(req,b,current)
            elif type(self._adapter) is TrustedProviderTransportBrokerProposal:
                # Existing literal-loopback review component only, independently
                # authenticate and compare its exact launch before running.
                g=self._adapter.gateway
                if not isinstance(g,TrustedProviderGateway):return False
                bound=_BoundReviewGateway(g,b,req,current,self._clock)
                reply=TrustedProviderTransportBrokerProposal(bound,self._adapter.wire,self._adapter.enabled,self._clock).execute(req)
            else:return False
            if not current():return False # peer loss after consume/bytes is unknown to client
            _send(conn,_response(reply,b))
            return True
        except Exception:return False
        finally:
            try:conn.close()
            except Exception:pass

class BrokerWorkerTransport:
    """Only worker-facing callable. No key, resolver, DB factory, host or send callback."""
    def __init__(self,fd,conn,*,enabled=False,clock=time.time):
        self._binding=_load_binding(fd,clock);self._conn=conn;self._enabled=enabled is True;self._clock=clock;self._used=False
    def __call__(self,req):
        if not self._enabled or self._used or self._binding is None:return TransportReply('NOT_SENT')
        self._used=True;b=self._binding;conn=self._conn;began=False
        try:
            if not _peer(conn,b,'worker',self._clock):return TransportReply('NOT_SENT')
            obj=_request(req,b)
            conn.settimeout(min(30,max(.1,b.expires_at-self._clock())))
            began=True
            _send(conn,obj)
            reply=_decode_response(_recv(conn),b)
            if not _peer(conn,b,'worker',self._clock):return TransportReply('UNKNOWN')
            return reply
        except Exception:return TransportReply('UNKNOWN' if began else 'NOT_SENT')
        finally:
            try:conn.close()
            except Exception:pass
