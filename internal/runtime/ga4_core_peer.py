"""Fixed one-plan Unix peer protocol for independent GA4 audit/append services.

No generic SQL, selectable path, HTTP listener, key or receipt retry.
The source process and two independent service processes use fixed distinct
kernel UIDs/GIDs. PostgreSQL validates exact consent and sealed payload itself.
"""
from dataclasses import dataclass
from datetime import date
from hashlib import sha256
import json
import os
import re
import socket
import stat
import struct
import time

UIDS={'source':1185,'audit':1186,'append':1187}
IPC_GID=1188
IPC_ROOT='/run/smarton-ga4-ipc'
DATABASE='smarton'
_ROLES=('source','audit','append')
_HEX=re.compile(r'[a-f0-9]{64}',re.ASCII)
_MAX=8192

def need(ok):
    if not ok:raise ValueError('GA4 isolated peer unavailable')

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

def strict_json(raw):
    def unique(items):
        result=dict(items);need(len(result)==len(items));return result
    def reject(_):raise ValueError('GA4 isolated peer unavailable')
    return json.loads(raw,object_pairs_hook=unique,parse_constant=reject)

def digest(value):
    need(type(value) is str and _HEX.fullmatch(value) is not None)
    return bytes.fromhex(value)

def hex_digest(value):
    need(type(value) is bytes and len(value)==32)
    return value.hex()

def integer(value,low=0,high=2**53-1):
    need(type(value) is int and low<=value<=high)
    return value

def label(value):
    need(type(value) is str and 1<=len(value)<=256 and value.strip()==value and all(ord(c)>=32 and not 127<=ord(c)<=159 for c in value))
    return value

@dataclass(frozen=True,slots=True,repr=False)
class Plan:
    action:bytes
    state:bytes
    token:bytes
    subject:str
    binding_sha:bytes
    generation:int
    expires:int
    peers:tuple
    pin:bytes

    def current(self):
        now=time.time();need(now+15<self.expires);return now

    def peer(self,kind):
        need(kind in _ROLES)
        return self.peers[_ROLES.index(kind)]

    def arguments(self):
        return (self.action,self.state,self.token)

def parse_plan(raw):
    d=strict_json(raw)
    keys={'version','purpose','actionSha256','stateSha256','tokenSha256','subject',
          'bindingSha256','credentialGeneration','expiresAt','peers'}
    need(type(d) is dict and set(d)==keys and type(d['version']) is int and d['version']==1
         and d['purpose']=='ga4-core-collector-v1' and type(d['peers']) is dict and set(d['peers'])==set(_ROLES))
    peers=tuple(digest(d['peers'][r]) for r in _ROLES)
    need(len(set(peers))==3)
    expires=integer(d['expiresAt'],1);now=time.time();need(now+15<expires<=now+600)
    return Plan(digest(d['actionSha256']),digest(d['stateSha256']),digest(d['tokenSha256']),
                label(d['subject']),digest(d['bindingSha256']),integer(d['credentialGeneration'],1),
                expires,peers,sha256(canonical(d)).digest())

def _encode_args(role,args,plan):
    need(role in ('audit','append') and type(args) in (tuple,list) and tuple(args[:3])==plan.arguments())
    if role=='append':
        need(len(args)==3);return [hex_digest(x) for x in args]
    need(len(args)==11 and type(args[5]) is date)
    return [*(hex_digest(x) for x in args[:5]),args[5].isoformat(),integer(args[6]),integer(args[7]),
            hex_digest(args[8]),hex_digest(args[9]),integer(args[10])]

def _decode_args(role,args,plan):
    need(type(args) is list and role in ('audit','append'))
    if role=='append':
        need(len(args)==3);result=tuple(digest(x) for x in args)
    else:
        need(len(args)==11 and type(args[5]) is str and len(args[5])==10)
        day=date.fromisoformat(args[5]);need(day.isoformat()==args[5])
        result=(*[digest(x) for x in args[:5]],day,integer(args[6]),integer(args[7]),
                digest(args[8]),digest(args[9]),integer(args[10]))
    need(result[:3]==plan.arguments())
    return result

def _recv_all(conn,n):
    need(type(n) is int and 0<n<=_MAX)
    out=bytearray()
    while len(out)<n:
        chunk=conn.recv(n-len(out));need(bool(chunk));out.extend(chunk)
    return bytes(out)

def _receive(conn):
    n=struct.unpack('!I',_recv_all(conn,4))[0]
    return strict_json(_recv_all(conn,n))

def _send(conn,obj):
    raw=canonical(obj);need(0<len(raw)<=_MAX)
    conn.sendall(struct.pack('!I',len(raw))+raw)

def _peer(conn,kind):
    need(kind in UIDS and hasattr(socket,'SO_PEERCRED'))
    pid,uid,gid=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    # The kernel reports PID 0 for a peer outside the current PID namespace.
    # Exact kernel UID/GID is the independent service identity; no shared PID
    # namespace is required or granted.
    need(pid>=0 and uid==gid==UIDS[kind])

def _directory(path,uid,gid,mode):
    st=os.lstat(path)
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==uid and st.st_gid==gid and stat.S_IMODE(st.st_mode)==mode)
    return st

def _socket_path(kind):
    need(kind in ('audit','append'))
    _directory(IPC_ROOT,0,IPC_GID,0o750)
    p=IPC_ROOT+'/'+kind
    _directory(p,UIDS[kind],IPC_GID,0o2710)
    return p+'/peer.sock'

def _check_socket(path,kind):
    st=os.lstat(path)
    need(stat.S_ISSOCK(st.st_mode) and st.st_uid==UIDS[kind] and st.st_gid==IPC_GID and stat.S_IMODE(st.st_mode)==0o660 and st.st_nlink==1)
    return st

def _request(plan,kind,op,extra=None):
    d={'version':1,'role':kind,'operation':op,'planSha256':plan.pin.hex()}
    if extra is not None:d['arguments']=extra
    return d

def _response(plan,kind,op,result):
    return {'version':1,'role':kind,'operation':op,'planSha256':plan.pin.hex(),'peerSha256':plan.peer(kind).hex(),'result':result}

class CoreExecutionPeer:
    """Source-side concrete peer client; no other role's DB credentials."""
    def __init__(self,kind,plan):
        need(kind in ('audit','append') and type(plan) is Plan)
        self.role=kind;self.db=DATABASE;self.peer=plan.peer(kind);self.plan=plan
        self._attested=False;self._called=False
    def _exchange(self,op,args=None):
        self.plan.current();path=_socket_path(self.role);_check_socket(path,self.role)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
            c.settimeout(12);c.connect(path);_peer(c,self.role)
            _send(c,_request(self.plan,self.role,op,args));reply=_receive(c)
        need(type(reply) is dict and set(reply)=={'version','role','operation','planSha256','peerSha256','result'})
        need(type(reply['version']) is int and reply['version']==1 and
             (reply['role'],reply['operation'],reply['planSha256'],reply['peerSha256'])==(self.role,op,self.plan.pin.hex(),self.peer.hex()))
        return reply['result']
    def attest(self):
        need(not self._attested and not self._called)
        need(self._exchange('attest') is True)
        self._attested=True;return True
    def call(self,args):
        need(self._attested and not self._called)
        data=_encode_args(self.role,args,self.plan);self._called=True
        result=self._exchange('call',data)
        if self.role=='audit':
            need(type(result) is bool);return result
        return None if result is None else digest(result)

def serve(kind,plan,role,attest_role):
    """One plan, one peer attest, at most one actual role call. Never retry."""
    need(kind in ('audit','append') and type(plan) is Plan and callable(attest_role))
    path=_socket_path(kind);need(not os.path.lexists(path))
    inode=None;attested=False;attempts=0
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
        try:
            listener.bind(path);os.chmod(path,0o660);st=_check_socket(path,kind);inode=(st.st_dev,st.st_ino)
            listener.listen(2)
            while time.time()+15<plan.expires and attempts<8:
                listener.settimeout(min(3,max(0.1,plan.expires-time.time()-15)))
                try:conn,_=listener.accept()
                except socket.timeout:continue
                with conn:
                    attempts+=1;conn.settimeout(8)
                    try:
                        _peer(conn,'source');req=_receive(conn);need(type(req) is dict)
                        op=req.get('operation')
                        need(op in ('attest','call') and type(req.get('version')) is int
                            and req==_request(plan,kind,op,req.get('arguments') if op=='call' else None))
                        plan.current()
                        if op=='attest':
                            need(not attested and attest_role() is True);_send(conn,_response(plan,kind,op,True));attested=True;continue
                        need(attested);args=_decode_args(kind,req['arguments'],plan)
                    except Exception:
                        continue  # Rejected request has not entered a DB mutation.
                    # Consume this process's one attempt BEFORE the independently
                    # authenticated exact SQL RPC. Ambiguous response is not retried.
                    try:
                        got=role.call(args)
                        if kind=='audit':need(type(got) is bool);value=got
                        else:value=None if got is None else hex_digest(got)
                        _send(conn,_response(plan,kind,'call',value))
                        return value is True if kind=='audit' else value is not None
                    except Exception:
                        return False
            return False
        finally:
            if inode is not None:
                try:
                    st=_check_socket(path,kind)
                    if (st.st_dev,st.st_ino)==inode:os.unlink(path)
                except Exception:pass
