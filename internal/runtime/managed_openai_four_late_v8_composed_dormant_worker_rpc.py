"""Review-only, scoped post-lease A01/A02/A13/A14 attempt worker RPC, with no dispatch operation.

A trusted independent supervisor supplies the immutable plan and connected
SOCK_SEQPACKET channel. Only the broker has the original attempt LOGIN DSN;
the worker can ask for three fixed decisions for that one approved request.
The isolated process tests provision an independent broker and clean-exec worker
with no runtime DSN/no IP sockets. This review executable pins literal disposable
PG only; production custody, provider/audit-output lifecycle remain unimplemented.
"""
from contextlib import closing
from dataclasses import dataclass, asdict
from hashlib import sha256
import fcntl
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import time

from internal.runtime.gm_metadata_peer_proposal import _start_ticks
from internal.runtime.provider_broker_process_proposal import _wire, _parse, _isolated_process_identity
from internal.runtime.role_process_preflight import CA, DB_RE, parse_dsn
from internal.skills.loader import _hex, _id
from internal.skills.role_envelope import RoleJob, ArtifactInput, Handoff
from internal.skills.role_attempts import (
    RoleAttemptRepository, AttemptUnavailable, _digest, _key_tuple,
    _SQL_CURRENT, _SQL_CLAIM, _SQL_FINISH,
)
from internal.skills.role_execution import (
    ExecutionKey, Authority, AttemptBinding, AttemptClaim, Completion, State, _key_ok,
)

ROLE = 'role_attempt_runtime'
DSN = 'smarton-role-attempt-dsn'
ROOT = Path('/run/secrets')
PURPOSE = 'managed-openai-attempt-worker-rpc-v8-four-a02-a13-route-composed-dormant'
REVIEW_DB = 'smarton_w07_service'
REVIEW_HOST = '127.0.0.1'
REVIEW_PORT = '55432'
MAX_PLAN = 32768
MAX_PACKET = 1024
OPS = ('current', 'claim', 'finish_unknown')
# Existing canonical function ACLs remain unchanged. The reviewed current
# guard and its private exact source gates are fixed source pins; even an
# independent plan cannot substitute the old base-only canonical current.
_COMMON_PINS = (
    ('snapshot_v1.role_attempt_current(text,text,text,text,bigint)','fec8107d8f6126218e15a7680400b78cc6f149025f74c4b87f7b7e60b921f3b2',True,'v',True),
    ('snapshot_v1.claim_role_attempt(text,text,text,text,bigint,text,text,text)',None,True,'v',True),
    ('snapshot_v1.finish_role_attempt(text,text,text,text,bigint,text,text,text,text,text,text,text,bigint,bigint,bigint)',None,True,'v',True),
    ('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','3427c0a0df889ecd907dadccddfddf3b2812f3303d595ccecf72c1a021676fc3',False,'v',False),
)
_STAGE_PINS = {
    'A01':(('snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)','065e5b2ad2d3089669850a4c433c3b75d8097a04ed1ad7d8e033a852750d729a',False,'v',False),),
    'A02':(('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67',False,'v',False),
           ('snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb)','b850d687b0b66de149654ec92b9a4be743c0612bc48e412b787b88d8b692af79',False,'v',False),
           ('snapshot_v1.manifest_a02_runtime_pins()','88950566e1b2866aa2efbdd240a8c7f5ec6fd1aa68e5bd6ce9f3688e5283debe',False,'s',False)),
    'A13':(('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','ac93eb900c41c6be6cde48d643545b495bb14ae299d42140048ec9ee5f10d05f',False,'v',False),
           ('snapshot_v1.manifest_a13_effective_descriptor(text,text,text,text,jsonb)','e855340cc7303f293fc636bce2051e964a816bbfd0ce2f5313c9abc35e62ae77',False,'v',False),
           ('snapshot_v1.manifest_a13_runtime_pins()','ff9fb2957b469f674d0efcf82accdc9fec9527898c7d4d35c720a92885007bb9',False,'s',False)),
    'A14':(('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','ad44d175977edc09bf62d2624986211b9902d5d06886e8d23ebe79abdb15e21b',False,'v',False),
           ('snapshot_v1.manifest_a14_derivation_pins()','26cae94b62c800b4904ca078db8f47674fc438ef179bc4a88c5af3d34d53d7cb',False,'s',False),
           ('snapshot_v1.manifest_a14_derivation_seams()','8bc0bd742d5ac122a0f9e180aa90bec7a43b83ab69dca58e8b706ed7f204477f',False,'s',False)),

}

def pin_specs(stage):return _COMMON_PINS+_STAGE_PINS[stage]

def signatures(stage):return tuple(x[0] for x in pin_specs(stage))
_PIN_SQL = """SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.prosecdef,
        p.provolatile::text,r.rolname,p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1
          AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
        has_function_privilege(session_user,p.oid,'EXECUTE'),
        NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          WHERE a.grantee<>p.proowner AND NOT (%s AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=session_user)
             AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
        FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure(%s)"""
_IDENTITY_SQL = """SELECT current_database(),current_user,session_user,
        current_setting('transaction_isolation'),current_setting('transaction_read_only'),pg_my_temp_schema()=0,
        nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.attempt_worker',true),''),
        rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
        NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
        NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY'),
        NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','public')
          AND has_schema_privilege(current_user,n.oid,'CREATE')),
        coalesce((SELECT s.ssl FROM pg_stat_ssl s WHERE s.pid=pg_backend_pid()),false),
        current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')
        FROM pg_roles r WHERE rolname=current_user"""

class RPCBlocked(RuntimeError):
    """No SQL, credentials or peer values in error messages."""

def need(ok):
    if not ok:
        raise RPCBlocked('attempt worker RPC unavailable')

def _integer(x, lo, hi):
    return type(x) is int and lo <= x <= hi

def _read_root_fd(fd):
    need(type(fd) is int and fd >= 0
         and fcntl.fcntl(fd,fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)
    def shape(s):
        return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,
                s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    a=os.fstat(fd)
    need(stat.S_ISREG(a.st_mode) and a.st_uid == 0 and a.st_nlink == 1
         and stat.S_IMODE(a.st_mode) in (0o400,0o440,0o444)
         and 0 < a.st_size <= MAX_PLAN)
    raw=os.pread(fd,MAX_PLAN+1,0)
    need(len(raw)==a.st_size and shape(os.fstat(fd))==shape(a))
    return raw

@dataclass(frozen=True, slots=True, repr=False)
class Plan:
    stage: str
    key: ExecutionKey
    worker_uid: int
    worker_pid: int
    worker_start: int
    broker_uid: int
    broker_pid: int
    broker_start: int
    expires_at: int
    database: str
    authority_sha256: str
    request_sha256: str
    role_job: RoleJob
    pins: tuple
    plan_sha256: str

def valid_plan(p,clock=time.time):
    now=clock()
    return (type(p) is Plan and type(now) in (int,float) and
        _integer(p.expires_at,1,253402300799) and 0 < now < p.expires_at <= now+120
        and _key_ok(p.key) and p.key.lease_generation in (1,2)
        and all(_integer(x,1,2**63-1) for x in
          (p.worker_uid,p.worker_pid,p.worker_start,p.broker_uid,p.broker_pid,p.broker_start))
        and p.worker_uid!=p.broker_uid and p.worker_pid!=p.broker_pid
        and type(p.stage) is str and p.stage in _STAGE_PINS and p.database==REVIEW_DB
        and all(_hex(x) for x in (p.authority_sha256,p.request_sha256,p.plan_sha256))
        and type(p.role_job) is RoleJob and p.role_job.tenant==p.key.tenant
        and p.role_job.actor_id==p.key.worker_actor
        and type(p.pins) is tuple and tuple(x[0] for x in p.pins)==signatures(p.stage)
        and all(_hex(x[1]) for x in p.pins)
        and all(fixed is None or dict(p.pins).get(sig)==fixed for sig,fixed,_,_,_ in pin_specs(p.stage)))

def _job(obj,key):
    need(type(obj) is dict and set(obj)=={'tenant','inputs','handoffs','actor_id'}
         and obj['tenant']==key.tenant and obj['actor_id']==key.worker_actor
         and type(obj['inputs']) is list and len(obj['inputs'])<=32
         and type(obj['handoffs']) is list and len(obj['handoffs'])<=128)
    inputs=[]
    for item in obj['inputs']:
        need(type(item) is dict and set(item)==set(ArtifactInput.__dataclass_fields__)
             and _id(item['id']) and item['tenant']==key.tenant and _id(item['kind'])
             and _hex(item['digest']) and _id(item['provenance']) and item['verified'] is True
             and (item['producer_role'] is None or _id(item['producer_role']))
             and (item['target_sha256'] is None or _hex(item['target_sha256']))
             and all(item[k] is None or _id(item[k]) for k in ('reviewer_id','producer_id','verdict')))
        inputs.append(ArtifactInput(**item))
    handoffs=[]
    for item in obj['handoffs']:
        need(type(item) is dict and set(item)=={'id','role'} and _id(item['id']) and _id(item['role']))
        handoffs.append(Handoff(**item))
    need(len({x.id for x in inputs})==len(inputs) and len({x.id for x in handoffs})==len(handoffs))
    return RoleJob(key.tenant,tuple(inputs),tuple(handoffs),key.worker_actor)

def load_plan(fd,clock=time.time):
    raw=_read_root_fd(fd)
    obj=_parse(raw,MAX_PLAN)
    need(set(obj)=={'purpose','stage','key','worker_uid','worker_pid','worker_start','broker_uid',
        'broker_pid','broker_start','expires_at','database','authority_sha256','request_sha256','role_job','pins'}
        and obj['purpose']==PURPOSE and type(obj['stage']) is str and obj['stage'] in _STAGE_PINS and type(obj['key']) is dict
        and set(obj['key'])==set(ExecutionKey.__dataclass_fields__) and type(obj['pins']) is dict
        and set(obj['pins'])==set(signatures(obj['stage'])))
    key=ExecutionKey(**obj['key']); need(_key_ok(key))
    job=_job(obj['role_job'],key)
    p=Plan(obj['stage'],key,obj['worker_uid'],obj['worker_pid'],obj['worker_start'],obj['broker_uid'],
           obj['broker_pid'],obj['broker_start'],obj['expires_at'],obj['database'],
           obj['authority_sha256'],obj['request_sha256'],job,tuple((sig,obj['pins'][sig]) for sig in signatures(obj['stage'])),
           sha256(raw).hexdigest())
    need(valid_plan(p,clock))
    return p

def peer_current(conn,p,side,clock=time.time):
    try:
        if (side not in ('worker','broker') or type(conn) is not socket.socket or
            conn.family!=socket.AF_UNIX or conn.type!=socket.SOCK_SEQPACKET or not valid_plan(p,clock)):
            return False
        mine=(p.worker_pid,p.worker_uid,p.worker_start) if side=='worker' else (p.broker_pid,p.broker_uid,p.broker_start)
        other=(p.broker_pid,p.broker_uid,p.broker_start) if side=='worker' else (p.worker_pid,p.worker_uid,p.worker_start)
        pid,uid,gid=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
        return ((os.getpid(),os.geteuid(),_start_ticks(os.getpid()))==mine and
                (pid,uid,_start_ticks(pid))==other and gid==other[1] and
                _isolated_process_identity(mine[0],mine[1]) and _isolated_process_identity(other[0],other[1]) and _start_ticks(mine[0])==mine[2] and _start_ticks(other[0])==other[2])
    except Exception:return False

def _load_database(db):
    need(db==REVIEW_DB)
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        ds=os.fstat(d); need(ds.st_uid==0 and not ds.st_mode & 0o022 and set(os.listdir(d))=={CA,DSN})
        def read(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
            try:
                a=os.fstat(fd)
                need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and
                     stat.S_IMODE(a.st_mode) in ((0o400,0o440,0o444) if name==CA else (0o400,0o440))
                     and 0<a.st_size<=limit)
                raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
                need(len(raw)==a.st_size and
                     (a.st_dev,a.st_ino,a.st_uid,a.st_gid,a.st_mode,a.st_nlink,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
                     ==(b.st_dev,b.st_ino,b.st_uid,b.st_gid,b.st_mode,b.st_nlink,b.st_size,b.st_mtime_ns,b.st_ctime_ns))
                return raw
            finally:os.close(fd)
        read(CA,65536)
        cfg=parse_dsn(read(DSN,4096),ROLE,db)
        need((cfg.get('host'),cfg.get('port'),cfg.get('dbname'))==(REVIEW_HOST,REVIEW_PORT,REVIEW_DB))
        return cfg
    finally:os.close(d)

class PinnedAttemptRepository(RoleAttemptRepository):
    """Narrow broker-only canonical SQL. Existing DB grants/fences unchanged.

    Source-reviewed SQL pins are supplied by the independent supervisor,
    never inferred from a worker or accepted from the wire. No inherited
    dispatch or audit method can pass the _run gate.
    """
    def __init__(self,connect,p,peer,clock=time.time):
        need(valid_plan(p,clock) and callable(peer))
        self._plan=p;self._peer=peer;self._clock=clock
        super().__init__(connect,p.key,lambda k:p.role_job if k==p.key else None,
                         expected_database=p.database,production_mode=True,provider_mode='openai')

    def _run(self,sql,args):
        p=self._plan
        try:
            need(self._peer() and valid_plan(p,self._clock) and
                 type(args) is tuple and args[:5]==_key_tuple(p.key))
            if sql==_SQL_CURRENT:
                need(len(args)==5)
            elif sql==_SQL_CLAIM:
                need(len(args)==8 and args[5:7]==(p.authority_sha256,p.request_sha256)
                     and type(args[7]) is str and re.fullmatch('[a-f0-9]{32}',args[7]))
            elif sql==_SQL_FINISH:
                need(len(args)==15 and type(args[5]) is str and re.fullmatch('[a-f0-9]{32}',args[5])
                     and _id(args[6]) and args[7:10]==(p.authority_sha256,p.request_sha256,'UNKNOWN_EXTERNAL')
                     and args[10:]==(None,None,None,None,None))
            else:
                raise RPCBlocked('attempt worker RPC unavailable')
            with closing(self._connections()) as db:
                need(db.autocommit is False and db.info.transaction_status.name=='IDLE')
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    need(db.execute(_IDENTITY_SQL).fetchone()==
                        (p.database,ROLE,ROLE,'read committed','off',True,None,None,
                         True,True,True,True,True,'0','0'))
                    for sig,fixed,definer,volatility,granted in pin_specs(p.stage):
                        digest=dict(p.pins)[sig]
                        need(db.execute(_PIN_SQL,(granted,sig)).fetchone()==
                             (digest,definer,volatility,'snapshot_owner',True,granted,True))
                    need(db.execute("SELECT set_config('smarton.tenant',%s,true)",(p.key.tenant,)).fetchone()==(p.key.tenant,))
                    need(db.execute("SELECT set_config('smarton.attempt_worker',%s,true)",(p.key.worker_actor,)).fetchone()==(p.key.worker_actor,))
                    # Merely a stricter validation selector; scope is the
                    # independently authenticated immutable plan. SQL never
                    # treats this caller GUC as permission to relax a gate.
                    need(db.execute("SELECT set_config('smarton.managed_rpc_stage',%s,true)",(p.stage,)).fetchone()==(p.stage,))
                    need(db.execute("SELECT set_config('smarton.managed_rpc_request',%s,true)",(p.request_sha256,)).fetchone()==(p.request_sha256,))
                    need(self._peer() and valid_plan(p,self._clock))
                    rows=db.execute(sql,args).fetchall()
            return rows
        except Exception:raise AttemptUnavailable('attempt transaction unconfirmed') from None

def _packet(p,seq,op):
    return {'purpose':PURPOSE,'plan_sha256':p.plan_sha256,'sequence':seq,
            'operation':op,'request_sha256':p.request_sha256}

def _reply(p,seq,decision):
    return {'purpose':PURPOSE,'plan_sha256':p.plan_sha256,'sequence':seq,'decision':decision}

def _send(c,obj):
    raw=_wire(obj); need(0<len(raw)<=MAX_PACKET and c.send(raw)==len(raw))

def _recv(c):
    raw,anc,flags,_=c.recvmsg(MAX_PACKET+1,0)
    need(not anc and not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC))
    return _parse(raw,MAX_PACKET)

def _authority(repo,p):
    a=repo.current(p.key)
    if (type(a) is Authority and a.key==p.key and a.role==p.stage and
            a.policy_version==('policy-1' if p.stage=='A13' else 'role-artifact-v2') and a.provider=='openai'
            and type(a.model) is str and re.fullmatch(r'gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}',a.model) is not None and not a.model.startswith('gpt-fixture') and a.route=='gpt-primary'
            and a.role_job==p.role_job and _digest(a)==p.authority_sha256
            and p.expires_at<=min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at)):
        return a
    return None

def serve(conn,p,repo,clock=time.time):
    """One bounded current -> claim -> conservative terminal session.

    PRECLAIM must already exist independently in the canonical database.
    No audit or presend is exposed. Unknown terminal intentionally retains
    the operating hold; no output, usage or receipt is accepted. Disconnect
    or an unconfirmed transaction ends the session, never retries a claim.
    """
    need(type(repo) is PinnedAttemptRepository and repo._plan==p)
    current=lambda:peer_current(conn,p,'broker',clock)
    claim=None;binding=None
    for seq,op in enumerate(OPS,1):
        try:
            need(current())
            conn.settimeout(min(15,max(.1,p.expires_at-clock())))
            request=_recv(conn)
            need(_wire(request)==_wire(_packet(p,seq,op)) and current())
            if op=='current':
                decision='CURRENT' if _authority(repo,p) is not None else 'HOLD'
            elif op=='claim':
                authority=_authority(repo,p)
                if authority is None:decision='HOLD'
                else:
                    binding=AttemptBinding(authority,p.request_sha256)
                    claim=repo.claim(binding)
                    decision='CLAIMED' if type(claim) is AttemptClaim else 'HOLD'
            else:
                need(type(claim) is AttemptClaim and type(binding) is AttemptBinding)
                state=repo.finish(claim,binding,Completion(State.UNKNOWN_EXTERNAL,p.request_sha256,None,None,None,None))
                decision='UNKNOWN_EXTERNAL' if state is State.UNKNOWN_EXTERNAL else 'UNCONFIRMED'
            need(current())
            _send(conn,_reply(p,seq,decision))
            if decision in ('HOLD','UNCONFIRMED') or op=='finish_unknown':
                # Hold the kernel peer until the worker checks the terminal
                # response and closes. Extra bytes cannot authorize anything.
                try:conn.recv(1)
                except OSError:pass
                return decision=='UNKNOWN_EXTERNAL'
        except Exception:
            # No second operation or implicit retry after invalid frame,
            # peer loss, expiry, DB error or unconfirmed commit.
            return False
    return True

class AttemptWorkerClient:
    """No DB configuration, credential, SQL, provider, audit or raw output API."""
    def __init__(self,conn,plan_fd,clock=time.time):
        self._conn=conn;self._plan=load_plan(plan_fd,clock);self._clock=clock;self._seq=0;self._closed=False
        need(peer_current(conn,self._plan,'worker',clock))
    def _step(self,op,wanted):
        if self._closed:return False
        try:
            need(self._seq<len(OPS) and OPS[self._seq]==op and
                 peer_current(self._conn,self._plan,'worker',self._clock))
            self._seq+=1
            self._conn.settimeout(min(15,max(.1,self._plan.expires_at-self._clock())))
            _send(self._conn,_packet(self._plan,self._seq,op))
            result=_recv(self._conn)
            ok=(_wire(result)==_wire(_reply(self._plan,self._seq,wanted)) and
                peer_current(self._conn,self._plan,'worker',self._clock))
            if not ok or op=='finish_unknown':self._closed=True
            return ok
        except Exception:self._closed=True;return False
    def current(self):return self._step('current','CURRENT')
    def claim(self):return self._step('claim','CLAIMED')
    def finish_unknown(self):return self._step('finish_unknown','UNKNOWN_EXTERNAL')

def startup(fd,conn):
    need(os.geteuid()!=0 and os.environ.get('SMARTON_ATTEMPT_RPC_ENABLE')=='disposable_managed_openai_four_late_v8_composed_dormant_metadata')
    need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_','PYTHON')) or
        k.lower().endswith('_proxy') or k in ('SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ))
    p=load_plan(fd);peer=lambda:peer_current(conn,p,'broker')
    need(peer())
    cfg=_load_database(p.database);need(peer())
    import psycopg
    return serve(conn,p,PinnedAttemptRepository(lambda:psycopg.connect(**cfg,autocommit=False),p,peer))

def main():
    # Actual review-only process. It never starts a provider transport and
    # always exits HOLD, even if a conservative attempt terminal is persisted.
    try:
        need(len(sys.argv)==1)
        with socket.socket(fileno=4) as conn:
            startup(3,conn)
    except Exception:pass
    print('managed OpenAI attempt worker RPC: HOLD (provider and output unavailable)',flush=True)
    return 78

if __name__=='__main__':sys.exit(main())
