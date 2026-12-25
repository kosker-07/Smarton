"""Review-only exact GM commitment broker positive six-source materialization.

The fixture/launcher supplies immutable root-bound scope, separate verified
TLS credentials, and an independently authenticated kernel peer. No provider,
worker route, plaintext key, financial hold or generic read endpoint.
"""
from contextlib import contextmanager,closing
from dataclasses import asdict
from hashlib import sha256
import json,os,socket,struct,time
from psycopg.types.json import Jsonb
from internal.runtime.gm_commitment_broker_proposal import (
    Enrollment,SourceIdentity,LockedSourceProjection,SourceAuthorityGateway,
    PrivateStoreOwnerGateway,GMCommitmentBrokerProposal,_valid_enrollment,
)
from internal.runtime.gm_private_store_custody_proposal import (
    CustodyEnrollment,CustodyAttestation,LockedCustodyAuthority,CustodyAuthorityGateway,
    OwnerLocalPrivateStoreCustody,
)
from internal.runtime.gm_openai_payload_vault_review import ProtectedPayloadVault
from internal.runtime.gm_input_bundle import GMInputSource,_VALID_BYTES
from internal.runtime.gm_preclaim import GMScopedProof
from internal.runtime.gm_metadata_peer_proposal import _start_ticks
from internal.runtime.worker_authority import PrivateDraftStore,_reviewed
from internal.skills.role_execution import Authority,ExecutionKey,_json
from internal.skills.role_envelope import ArtifactInput,RoleJob

SOURCE='gm_plan_projector';CUSTODY='gm_openai_storage_reader'
DB='smarton_w07_service'

class Denied(RuntimeError):pass
def need(x):
    if not x:raise Denied('GM materialization review denied')

def authority_from_wire(value):
    v=dict(value);v['key']=ExecutionKey(**v['key']);j=dict(v['role_job'])
    j['inputs']=tuple(ArtifactInput(**x) for x in j['inputs']);need(j['handoffs']==[]);j['handoffs']=()
    v['role_job']=RoleJob(**j);return Authority(**v)
def enrollment_from_wire(value):
    v=dict(value);v['key']=ExecutionKey(**v['key']);v['source_identities']=tuple(SourceIdentity(**x) for x in v['source_identities'])
    return Enrollment(**v)
def proof_for(e,expiry):
    return GMScopedProof(e.key,e.scope,'PLANNED',e.seal,e.source_tuple,expiry)

def _peer(sock,binding,side):
    try:
        who='custody' if side=='source' else 'source'
        own='source' if side=='source' else 'custody'
        pid,uid,gid=struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
        return ((pid,uid,gid)==(binding[who+'_pid'],binding[who+'_uid'],binding[who+'_uid'])
                and _start_ticks(pid)==binding[who+'_start'] and os.geteuid()==binding[own+'_uid']
                and os.getpid()==binding[own+'_pid'] and _start_ticks(os.getpid())==binding[own+'_start']
                and time.time()<binding['expires'])
    except Exception:return False

def _msg(sock,binding,side,value):
    need(_peer(sock,binding,side));raw=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
    need(len(raw)<=512 and sock.send(raw)==len(raw))
def _recv(sock,binding,side):
    need(_peer(sock,binding,side));raw=sock.recv(513);need(0<len(raw)<=512);value=json.loads(raw)
    need(type(value) is dict and json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')==raw)
    return value

def _prepare(db,role):
    need(db.autocommit is False and [x.val for x in db.pgconn.info if x.keyword==b'sslmode']==[b'verify-full'])
    db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
    db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
    need(db.execute("SELECT current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')").fetchone()==('0','0'))
    db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='60s'")
    need(db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
      coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false),
      rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
      FROM pg_roles r WHERE rolname=session_user""").fetchone()==(DB,role,role,True,True,True,True))

def _bound(db,h,e,expiry,metadata):
    vals=(h,metadata['base_sha'],metadata['plan_sha'],e.seal,e.source_tuple,e.projected_authority_sha,metadata['source_uid'],metadata['custody_uid'],metadata['store_device'],metadata['store_inode'],expiry,e.expires_at,
      e.key.tenant,e.key.subject,e.key.job_id,e.key.worker_actor,e.key.lease_generation,e.scope,e.provider,e.model,
      Jsonb([[x.kind,x.receipt,x.digest,x.source_job,x.source_generation,x.producer] for x in e.source_identities]))
    need(db.execute('SELECT gm_openai_materialize_v1.binding_exact('+','.join(['%s']*len(vals))+')',vals).fetchone()==(True,))

def _call(db,op,h,*args):
    sql={
      'source_enter':'SELECT gm_openai_materialize_v1.source_enter(%s)',
      'source_current':'SELECT gm_openai_materialize_v1.source_current(%s)',
      'source_completed':'SELECT gm_openai_materialize_v1.source_completed(%s)',
      'custody_register':'SELECT gm_openai_materialize_v1.custody_register(%s)',
      'custody_enter':'SELECT gm_openai_materialize_v1.custody_enter(%s)',
      'custody_current':'SELECT gm_openai_materialize_v1.custody_current(%s)',
      'custody_file_allowed':'SELECT gm_openai_materialize_v1.custody_file_allowed(%s,%s,%s,%s)',
      'custody_file':'SELECT gm_openai_materialize_v1.custody_file(%s,%s,%s,%s,%s)',
      'custody_finish':'SELECT gm_openai_materialize_v1.custody_finish(%s)',
    }[op]
    return db.execute(sql,(h,*args)).fetchone()==(True,)

class Projection(LockedSourceProjection):
    def __init__(self,e,expiry,current,rows):
        self.e,self.expiry,self.current,self._rows=e,expiry,current,rows
    def proof(self):
        return proof_for(self.e,self.expiry) if self.current() else None
    def sources(self):
        return self._rows if self.current() else ()

class SQLSourceGateway(SourceAuthorityGateway):
    def __init__(self,e,scope_sha,expiry,db_factory,sock,binding,metadata,authority,record_enabled,vault=None):
        self.e,self.h,self.expiry,self.factory,self.sock,self.binding=e,scope_sha,expiry,db_factory,sock,binding
        self.used=False;self.completed=False;self.metadata=metadata;self.phase='start';self.authority=authority;self.record_enabled=record_enabled is True;self.staged=None;self.recorded=False;self.vault=vault;self.payload_receipt=None
    def stage_payload(self,result,payload,projection):
        if self.vault is None or self.payload_receipt is not None or projection.proof() is None or result.execution_authorized is not False:return False
        self.payload_receipt=self.vault.stage(payload,result.payload_sha256);return True
    def stage_commitment(self,result,schema_sha,projection):
        if not self.record_enabled or self.staged is not None or projection.proof() is None or result.execution_authorized is not False or (result.projected_authority_sha256,result.source_tuple_sha256,result.seal_sha256,result.expires_at)!=(self.e.projected_authority_sha,self.e.source_tuple,self.e.seal,self.e.expires_at):return False
        self.staged=(result,schema_sha);return True
    @contextmanager
    def open_locked(self,e):
        need(e==self.e and not self.used and _peer(self.sock,self.binding,'source'));self.used=True
        with closing(self.factory()) as db:
            need(db.info.transaction_status.name=='IDLE')
            with db.transaction():
                _prepare(db,SOURCE);_bound(db,self.h,e,self.expiry,self.metadata)
                self.phase='source_enter';need(_call(db,'source_enter',self.h))
                # Independent custody registration must commit before ready.
                self.phase='custody_enter';_msg(self.sock,self.binding,'source',{'op':'start'})
                need(_recv(self.sock,self.binding,'source')=={'op':'ready'})
                current=lambda:_peer(self.sock,self.binding,'source') and _call(db,'source_current',self.h)
                need(current())
                self.phase='profile_rows';rows=tuple(GMInputSource(*row) for row in db.execute('SELECT * FROM gm_openai_materialize_v1.source_rows(%s)',(self.h,)).fetchall())
                need(len(rows)==6 and current())
                projection=Projection(e,self.expiry,current,rows)
                self.phase='broker_commitment';yield projection
                need(current())
                self.phase='custody_finish';_msg(self.sock,self.binding,'source',{'op':'finish'})
                # DONE is emitted only after the separate custody transaction commits.
                need(_recv(self.sock,self.binding,'source')=={'op':'done'})
                need(_call(db,'source_completed',self.h))
                if self.record_enabled:
                    self.phase='durable_commitment';need(self.staged is not None)
                    result,schema=self.staged
                    body=_json(asdict(self.authority)).decode('ascii')
                    need(db.execute('SELECT gm_openai_commitment_v1.record_exact(%s,%s,%s,%s,%s,%s)',
                        (self.h,body,schema,result.request_sha256,result.payload_sha256,result.expires_at)).fetchone()==(True,))
                    self.recorded=True
                    if self.vault is not None:
                        self.phase='protected_payload_receipt';need(self.payload_receipt==self.vault.verify(result.payload_sha256))
                        need(db.execute('SELECT gm_openai_payload_custody_v1.record_exact(%s,%s,%s,%s,%s,%s,%s,%s)',(self.h,result.payload_sha256,self.vault.device,self.vault.inode,*self.payload_receipt)).fetchone()==(True,))
            self.phase='commit_complete';_msg(self.sock,self.binding,'source',{'op':'ack'})
            self.completed=True

class RemoteCustody(PrivateStoreOwnerGateway):
    def __init__(self,e,sock,binding):
        self.e,self.sock,self.binding=e,sock,binding;self.used=set()
    def read_exact(self,e,source,projection):
        try:
            need(e==self.e and type(source) is SourceIdentity and source in e.source_identities and source.source_job is not None and source.kind not in self.used and projection.proof() is not None)
            self.used.add(source.kind)
            _msg(self.sock,self.binding,'source',{'op':'file','kind':source.kind})
            need(_peer(self.sock,self.binding,'source'));raw=self.sock.recv(_VALID_BYTES+2)
            need(raw[:1]==b'B' and 1<len(raw)<=_VALID_BYTES+1 and sha256(raw[1:]).hexdigest()==source.digest and projection.proof() is not None)
            return raw[1:]
        except Exception:return None

class _LockedCustody(LockedCustodyAuthority):
    def __init__(self,db,h,e,record,source,projection,peer):
        self.db,self.h,self.e,self.record,self.source,self.projection,self.peer=db,h,e,record,source,projection,peer
        self.token=object()
    def current(self):
        p=self.projection.proof()
        if not self.peer() or p is None or not _call(self.db,'custody_current',self.h):return None
        return CustodyAttestation(self.record,self.e.planner_principal,self.record.custodian_principal,self.projection,self.token,self.source,p)

class SQLCustodyAuthority(CustodyAuthorityGateway):
    def __init__(self,db,h,e,record,peer):
        self.db,self.h,self.e,self.record,self.peer=db,h,e,record,peer
    @contextmanager
    def open_locked(self,record,source,projection):
        need(record==self.record and source in self.e.source_identities and source.source_job is not None and self.peer() and _call(self.db,'custody_current',self.h))
        name=PrivateDraftStore._name(None,ExecutionKey(self.e.key.tenant,self.e.key.subject,source.source_job,source.producer,source.source_generation),source.digest)
        need(_call(self.db,'custody_file_allowed',self.h,source.kind,name,source.digest))
        lock=_LockedCustody(self.db,self.h,self.e,record,source,projection,self.peer)
        yield lock
        need(lock.current() is not None)

def run_custody(e,record,h,expiry,sock,binding,factory,store_path,metadata):
    peer=lambda:_peer(sock,binding,'custody')
    need(peer() and _recv(sock,binding,'custody')=={'op':'start'})
    with closing(factory()) as db:
        with db.transaction():_prepare(db,CUSTODY);_bound(db,h,e,expiry,metadata);need(_call(db,'custody_register',h))
    count=0
    with closing(factory()) as db:
        with db.transaction():
            _prepare(db,CUSTODY);_bound(db,h,e,expiry,metadata);need(_call(db,'custody_enter',h))
            current=lambda:peer() and _call(db,'custody_current',h)
            rows=tuple(GMInputSource(e.key.tenant,e.key.subject,e.key.job_id,e.key.worker_actor,e.scope,x.kind,x.receipt,x.digest,x.source_job,x.source_generation,x.producer,None,expiry,True) for x in e.source_identities)
            proj=Projection(e,expiry,current,rows)
            store=PrivateDraftStore(store_path)
            own=OwnerLocalPrivateStoreCustody(enrollment=record,store=store,authority=SQLCustodyAuthority(db,h,e,record,peer),enabled=True)
            used=set()
            try:
                _msg(sock,binding,'custody',{'op':'ready'})
                while True:
                    msg=_recv(sock,binding,'custody')
                    if msg=={'op':'finish'}:
                        need(len(used)==4 and current() and _call(db,'custody_finish',h));break
                    need(msg.keys()=={'op','kind'} and msg['op']=='file')
                    found=[x for x in e.source_identities if x.kind==msg['kind'] and x.source_job is not None and x.kind not in used]
                    need(len(found)==1);x=found[0]
                    raw=own.read_exact(e,x,proj)
                    name=PrivateDraftStore._name(None,ExecutionKey(e.key.tenant,e.key.subject,x.source_job,x.producer,x.source_generation),x.digest)
                    need(type(raw) is bytes and current() and _call(db,'custody_file',h,x.kind,name,x.digest,len(raw)))
                    used.add(x.kind)
                    need(peer() and sock.send(b'B'+raw)==len(raw)+1)
                    count+=1
            finally:own.close();store.close()
        # Committed custody receipts before source broker can complete.
        _msg(sock,binding,'custody',{'op':'done'})
        need(_recv(sock,binding,'custody')=={'op':'ack'})
    return {'custody_files':count,'private_store_owner':True,'raw_emitted_to_worker':False}

def run_source(e,authority,h,expiry,sock,binding,factory,store_path,metadata,record_enabled=False,payload_binding=None):
    need(_valid_enrollment(e,authority,time.time()) and _peer(sock,binding,'source'))
    try:fd=os.open(store_path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    except PermissionError:isolated=True
    else:os.close(fd);isolated=False
    need(isolated)
    vault=None
    if payload_binding is not None:
        need(record_enabled)
        vault=ProtectedPayloadVault(payload_binding['path'],payload_binding['device'],payload_binding['inode'],payload_binding['uid'],h)
    source=SQLSourceGateway(e,h,expiry,factory,sock,binding,metadata,authority,record_enabled,vault)
    remote=RemoteCustody(e,sock,binding)
    manifest,content=_reviewed()
    result=GMCommitmentBrokerProposal(enrollment=e,projected_authority=authority,source_gateway=source,storage_gateway=remote,manifest=manifest,content=content,enabled=True,commitment_observer=source.stage_commitment if record_enabled else None,payload_custody_observer=source.stage_payload if vault is not None else None).commitment()
    if result is None or result.execution_authorized is not False or not source.completed or len(remote.used)!=4:
        if vault is not None:vault.discard();vault.close()
        ex=Denied('GM commitment denied');ex.phase=source.phase;raise ex
    if vault is not None:vault.close()
    return {'payload_custody_recorded':source.payload_receipt is not None,'commitment':asdict(result),'source_profile_rows':2,'custody_files':len(remote.used),'private_store_denied':True,'raw_emitted_to_worker':False,'durable_commitment':source.recorded}

