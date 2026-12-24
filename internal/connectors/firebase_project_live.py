"""Review-only Firebase project metadata, independent from GA4 app-stream analytics.

Trusted private server owns all callbacks. No browser cookies, OAuth setup,
credential material, schema migration, HTTP integration or provider grant seeded.
Disabled by default; injected test transport cannot publish real evidence.
"""
from dataclasses import dataclass,field
from hashlib import sha256
import http.client,json,os,re,socket,ssl,threading,time,secrets
from internal.contracts.service import Context
from internal.contracts.provider_response import json_body_length,verified_body

HOST='firebase.googleapis.com'
SCOPE='https://www.googleapis.com/auth/firebase.readonly'
MAX_RESPONSE=32768
_PROJECT=re.compile(r'[a-z][a-z0-9-]{4,28}[a-z0-9]',re.ASCII)
_NUMBER=re.compile(r'[1-9][0-9]{0,18}',re.ASCII)
_REF=re.compile(r'[A-Za-z0-9_-]{1,96}',re.ASCII)
_HEX=re.compile(r'[a-f0-9]{64}',re.ASCII)
_TOKEN=re.compile(r'[A-Za-z0-9._~+/=-]{20,4096}',re.ASCII)

def _bad():raise ValueError('firebase project metadata unavailable') from None

def _matches(pattern,value):return type(value) is str and pattern.fullmatch(value) is not None

def _json(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')

@dataclass(frozen=True,repr=False,slots=True)
class ProjectAuthority:
    tenant:str
    subject:str
    project_id:str
    project_number:str
    credential_ref:str
    principal_sha256:str
    binding_generation:int
    grant_generation:int
    expires_at:int
    scopes:frozenset
    active:bool
    membership_active:bool
    approved:bool
    @property
    def fingerprint(self):
        return sha256(_json(['firebase-project-metadata-v1',self.tenant,self.subject,self.project_id,self.project_number,self.credential_ref,self.principal_sha256,self.binding_generation,self.grant_generation])).digest()

@dataclass(frozen=True,repr=False,slots=True)
class FirebaseToken:
    # Must originate in an authenticated, protected server resolver using a
    # trusted service identity or encrypted approved OAuth credential.
    value:str
    credential_ref:str
    principal_sha256:str
    scopes:frozenset
    expires_at:int
    provenance:str

@dataclass(frozen=True,slots=True)
class Observation:
    binding_sha256:bytes
    grant_generation:int
    request_sha256:bytes
    response_sha256:bytes
    as_of:int
    transport:str
    operation_id:bytes
    admission_sha256:bytes

@dataclass(frozen=True,slots=True)
class CommittedAdmission:
    operation_id:bytes
    binding_sha256:bytes
    grant_generation:int
    request_sha256:bytes
    lease_expires_at:int
    admission_sha256:bytes

@dataclass(frozen=True,slots=True)
class CommittedReceipt:
    operation_id:bytes
    binding_sha256:bytes
    grant_generation:int
    request_sha256:bytes
    response_sha256:bytes
    admission_sha256:bytes
    receipt_sha256:bytes


def _identity(value):return type(value) is str and 1<=len(value)<=256 and all(ord(c)>=32 and not 127<=ord(c)<=159 for c in value)
def _gen(x):return type(x) is int and 1<=x<=2**53-1

def _authorized(a,context,now):
    return (type(a) is ProjectAuthority and type(context) is Context and context.mfa is True
        and _identity(context.tenant) and _identity(context.subject) and (a.tenant,a.subject)==(context.tenant,context.subject)
        and _matches(_PROJECT,a.project_id) and _matches(_NUMBER,a.project_number) and int(a.project_number)<2**63
        and _matches(_REF,a.credential_ref) and _matches(_HEX,a.principal_sha256)
        and _gen(a.binding_generation) and _gen(a.grant_generation) and type(a.expires_at) is int and now<a.expires_at<2**63
        and type(a.scopes) is frozenset and a.scopes==frozenset({SCOPE}) and a.active is True and a.membership_active is True and a.approved is True)

def _unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:_bad()
        out[k]=v
    return out

def _parse(raw,a):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_RESPONSE:_bad()
    try:obj=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique,parse_constant=lambda _: _bad())
    except Exception:_bad()
    # Per Google API, response name uses ProjectId even when request is by number.
    if type(obj) is not dict or obj.get('name')!='projects/'+a.project_id or obj.get('projectId')!=a.project_id or obj.get('projectNumber')!=a.project_number or obj.get('state')!='ACTIVE':_bad()
    # Intentionally discard displayName, annotations, etag, other raw metadata.
    return True


def _https(path,token,presend):
    """One fixed GET, verified TLS, no DNS-supplied URL/redirect/proxy/retry.

    Fixed socket timeout and post-handshake watchdog as existing GA4 transport.
    DNS may block before connection; never send if elapsed deadline is exceeded.
    Recheck wall deadline before bytes and before projecting data.
    """
    if not _matches(re.compile(r'/v1beta1/projects/[1-9][0-9]{0,18}',re.ASCII),path) or not _matches(_TOKEN,token):_bad()
    conn=http.client.HTTPSConnection(HOST,443,timeout=8,context=ssl.create_default_context())
    timer=watch=reply=None;deadline=time.monotonic()+10
    try:
        conn.connect()
        if time.monotonic()>=deadline or conn.sock is None:_bad()
        watch=socket.socket(fileno=os.dup(conn.sock.fileno()))
        def interrupt():
            try:watch.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        timer=threading.Timer(max(0,deadline-time.monotonic()),interrupt);timer.daemon=True;timer.start()
        if time.monotonic()>=deadline:_bad()
        presend() # trusted durable admission, after TLS and immediately before request
        if time.monotonic()>=deadline or conn.sock is None:_bad()
        conn.request('GET',path,None,{'Authorization':'Bearer '+token,'Accept':'application/json','Accept-Encoding':'identity'})
        reply=conn.getresponse()
        if reply.status!=200:_bad()
        length=json_body_length(reply,MAX_RESPONSE);raw=reply.read(MAX_RESPONSE+1)
        if time.monotonic()>=deadline:_bad()
        return verified_body(raw,length,MAX_RESPONSE)
    except Exception:_bad()
    finally:
        if timer is not None:timer.cancel()
        if watch is not None:watch.close()
        try:
            if reply is not None:reply.close()
        finally:conn.close()

def _digest(x):return type(x) is bytes and len(x)==32 and x!=bytes(32)

@dataclass(frozen=True,slots=True,repr=False)
class FirebaseProjectClient:
    _token:object
    enabled:bool=False
    _fixture:object=None
    _clock:object=time.time
    # Lock is private and excluded from initialization, so requests cannot overlap.
    _busy:object=field(default_factory=threading.Lock,init=False,compare=False)
    def __init__(self,token_resolver,*,enabled=False,transport=None,clock=time.time):
        if not callable(token_resolver) or type(enabled) is not bool or (transport is not None and not callable(transport)) or not callable(clock):_bad()
        for name,v in (('_token',token_resolver),('enabled',enabled),('_fixture',transport),('_clock',clock),('_busy',threading.Lock())):object.__setattr__(self,name,v)
    @property
    def actual_transport(self):return self._fixture is None
    def read(self,a,context,*,admit=None):
        if not self.enabled or not self._busy.acquire(blocking=False):_bad()
        try:
            now=int(self._clock())
            if not _authorized(a,context,now) or (self.actual_transport and not callable(admit)):_bad()
            t=self._token(a.credential_ref)
            if (type(t) is not FirebaseToken or t.provenance not in ('trusted_service_identity','encrypted_oauth') or t.credential_ref!=a.credential_ref or t.principal_sha256!=a.principal_sha256 or type(t.scopes) is not frozenset or t.scopes!=frozenset({SCOPE}) or type(t.expires_at) is not int or t.expires_at<=now+15 or not _matches(_TOKEN,t.value)):_bad()
            path='/v1beta1/projects/'+a.project_number
            request_sha=sha256(_json(['GET',HOST,path])).digest()
            op=secrets.token_bytes(32);admission=None;send=None
            def presend():
                nonlocal admission,send
                if send is not None:_bad()
                send=int(self._clock())
                if send<now or send+12>=min(t.expires_at,a.expires_at):_bad()
                if self.actual_transport:
                    admission=admit(context,a,op,request_sha)
                    checked=int(self._clock())
                    if (type(admission) is not CommittedAdmission or admission.operation_id!=op or admission.binding_sha256!=a.fingerprint or admission.grant_generation!=a.grant_generation or admission.request_sha256!=request_sha or not _digest(admission.admission_sha256) or type(admission.lease_expires_at) is not int or not send<=checked or checked+10>=admission.lease_expires_at or admission.lease_expires_at>min(a.expires_at,t.expires_at)):_bad()
            if self.actual_transport:
                raw=_https(path,t.value,presend)
                if admission is None or send is None:_bad()
            else:
                presend();raw=self._fixture(path,t.value)
            _parse(raw,a)
            end=int(self._clock())
            if end<send or end>=min(a.expires_at,t.expires_at,admission.lease_expires_at if admission else 2**63):_bad()
            return Observation(a.fingerprint,a.grant_generation,request_sha,sha256(raw).digest(),end,'FIXED_HTTPS' if self.actual_transport else 'FIXTURE',op,admission.admission_sha256 if admission else bytes(32))
        except Exception:_bad()
        finally:self._busy.release()

class FirebaseProjectBroker:
    """Trusted callback boundary ONLY; no production authority implementation.

    Admission must transactionally lock/revalidate current exact context, grant
    generation and binding, atomically consume operation id, and durably commit
    a deadline-bound lease before returning. Any ambiguity must raise/deny.
    Receipt must atomically finalize that unique unexpired admitted operation,
    compare current context/grant/binding, persist exact request/response digest
    with the admission digest, commit, and return its exact durable identity.
    Admission/receipt dataclasses are assertions from trusted callbacks, never
    evidence of DB durability alone. No replay/retry on uncertainty.
    """
    def __init__(self,authority_repository,client,admission_repository,receipt_repository,*,clock=time.time):
        if not callable(authority_repository) or type(client) is not FirebaseProjectClient or not callable(admission_repository) or not callable(receipt_repository) or not callable(clock):_bad()
        self._authority=authority_repository;self._client=client;self._admit=admission_repository;self._receipt=receipt_repository;self._clock=clock
    def observe(self,context):
        try:
            if type(context) is not Context or context.mfa is not True or not self._client.enabled or not self._client.actual_transport:return None
            a=self._authority(context.tenant,context.subject)
            if not _authorized(a,context,int(self._clock())):return None
            def admit(c,current,op,request):
                if c!=context or current!=a or self._authority(c.tenant,c.subject)!=a or not _authorized(a,c,int(self._clock())):_bad()
                return self._admit(c,a,op,request)
            obs=self._client.read(a,context,admit=admit)
            if obs.transport!='FIXED_HTTPS' or self._authority(context.tenant,context.subject)!=a or not _authorized(a,context,int(self._clock())):return None
            receipt=self._receipt(context,a,obs)
            if (type(receipt) is not CommittedReceipt or (receipt.operation_id,receipt.binding_sha256,receipt.grant_generation,receipt.request_sha256,receipt.response_sha256,receipt.admission_sha256)!=(obs.operation_id,obs.binding_sha256,obs.grant_generation,obs.request_sha256,obs.response_sha256,obs.admission_sha256) or not _digest(receipt.receipt_sha256) or self._authority(context.tenant,context.subject)!=a or not _authorized(a,context,int(self._clock()))):return None
            return {'state':'PROJECT_METADATA_VERIFIED','asOf':obs.as_of,'source':'Firebase Management API','receiptSha':receipt.receipt_sha256.hex(),'analyticsVerified':False,'readOnly':True}
        except Exception:return None
