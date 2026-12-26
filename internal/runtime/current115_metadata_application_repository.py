"""Default-off normal application composition for new metadata review/epoch.

No transport, historical broker binding, key, real account, DSN or role grant.
Only trusted server composition may provide connection/policy/action sources.
No request handler can turn this on. SQL proposal has its independent off gate.
"""
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Address,IPv4Network
import json,re,time
from internal.runtime.current115_a01_metadata_review_intent import prepare_review_intent
from internal.runtime.current115_metadata_reviewer_identity import (
    ReviewChallenge,ReviewAction,ReviewIdentityEvidence,verify_and_record,native_policy_commitment,verify_native_and_record,
)
from internal.runtime.current115_metadata_review_action import MetadataReviewActionService
from internal.skills.role_attempts import RoleAttemptRepository,AttemptUnavailable
from internal.skills.role_execution import Authority

DB="smarton"
REVIEW_ROLE="customer_strategy_metadata_review_service"
RUNTIME_ROLE="role_attempt_runtime"
REVIEW_SQL="SELECT current115_metadata_admission_v1.read_review_challenge(%s)"
APPROVE_SQL="""SELECT current115_metadata_admission_v1.approve_verified_review(%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))"""
ENROLL_SQL="""SELECT CASE WHEN EXISTS(SELECT FROM pg_stat_ssl s WHERE s.pid=pg_backend_pid() AND s.ssl AND s.client_dn=%s AND s.issuer_dn=%s)
 AND host(inet_server_addr())=%s AND inet_client_addr() IS NOT NULL
 AND current_setting('log_parameter_max_length')='0' AND current_setting('log_parameter_max_length_on_error')='0'
 THEN current115_metadata_admission_v1.enroll(%s,%s,%s,%s,%s,%s,%s) ELSE NULL END"""
COLLECT_SQL="""SELECT CASE WHEN EXISTS(SELECT FROM pg_stat_ssl s WHERE s.pid=pg_backend_pid() AND s.ssl AND s.client_dn=%s AND s.issuer_dn=%s)
 AND host(inet_server_addr())=%s AND inet_client_addr() IS NOT NULL
 AND current_setting('log_parameter_max_length')='0' AND current_setting('log_parameter_max_length_on_error')='0'
 THEN current115_metadata_admission_v1.collect_current_context(%s,%s,%s,%s,%s,%s,%s) ELSE NULL END"""

def _sha(raw):return sha256(raw).hexdigest()
def _hex(v,n):return type(v) is str and re.fullmatch("[a-f0-9]{"+str(n)+"}",v) is not None
def _need(v):
    if v is not True:raise ValueError("metadata application unavailable")
def _dn(value):return type(value) is str and 0<len(value)<=512 and all(32<=ord(c)<127 for c in value)
def _role_dn(value,role):return type(value) is str and value in ("/CN="+role,"CN="+role)
def _private(ip):
    return type(ip) is IPv4Address and any(ip in IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))

@dataclass(frozen=True,slots=True,repr=False)
class MetadataReviewResult:
    state:str
    tenant:str|None=None
    request_key:str|None=None
    job_id:str|None=None
    intent_sha:str|None=None
    action_sha:str|None=None
    reviewer_actor:str|None=None
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class MetadataAllocationResult:
    state:str
    epoch:int|None=None
    metadata_only:bool=True
    execution_authorized:bool=False
    legacy_binding_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class MetadataCurrentContext:
    canonical_record:bytes
    status:str="CURRENT_CONTEXT_FOR_REVIEW_ONLY"
    execution_authorized:bool=False

def review_intent_from_context(context,*,proposed_reviewer,proposed_broker,native_approval_sha,native_approval_purpose,native_approval_until,scratch_sha,requested_until,now):
    """Combine actual read-only context with independently proposed review
    scope. Pure intent remains HOLD; no caller-supplied hold/ref digest.
    """
    _need(type(context) is MetadataCurrentContext and context.execution_authorized is False)
    v=json.loads(context.canonical_record.decode("ascii"))
    _need(type(v) is dict and v["hold_commitment_version"]=="smarton-a01-metadata-hold-v2" and v["reference_commitment_version"]=="smarton-a01-metadata-ref-v2")
    _need(proposed_reviewer!=v["configuration_reviewer_actor"] and proposed_broker!=v["configuration_reviewer_actor"])
    v.update(proposed_metadata_reviewer_actor=proposed_reviewer,proposed_broker_actor=proposed_broker,
        native_approval_sha=native_approval_sha,native_approval_purpose=native_approval_purpose,native_approval_until=native_approval_until,
        scratch_identity_commitment_sha=scratch_sha,requested_review_until=requested_until,review_profile="current115-a01-owner-only-review")
    return prepare_review_intent(v,now=now)

def _review_identity(db,expected_server,client_dn,issuer_dn):
    row=db.execute("""SELECT current_database(),current_user,session_user,
     ssl,host(inet_server_addr()),inet_client_addr() IS NOT NULL,client_dn,issuer_dn,
     current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error'),
     NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
      AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
     NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
     pg_my_temp_schema()=0
     FROM pg_roles r JOIN pg_stat_ssl s ON s.pid=pg_backend_pid() WHERE r.rolname=current_user""").fetchone()
    return row==(DB,REVIEW_ROLE,REVIEW_ROLE,True,str(expected_server),True,client_dn,issuer_dn,"0","0",True,True,True)

@dataclass(frozen=True,slots=True,repr=False)
class StoredReview:
    """Only exact stored nonsecret intent, not a caller-selected scope."""
    challenge:ReviewChallenge
    request_key:str
    job_id:str
    canonical_record:bytes

def _stored(value,nonce_sha,now):
    fields={"tenant","customer_subject","reviewer_actor","owner_actor","operator_actor","worker_actor","launch_reviewer_actor",
        "broker_actor","intent_sha","nonce_sha","identity_policy_sha","intent","expires_at"}
    _need(type(value) is dict and set(value)==fields and value["nonce_sha"]==nonce_sha)
    intent=value["intent"]
    _need(type(intent) is dict)
    parsed=prepare_review_intent(intent,now=now)
    _need(parsed.commitment_sha256==value["intent_sha"])
    challenge=ReviewChallenge(*(value[k] for k in ("tenant","customer_subject","reviewer_actor","owner_actor","operator_actor",
        "worker_actor","launch_reviewer_actor","broker_actor","intent_sha","nonce_sha","identity_policy_sha","expires_at")))
    _need((challenge.tenant,challenge.customer_subject,challenge.reviewer_actor,challenge.owner_actor,challenge.operator_actor,
           challenge.worker_actor,challenge.launch_reviewer_actor,challenge.broker_actor)==
          tuple(intent[k] for k in ("tenant_id","subject","proposed_metadata_reviewer_actor","owner_actor","operator_actor",
            "worker_actor","launch_reviewer_actor","proposed_broker_actor")))
    _need(now<challenge.expires_at<=intent["requested_review_until"])
    return StoredReview(challenge,intent["request_key"],intent["job_id"],parsed.canonical_record)

class MetadataReviewerRepository:
    """Server-composed reviewer transaction; disabled by default.

    connections: independently reviewed verify-full/mTLS service factory.
    actions: exact trusted MetadataReviewActionService backed by a real
      durable UI state/action store; no browser action digest or fallback.
    issuer/keys/bindings/acr: protected independently approved service policy.
    enabled is server configuration, not authority or a request parameter.
    The SQL service role and exact scope must be independently authorized.
    """
    def __init__(self,connections,actions,*,expected_server,client_dn,issuer_dn,issuer,keys,bindings,mfa_acr,enabled=False,clock=time.time,native_binding=None):
        _need(callable(connections) and type(actions) is MetadataReviewActionService and callable(clock) and type(enabled) is bool)
        _need(_private(expected_server) and _role_dn(client_dn,REVIEW_ROLE) and _dn(issuer_dn) and type(keys) is dict and type(bindings) is dict and type(mfa_acr) in (set,frozenset))
        self._connections=connections;self._actions=actions;self._server=expected_server;self._client_dn=client_dn;self._issuer_dn=issuer_dn
        self._issuer=issuer;self._keys=dict(keys);self._bindings=dict(bindings);self._acr=frozenset(mfa_acr)
        self._enabled=enabled;self._clock=clock;self._native_binding=native_binding
        if native_binding is not None:
            from internal.runtime.current115_metadata_reviewer_native_identity import ReviewerBinding,ISSUER
            from internal.auth.oidc_identity import SubjectBinding
            _need(type(native_binding) is ReviewerBinding and issuer==ISSUER and set(mfa_acr)=={"2"}
                and bindings=={native_binding.external_sub:SubjectBinding(native_binding.tenant,native_binding.reviewer_actor)})

    @property
    def native_review_policy_sha(self):
        return None if self._native_binding is None else native_policy_commitment(binding=self._native_binding,keys=self._keys)

    def _read_stored(self,expected_nonce):
        """Dedicated read-only UI scope; no decision or raw credential."""
        if not self._enabled:return None
        try:
            _need(type(expected_nonce) is str)
            nonce_sha=_sha(expected_nonce.encode("ascii"))
            with closing(self._connections()) as db:
                try:
                    _need(db.autocommit is False and db.info.transaction_status.name=="IDLE")
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    _need(_review_identity(db,self._server,self._client_dn,self._issuer_dn))
                    rows=db.execute(REVIEW_SQL,(nonce_sha,)).fetchall()
                    _need(len(rows)==1 and len(rows[0])==1)
                    stored=_stored(rows[0][0],nonce_sha,int(self._clock()))
                    db.rollback() # read-only scope and local GUC cleanup
                    return stored
                except Exception:
                    try:db.rollback()
                    except Exception:pass
                    return None
        except Exception:return None

    def open_form(self,*,identity,expected_nonce):
        """Trusted authenticated reviewer UI only; never an approval."""
        stored=self._read_stored(expected_nonce)
        if stored is None:return None
        return self._actions.open(identity=identity,challenge=stored.challenge,canonical_record=stored.canonical_record)

    def submit_action(self,*,identity,expected_nonce,state_token,csrf_token,choice):
        """Explicit UI action separate from later step-up OIDC verification."""
        stored=self._read_stored(expected_nonce)
        if stored is None:return False
        return self._actions.submit(identity=identity,challenge=stored.challenge,state_token=state_token,csrf_token=csrf_token,choice=choice)

    def review(self,*,token,expected_nonce):
        """Called only from trusted state/PKCE and explicit-review UI path.

        Raw identity token is transient, never stored, logged or returned.
        Login/authentication alone cannot yield a decision.
        """
        if not self._enabled:return MetadataReviewResult("HOLD_DISABLED")
        commit_started=False
        try:
            if type(expected_nonce) is not str:return MetadataReviewResult("HOLD_DENIED")
            nonce_sha=_sha(expected_nonce.encode("ascii"))
            with closing(self._connections()) as db:
                try:
                    if db.autocommit is not False or db.info.transaction_status.name!="IDLE":raise ValueError("connection")
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    _need(_review_identity(db,self._server,self._client_dn,self._issuer_dn))
                    rows=db.execute(REVIEW_SQL,(nonce_sha,)).fetchall()
                    _need(len(rows)==1 and len(rows[0])==1)
                    stored=_stored(rows[0][0],nonce_sha,int(self._clock()))
                    action=self._actions.load(stored.challenge)
                    _need(type(action) is ReviewAction)
                    recorded=[]
                    def record(ev):
                        _need(type(ev) is ReviewIdentityEvidence and not recorded)
                        if db.execute(APPROVE_SQL,(ev.nonce_sha,ev.intent_sha,ev.tenant,ev.actor,ev.policy_sha,
                                     ev.action_sha,ev.action_until,ev.identity_sha,ev.expires_at)).fetchone()!=(True,):return False
                        recorded.append(ev);return True
                    if self._native_binding is not None:
                        # Actual dedicated native fixture uses purpose-specific
                        # fixed issuer/audience, pwd+mfa and independent A15
                        # binding; no generic policy fallback on failure.
                        v=json.loads(stored.canonical_record.decode("ascii"))["intent"]
                        good=verify_native_and_record(challenge=stored.challenge,action=action,token=token,expected_nonce=expected_nonce,
                            binding=self._native_binding,configuration_reviewer_actor=v["configuration_reviewer_actor"],keys=self._keys,record=record,clock=self._clock)
                    else:
                        # Previously reviewed generic adapter remains synthetic
                        # unit composition only; native activation requires the
                        # independently configured exact native_binding.
                        good=verify_and_record(challenge=stored.challenge,action=action,token=token,expected_nonce=expected_nonce,
                            issuer=self._issuer,keys=self._keys,bindings=self._bindings,mfa_acr=self._acr,record=record,clock=self._clock)
                    if good is not True or len(recorded)!=1:
                        db.rollback();return MetadataReviewResult("HOLD_DENIED")
                    commit_started=True
                    db.commit()
                    ev=recorded[0]
                    return MetadataReviewResult("REVIEW_COMMITTED",ev.tenant,stored.request_key,stored.job_id,ev.intent_sha,ev.action_sha,ev.actor)
                except Exception:
                    try:db.rollback()
                    except Exception:pass
                    # An ambiguous commit is not rejection or permission to retry.
                    return MetadataReviewResult("HOLD_COMMIT_UNKNOWN" if commit_started else "HOLD_DENIED")
        except Exception:return MetadataReviewResult("HOLD_COMMIT_UNKNOWN" if commit_started else "HOLD_DENIED")

class MetadataAllocationRepository(RoleAttemptRepository):
    """Original trusted runtime-session repository; one exact fixed new RPC.

    No generic SQL exposed, no caller epoch or raw provider material, no old
    broker binding. Current authority and durable reviewer decision are
    independently rechecked by the new DB operation.
    """
    def __init__(self,connections,key,role_job_loader,*,metadata_enabled=False,expected_database=DB,expected_server=None,client_dn=None,issuer_dn=None):
        _need(type(metadata_enabled) is bool and expected_database==DB)
        _need(not metadata_enabled or (_private(expected_server) and _role_dn(client_dn,RUNTIME_ROLE) and _dn(issuer_dn)))
        # Existing reviewed gpt-approved-test authority uses supervised
        # non-fixture row semantics; this method is separate metadata-only.
        super().__init__(connections,key,role_job_loader,expected_database=expected_database,production_mode=metadata_enabled)
        self._metadata_enabled=metadata_enabled;self._metadata_server=expected_server;self._metadata_client_dn=client_dn;self._metadata_issuer_dn=issuer_dn

    def collect_context(self,*,authority,native_request,request_sha):
        """Actual original-session current hold/ref context only; never epoch."""
        if not self._metadata_enabled:return None
        try:
            if (type(authority) is not Authority or authority.key!=self._key or authority.role!="A01"
                or authority.provider!="openai" or authority.model!="gpt-approved-test" or authority.key.lease_generation!=1
                or authority.lease_until<=time.time() or not _hex(native_request,48) or not _hex(request_sha,64)):return None
            key=authority.key
            if key.job_id!=_sha(("customer-strategy-stage-1|"+native_request+"|A01").encode("ascii"))[:48] or self.current(key)!=authority:return None
            rows=self._run(COLLECT_SQL,(self._metadata_client_dn,self._metadata_issuer_dn,str(self._metadata_server),key.tenant,key.subject,native_request,key.job_id,key.worker_actor,key.lease_generation,request_sha))
            if len(rows)!=1 or len(rows[0])!=1 or type(rows[0][0]) is not dict:return None
            v=rows[0][0]
            if ((v["tenant_id"],v["subject"],v["request_key"],v["job_id"],v["worker_actor"],v["generation"],v["request_sha"],v["reservation_id"],v["reservation_generation"])
                !=(key.tenant,key.subject,native_request,key.job_id,key.worker_actor,key.lease_generation,request_sha,authority.reservation_id,authority.reservation_generation)
                or type(v["held_amount_minor"]) is not int or v["held_amount_minor"]*10000!=v["reserved_microusd"] or v["reserved_microusd"]!=authority.reserved_microusd
                or v["budget_state"]!="HELD" or v["attempt_state"]!="PRESEND" or v["lease_until"]!=authority.lease_until
                or v["hold_until"]!=authority.reservation_expires_at or v["broker_binding_present"] is not False or v["actual_broker_epoch"] is not None
                or v["launch_observed"] is not True or not _hex(v["hold_commitment_sha"],64) or not _hex(v["credential_ref_commitment_sha"],64)):return None
            raw=json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
            return MetadataCurrentContext(raw)
        except (AttemptUnavailable,ValueError,TypeError,KeyError,AttributeError):return None

    def allocate(self,*,authority,native_request,request_sha,review):
        if not self._metadata_enabled:return MetadataAllocationResult("HOLD_DISABLED")
        try:
            if (type(authority) is not Authority or authority.key!=self._key or authority.role!="A01"
                or authority.provider!="openai" or authority.model!="gpt-approved-test"
                or authority.key.lease_generation!=1 or authority.lease_until<=time.time()
                or type(review) is not MetadataReviewResult or review.state!="REVIEW_COMMITTED"
                or review.execution_authorized is not False or not all(_hex(v,64) for v in (request_sha,review.intent_sha,review.action_sha))
                or not _hex(native_request,48)):return MetadataAllocationResult("HOLD_DENIED")
            key=authority.key
            expected_job=_sha(("customer-strategy-stage-1|"+native_request+"|A01").encode("ascii"))[:48]
            if (key.job_id!=expected_job or (review.tenant,review.request_key,review.job_id)!=(key.tenant,native_request,key.job_id)
                or self.current(key)!=authority):return MetadataAllocationResult("HOLD_DENIED")
            # _run is the existing repository's scoped runtime transaction;
            # exact new SQL constant only, no historical function ACL changes.
            rows=self._run(ENROLL_SQL,(self._metadata_client_dn,self._metadata_issuer_dn,str(self._metadata_server),key.tenant,key.subject,native_request,key.job_id,key.worker_actor,key.lease_generation,request_sha))
            if len(rows)==1 and len(rows[0])==1 and type(rows[0][0]) is int and rows[0][0]>0:
                return MetadataAllocationResult("METADATA_COMMITTED",rows[0][0])
            return MetadataAllocationResult("HOLD_DENIED")
        except AttemptUnavailable:return MetadataAllocationResult("HOLD_COMMIT_UNKNOWN")
        except (ValueError,TypeError,AttributeError):return MetadataAllocationResult("HOLD_DENIED")
