"""Independent second-wave normalized response and exact private draft promotion.

No network, provider key, credential resolver, dispatcher or publishing method.
The response reviewer is given raw observed TLS bytes over a protected custody
boundary and independently reconstructs the request from trusted current reads.
The existing canonical finish and A15 evidence/verdict APIs remain separate.
"""
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
import os,time
from types import MappingProxyType
from internal.runtime.openai_specialist_shared_review import (
    ROLE_IDS, prepare_specialist_review, _module, _integer,
)
from internal.runtime.provider_openai_managed_downstream_response_review import _response_parts
from internal.runtime.worker_authority import PrivateDraftStore
from internal.skills.loader import _hex, _id, checked_json
from internal.skills.model_output import Usage
from internal.skills.openai_transport import ResponseEvidence, _payload
from internal.skills.role_execution import Authority, ExecutionKey, _key_ok, _json

KINDS=MappingProxyType({"A03":"A03_social_calendar","A06":"A06_copy_reference_plan",
       "A07":"A07_seo_audit","A08":"A08_aso_audit","A09":"A09_geo_audit",
       "A10":"A10_referral_proposal","A11":"draft_apple_ads_media_plan",
       "A12":"draft_adult_facing_partnership_shortlist"})
_REVIEW="snapshot_v1.record_specialist_response_review(text,text,text,text,bigint,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint,text)"
_PROMOTE="snapshot_v1.promote_specialist_draft(text,text,text,text,bigint,text)"
_REVIEW_ROLE="specialist_response_reviewer"
_PROMOTE_ROLE="specialist_draft_promoter"
# Only the explicitly supervised disposable mixed fixture may add this exact
# metadata-only source-FD predicate. Default reviewer/promoter ACL stays closed.
_SOURCE_FD_RPC="snapshot_v1.specialist_parent_source_fd_current(text,text,text,text,bigint,text)"
_SOURCE_FD_PIN="9095efd350e099128b7c265e7e37bcc9c8dea60589b9e3ec0058a0780dd4cb74"
_SOURCE_FD_PROFILE="guarded-mixed-review"
def _sha(b):return sha256(b).hexdigest()
def _need(x):
    if not x:raise ValueError("specialist output unavailable")

@dataclass(frozen=True,slots=True,repr=False)
class ObservedSpecialistResponse:
    evidence:ResponseEvidence
    normalized_sha256:str
    usage:Usage
    state:str

@dataclass(frozen=True,slots=True,repr=False)
class IndependentlyNormalizedSpecialist:
    key:ExecutionKey
    role:str
    observation:ObservedSpecialistResponse
    normalized:bytes
    execution_authorized:bool=field(default=False,init=False)


def reconstruct_specialist_output(*,authority,manifest,content,evidence,audit,observed,raw,clock=time.time):
    """Deterministic independent normalization, NOT authorization by itself."""
    try:
        _need(type(authority) is Authority and authority.role in ROLE_IDS and type(observed) is ObservedSpecialistResponse
              and type(observed.evidence) is ResponseEvidence and type(observed.usage) is Usage
              and type(raw) is bytes and 0<len(raw)<=262144 and _hex(observed.normalized_sha256)
              and observed.state in ("REVIEW_PENDING","BLOCKED"))
        ev=observed.evidence;usage=observed.usage
        _need(all(_hex(v) for v in (ev.request_sha256,ev.payload_sha256,ev.configuration_sha256,
              ev.response_id_sha256,ev.response_sha256,ev.reply_sha256))
              and _sha(raw)==ev.response_sha256)
        # Do not trust the broker's plan or normalized content as final proof.
        plan=prepare_specialist_review(authority=authority,manifest=manifest,content=content,evidence=evidence,audit=audit,clock=clock)
        _need((plan.request.request_sha256,plan.payload_sha256,plan.request.model)==(ev.request_sha256,ev.payload_sha256,ev.model)
              and _sha(_payload(plan.request))==ev.payload_sha256)
        rid,reply,u=_response_parts(raw,plan.request.model)
        _need(_sha(rid.encode())==ev.response_id_sha256 and _sha(reply)==ev.reply_sha256)
        inp,out=u.get("input_tokens"),u.get("output_tokens")
        _need(_integer(inp,1,authority.max_input_tokens) and _integer(out,1,authority.max_output_tokens)
              and (inp,out)==(ev.input_tokens,ev.output_tokens)==(usage.input_tokens,usage.output_tokens)
              and _integer(usage.cost_microusd,0,authority.reserved_microusd))
        d=_module(authority.role).normalize_specialist(reply,plan.policy,route=plan.request.route,usage=usage)
        _need(type(d) is dict and d.get("role")==authority.role and d.get("execution_authorized") is False)
        if observed.state=="REVIEW_PENDING":
            _need(d.get("status")=="DRAFT" and type(d.get("artifact")) is dict and d["artifact"].get("kind")==KINDS[authority.role])
        else:
            _need(d.get("status")=="BLOCKED" and d.get("artifact") is None)
        exact=_json(d)
        _need(0<len(exact)<=65536 and _sha(exact)==observed.normalized_sha256)
        return IndependentlyNormalizedSpecialist(authority.key,authority.role,observed,exact)
    except Exception:return None


class _PrivateConnection:
    def __init__(self,connect,*,expected_database,body_sha256,role,signature,enabled=False,source_fd_profile=None):
        self._connect=connect;self._database=expected_database;self._pin=body_sha256
        self._role=role;self._sig=signature;self._enabled=enabled is True;self._source_fd_profile=source_fd_profile
    @contextmanager
    def transaction(self):
        _need(self._enabled and callable(self._connect) and type(self._database) is str and _hex(self._pin))
        extra=self._source_fd_profile is not None
        if extra:
            _need(type(self._source_fd_profile) is str)
            mixed=(self._source_fd_profile,self._database)==(_SOURCE_FD_PROFILE,"smarton_w07_service") and os.getenv("SMARTON_GM_ACTUAL_SETUP_ONLY")=="yes"
            fresh115=(self._source_fd_profile,self._database)==("corrected-115-review","smarton") and os.getenv("SMARTON_SPECIALIST_115_ACTUAL_DISPOSABLE_ONLY")=="yes"
            _need((mixed or fresh115)
                  and self._role==_REVIEW_ROLE and self._sig==_REVIEW
                  and os.getenv("GITHUB_ACTIONS")=="true"
                  and os.getenv("SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY")=="yes")
        with closing(self._connect()) as db:
            _need(db.autocommit is False and db.info.transaction_status.name=="IDLE")
            with db.transaction():
                db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                db.execute("SET LOCAL lock_timeout='3s'")
                db.execute("SET LOCAL statement_timeout='5s'")
                ident=db.execute("""SELECT current_database(),current_user,session_user,
                 current_setting('transaction_isolation'),current_setting('transaction_read_only'),pg_my_temp_schema()=0,
                 nullif(current_setting('smarton.tenant',true),'') IS NULL,
                 nullif(current_setting('smarton.specialist_output_tenant',true),'') IS NULL,
                 NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                  AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                 NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                 FROM pg_roles r WHERE rolname=current_user""").fetchone()
                _need(ident==(self._database,self._role,self._role,"read committed","off",True,True,True,True,True))
                acl_query="""SELECT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure(%s)
                  AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v'
                  AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                  AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s AND has_function_privilege(current_user,p.oid,'EXECUTE')
                  AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN (p.proowner,(SELECT oid FROM pg_roles WHERE rolname=current_user)))),
                NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                  WHERE n.nspname IN ('snapshot_v1','profile_v1') AND p.oid<>to_regprocedure(%s) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                  WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND
                  (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))),
                NOT has_schema_privilege(current_user,'snapshot_v1','CREATE')"""
                acl_args=(self._sig,self._pin,self._sig)
                if extra:
                    marker="p.oid<>to_regprocedure(%s)"
                    _need(acl_query.count(marker)==1)
                    acl_query=acl_query.replace(marker,"p.oid NOT IN (to_regprocedure(%s),to_regprocedure(%s))")
                    acl_args=(*acl_args,_SOURCE_FD_RPC)
                acl=db.execute(acl_query,acl_args).fetchone()
                _need(acl==(True,True,True,True))
                if extra:
                    fd=db.execute("""SELECT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure(%s)
                     AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v'
                     AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                     AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s AND has_function_privilege(current_user,p.oid,'EXECUTE')
                     AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN (p.proowner,(SELECT oid FROM pg_roles WHERE rolname=current_user)) OR (a.grantee=(SELECT oid FROM pg_roles WHERE rolname=current_user) AND a.is_grantable)))""",(_SOURCE_FD_RPC,_SOURCE_FD_PIN)).fetchone()
                    _need(fd==(True,))
                yield db
    def call(self,args):
        query="SELECT "+self._sig.split("(")[0]+"("+",".join(["%s"]*len(args))+")"
        with self.transaction() as db:
            _need(db.execute(query,args).fetchone()==(True,))
        return True
    def ready(self):
        try:
            with self.transaction():return True
        except Exception:return False


class SpecialistResponseReviewer:
    """Separate provisioned reviewer, no provider, raw DB, or storage authority."""
    def __init__(self,connect,*,expected_database,body_sha256,reviewer_actor,enabled=False,source_fd_profile=None):
        self._db=_PrivateConnection(connect,expected_database=expected_database,body_sha256=body_sha256,
                                    role=_REVIEW_ROLE,signature=_REVIEW,enabled=enabled,source_fd_profile=source_fd_profile)
        self._actor=reviewer_actor
    def ready(self):return _id(self._actor) and self._db.ready()
    def review(self,**trusted):
        if not self.ready():return None
        proof=reconstruct_specialist_output(**trusted)
        if proof is None or self._actor in (proof.key.worker_actor,proof.key.subject):return None
        k=proof.key;o=proof.observation;ev=o.evidence;u=o.usage
        try:
            self._db.call((k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,proof.role,self._actor,
                           ev.request_sha256,ev.payload_sha256,ev.configuration_sha256,ev.response_id_sha256,
                           ev.response_sha256,ev.reply_sha256,o.normalized_sha256,u.input_tokens,u.output_tokens,u.cost_microusd,o.state))
            return proof
        except Exception:return None


class SpecialistDraftPromoter:
    """Private exact bytes + one current atomic canonical draft promotion."""
    def __init__(self,connect,*,expected_database,body_sha256,private_store,enabled=False):
        self._db=_PrivateConnection(connect,expected_database=expected_database,body_sha256=body_sha256,
                                    role=_PROMOTE_ROLE,signature=_PROMOTE,enabled=enabled)
        self._store=private_store
    def ready(self):return type(self._store) is PrivateDraftStore and self._db.ready()
    def promote(self,proof):
        try:
            _need(self.ready() and type(proof) is IndependentlyNormalizedSpecialist and _key_ok(proof.key)
                  and proof.role in ROLE_IDS and proof.observation.state=="REVIEW_PENDING"
                  and proof.execution_authorized is False and type(proof.normalized) is bytes
                  and 0<len(proof.normalized)<=65536 and _sha(proof.normalized)==proof.observation.normalized_sha256)
            d=checked_json(proof.normalized)
            _need(type(d) is dict and d.get("role")==proof.role and d.get("status")=="DRAFT"
                  and d.get("execution_authorized") is False and type(d.get("artifact")) is dict
                  and d["artifact"].get("kind")==KINDS[proof.role])
            k=proof.key;digest=proof.observation.normalized_sha256
            _need(self._store.put(k,digest,proof.normalized) is True and self._store.contains(k,digest) is True)
            return self._db.call((k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,digest))
        except Exception:return False
