"""Durable repository for exact W10 coordinator contracts.

No network transport, private evidence loader, output content store or production
permission issuance here. Explicit mode and separate production authority required. Default disabled.
"""
from contextlib import closing
from dataclasses import asdict
from hashlib import sha256
import secrets
from internal.skills.role_execution import (
    Authority,AttemptBinding,AttemptClaim,AuditEvent,Completion,ExecutionKey,State,
    RoleJob,_json,_key_ok,_valid_usage,_id,_hex,REVIEWED_MANIFEST,
)

_COLUMNS=("tenant_id","subject","job_id","worker_actor","lease_generation","role","skill","version",
          "skill_sha256","envelope_sha256","manifest_sha256","role_job_sha256","authority_sha256",
          "policy_version","scope_grant_id","scope_generation","reservation_id","reservation_generation",
          "reserved_microusd","model","route","idempotency_key","deadline","lease_until","grant_expires_at",
          "reservation_expires_at","max_input_tokens","max_output_tokens","fixture_only","active","kill_switch_clear","inputs_reviewed")
_RECORD_STATES=frozenset(x.value for x in State if x is not State.DENIED)
_SQL_CURRENT="SELECT "+",".join(_COLUMNS)+" FROM snapshot_v1.role_attempt_current(%s,%s,%s,%s,%s)"
_SQL_AUDIT="SELECT snapshot_v1.role_attempt_audit_event("+",".join(["%s"]*12)+")"
_SQL_CLAIM="SELECT snapshot_v1.claim_role_attempt("+",".join(["%s"]*8)+")"
_SQL_FINISH="SELECT snapshot_v1.finish_role_attempt("+",".join(["%s"]*15)+")"

def _digest(value):return sha256(_json(asdict(value))).hexdigest()
def _key_tuple(k):return (k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation)

class AttemptUnavailable(RuntimeError):
    """No confirmed commit: caller must return UNKNOWN_EXTERNAL, never retry."""

class RoleAttemptRepository:
    """One trusted verified worker execution scope per instance.

    role_job_loader must be an independently validated typed RoleJob source;
    merely handing in model JSON or a dataclass is not authority. Fixture mode
    is explicit opt-in for disposable PG tests only. No real provider transport
    is included or should be connected to these synthetic-authority rows.
    """
    def __init__(self,connections,key,role_job_loader,*,expected_database,fixture_mode=False,production_mode=False,provider_mode="openai"):
        if (not callable(connections) or not callable(role_job_loader) or not _key_ok(key)
            or not _id(key.subject) or type(expected_database) is not str or not expected_database
            or type(fixture_mode) is not bool or type(production_mode) is not bool or (fixture_mode and production_mode)):
            raise ValueError("attempt repository configuration")
        if provider_mode not in ("openai","deepseek") or (provider_mode=="deepseek" and not production_mode):raise ValueError("provider mode")
        self._provider_mode=provider_mode
        self._connections=connections
        self._key=key
        self._role_job=role_job_loader
        self._database=expected_database
        self._fixture_mode=fixture_mode
        self._production_mode=production_mode
        self._enabled=fixture_mode or production_mode

    def _run(self,sql,args):
        if not self._enabled:raise AttemptUnavailable("execution disabled")
        try:
            with closing(self._connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":raise ValueError("connection")
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    identity=db.execute("""SELECT current_database(),current_user,session_user,
                    current_setting('transaction_isolation'),current_setting('transaction_read_only'),pg_my_temp_schema()=0,
                    nullif(current_setting('smarton.tenant',true),''),
                    nullif(current_setting('smarton.attempt_worker',true),''),
                    NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                     AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                    NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                    FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if identity!=(self._database,"role_attempt_runtime","role_attempt_runtime","read committed","off",True,None,None,True,True):
                        raise ValueError("connection")
                    if db.execute("SELECT set_config('smarton.tenant',%s,true)",(self._key.tenant,)).fetchone()!=(self._key.tenant,):
                        raise ValueError("binding")
                    if db.execute("SELECT set_config('smarton.attempt_worker',%s,true)",(self._key.worker_actor,)).fetchone()!=(self._key.worker_actor,):
                        raise ValueError("binding")
                    rows=db.execute(sql,args).fetchall()
            return rows
        except Exception:
            raise AttemptUnavailable("attempt transaction unconfirmed") from None

    def current(self,key):
        if not self._enabled or type(key) is not ExecutionKey or key!=self._key:return None
        try:
            job=self._role_job(key)
            if type(job) is not RoleJob or job.tenant!=key.tenant or job.actor_id!=key.worker_actor:return None
            rows=self._run(_SQL_CURRENT,_key_tuple(key))
            if len(rows)!=1 or len(rows[0])!=len(_COLUMNS):return None
            r=dict(zip(_COLUMNS,rows[0]))
            if ((r["tenant_id"],r["subject"],r["job_id"],r["worker_actor"],r["lease_generation"])!=_key_tuple(key)
                or r["fixture_only"] is not self._fixture_mode
                or any(r[k] is not True for k in ("active","kill_switch_clear","inputs_reviewed"))
                or r["role_job_sha256"]!=_digest(job) or r["manifest_sha256"]!=REVIEWED_MANIFEST):return None
            if (r["model"]=="deepseek-flash")!=(self._provider_mode=="deepseek"):return None
            a=Authority(key=key,role=r["role"],skill=r["skill"],version=r["version"],skill_sha256=r["skill_sha256"],
              envelope_sha256=r["envelope_sha256"],manifest_sha256=r["manifest_sha256"],role_job=job,
              policy_version=r["policy_version"],scope_grant_id=r["scope_grant_id"],scope_generation=r["scope_generation"],
              reservation_id=r["reservation_id"],reservation_generation=r["reservation_generation"],reservation_kind="operating",
              reservation_currency="USD",reserved_microusd=r["reserved_microusd"],model=r["model"],route=r["route"],
              provider=self._provider_mode,idempotency_key=r["idempotency_key"],deadline=r["deadline"],lease_until=r["lease_until"],
              grant_expires_at=r["grant_expires_at"],reservation_expires_at=r["reservation_expires_at"],
              max_input_tokens=r["max_input_tokens"],max_output_tokens=r["max_output_tokens"],phase="AUTHORIZED_PILOT",
              provider_authorized=True,reservation_active=True,kill_switch_clear=True,inputs_reviewed=True,
              attempt_limit=1,scope_action="model_inference",reservation_purpose="model_inference")
            # Exact row mode and authority digest must match reviewed binding.
            return a if _digest(a)==r["authority_sha256"] else None
        except (AttemptUnavailable,ValueError,TypeError,AttributeError):
            return None

    def audit(self,event):
        if not self._enabled or type(event) is not AuditEvent:return False
        try:
            # Only fixed decision and approved digest pins. Never raw model or
            # provider data, tokens, URLs, reviewer messages or evidence bytes.
            metadata=_digest(event)
            args=(*_key_tuple(self._key),event.stage,event.state,event.request_sha256,event.output_sha256,
                  metadata,event.manifest_sha256,event.skill_sha256)
            return self._run(_SQL_AUDIT,args)==[(True,)]
        except (AttemptUnavailable,TypeError,ValueError):return False

    def claim(self,binding):
        if (not self._enabled or type(binding) is not AttemptBinding or type(binding.authority) is not Authority
            or binding.authority.key!=self._key or not _hex(binding.request_sha256)):return None
        if self.current(self._key)!=binding.authority:return None
        attempt_id=secrets.token_hex(16)
        args=(*_key_tuple(self._key),_digest(binding.authority),binding.request_sha256,attempt_id)
        result=self._run(_SQL_CLAIM,args)
        if result==[(False,)]:return None
        if result!=[(True,)]:raise AttemptUnavailable("claim unconfirmed")
        return AttemptClaim(self._key,binding.request_sha256,binding.authority.reservation_id,attempt_id)

    def finish(self,claim,binding,completion):
        if (not self._enabled or type(claim) is not AttemptClaim or type(binding) is not AttemptBinding
            or type(binding.authority) is not Authority or type(completion) is not Completion
            or claim.key!=self._key or binding.authority.key!=self._key or claim.reservation_id!=binding.authority.reservation_id
            or claim.request_sha256!=binding.request_sha256 or completion.request_sha256!=binding.request_sha256
            or not _hex(binding.request_sha256) or type(completion.state) is not State
            or completion.state.value not in _RECORD_STATES):return None
        output=completion.output_bytes
        if output is not None:
            if (completion.state not in (State.REVIEW_PENDING,State.BLOCKED) or type(output) is not bytes or not 0<len(output)<=65536
                or not _hex(completion.output_sha256) or sha256(output).hexdigest()!=completion.output_sha256):return None
        elif completion.output_sha256 is not None or completion.state in (State.REVIEW_PENDING,State.BLOCKED):return None
        if completion.raw_reply_sha256 is not None and not _hex(completion.raw_reply_sha256):return None
        if completion.usage is not None and not _valid_usage(completion.usage):return None
        usage=completion.usage
        args=(*_key_tuple(self._key),claim.attempt_id,claim.reservation_id,_digest(binding.authority),claim.request_sha256,
              completion.state.value,completion.output_sha256,completion.raw_reply_sha256,
              usage.input_tokens if usage else None,usage.output_tokens if usage else None,usage.cost_microusd if usage else None)
        rows=self._run(_SQL_FINISH,args)
        if rows==[(None,)]:return None
        if len(rows)!=1 or len(rows[0])!=1 or rows[0][0] not in _RECORD_STATES:raise AttemptUnavailable("finish unconfirmed")
        return State(rows[0][0])


    def _dispatch(self,request,payload_sha256,*,reverify=False):
        """One exact production permit after durable presend; no fixture send."""
        from internal.skills.openai_transport import DispatchPermit
        from internal.skills.role_execution import TransportRequest
        if not self._production_mode or type(request) is not TransportRequest or request.provider!=self._provider_mode or not _hex(payload_sha256):return None
        if self._provider_mode=="deepseek":
            from internal.skills.deepseek_strategy_transport import DeepSeekDispatchPermit,RATE
            rows=self._run("SELECT * FROM snapshot_v1.deepseek_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",(*_key_tuple(self._key),request.request_sha256,payload_sha256,reverify))
            if len(rows)!=1 or len(rows[0])!=8:return None
            ref,config,deadline,input_count,cap,pins,tokenizer,pricing=rows[0]
            return DeepSeekDispatchPermit(request.request_sha256,payload_sha256,"deepseek",request.model,ref,config,RATE,deadline,input_count,cap,tuple(pins),tokenizer,pricing)
        function="reverify_production_dispatch" if reverify else "consume_production_dispatch"
        rows=self._run("SELECT * FROM snapshot_v1."+function+"(%s,%s,%s,%s,%s,%s,%s,%s)",
            (*_key_tuple(self._key),request.request_sha256,payload_sha256,request.model))
        if len(rows)!=1 or len(rows[0])!=7:return None
        ref,config,deadline,input_count,input_rate,output_rate,cap=rows[0]
        return DispatchPermit(request.request_sha256,payload_sha256,request.model,ref,config,deadline,input_count,input_rate,output_rate,cap)


    def consume_dispatch(self,request,payload_sha256):
        return self._dispatch(request,payload_sha256)

    def reverify_dispatch(self,request,payload_sha256):
        return self._dispatch(request,payload_sha256,reverify=True)

