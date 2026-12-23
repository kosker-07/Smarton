"""Review-only MediaRepository for the exact CR18 PostgreSQL proposal.

Connection/authority and private locator sealer provided by trusted worker
composition; no provider, environment/key probing, or implicit migrations.
One instance per worker attempt. SQL roles distinct from customer/runtime GPT.
"""
from contextlib import closing
from uuid import uuid4
from hashlib import sha256
import json
from .higgsfield_transport import (
    MediaScope, Binding, Record, Observation, _scope_ok, _record_ok, _uuid, _id, _json, _parse, HASH, TERMINAL, MODEL_IMAGE, MODEL_VIDEO
)

class _MediaDB:
    def __init__(self,*,connections,db_role,expected_database,expected_tls_ca,scope,worker_actor,lease_generation):
        if (not callable(connections) or db_role not in ('media_runtime','media_reconciler') or not _scope_ok(scope)
            or not _id(worker_actor) or type(lease_generation) is not int or lease_generation not in (1,2)
            or type(expected_database) is not str or not expected_database
            or type(expected_tls_ca) is not str or not expected_tls_ca.startswith("/")):
            raise ValueError("media_configuration")
        self._connections=connections;self._role=db_role;self._db=expected_database
        self._scope=scope;self._actor=worker_actor;self._generation=lease_generation;self._ca=expected_tls_ca

    def _matches(self,r):
        return _record_ok(r,self._scope)
    def _run(self,op,*,fingerprint=None,record=None,token=None,obs=None,reason=None,cipher=None,model=None,retention=None):
        s=self._scope; role=self._role
        if (role=="media_reconciler") != (op=="settle"):raise ValueError("media_role")
        if record is not None and not self._matches(record):raise ValueError("media_scope")
        with closing(self._connections()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!="IDLE":raise ValueError("media_connection")
            params=db.info.get_parameters()
            if params.get("sslmode")!="verify-full" or params.get("sslrootcert")!=self._ca:raise ValueError("media_tls")
            with db.transaction():
                db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                db.execute("SET LOCAL lock_timeout='3s'")
                db.execute("SET LOCAL statement_timeout='5s'")
                ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                   nullif(current_setting('smarton.tenant',true),''),
                   nullif(current_setting('smarton.media_subject',true),''),
                   nullif(current_setting('smarton.media_worker',true),''),
                   NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                   AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                   NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                   FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                if ident!=(self._db,role,role,True,None,None,None,True,True):raise ValueError("media_connection")
                if db.execute("SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone()!=(True,):raise ValueError("media_tls")
                for key,value in (("smarton.tenant",s.tenant),("smarton.media_subject",s.subject),("smarton.media_worker",self._actor)):
                    if db.execute("SELECT set_config(%s,%s,true)",(key,value)).fetchone()!=(value,):raise ValueError("media_scope")
                answer=db.execute("""SELECT snapshot_v1.media_apply(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s::uuid,%s::uuid,%s,%s,%s,%s,%s,%s)""",
                  (s.tenant,s.subject,s.job,s.intent,s.account_ref,s.role,self._actor,self._generation,op,
                   record.fingerprint if record else fingerprint,record.revision if record else None,record.idempotency_key if record else None,token,
                   obs.request_id if obs else (record.request_id if op=="settle" else None),obs.state if obs else reason,obs.body_sha256 if obs else None,cipher,obs.output_error if obs else None,model,retention)).fetchone()
                if type(answer) is not tuple or len(answer)!=1:raise ValueError("media_answer")
                result=answer[0]
                if result is None:return None
                if type(result) is not dict or set(result)!={"tenant","subject","job","intent","account","role","fingerprint","key","request","state","revision","ok"} or type(result["ok"]) is not bool:
                    raise ValueError("media_answer")
                scope=MediaScope(result["tenant"],result["subject"],result["job"],result["intent"],result["account"],result["role"])
                logical=lambda x:(x.tenant,x.subject,x.job,x.intent)
                if logical(scope)!=logical(s):raise ValueError("media_scope")
                r=Record(scope,result["fingerprint"],result["key"],result["request"],result["state"],result["revision"])
                if not _record_ok(r,scope) or (op!="prepare" and scope!=s):raise ValueError("media_answer")
            # Return only after transaction commit.
            return r,result["ok"]

class MediaPostgresRepository(_MediaDB):
    """Worker-only instance. Never receives a reconciler connection factory."""
    def __init__(self,*,runtime,expected_database,expected_tls_ca,scope,worker_actor,lease_generation,seal_locator):
        if not callable(seal_locator):raise ValueError("media_sealer")
        super().__init__(connections=runtime,db_role="media_runtime",expected_database=expected_database,
                         expected_tls_ca=expected_tls_ca,scope=scope,worker_actor=worker_actor,lease_generation=lease_generation)
        self._seal=seal_locator;self._claims={}

    def prepare(self,binding):
        if type(binding) is not Binding or binding.scope!=self._scope or not HASH.fullmatch(binding.fingerprint):return None
        try:
            if binding.endpoint not in ("/"+MODEL_IMAGE,"/"+MODEL_VIDEO) or type(binding.retention) is not int or not 3600<=binding.retention<=604800:return None
            body=_parse(binding.body)
            if binding.body!=_json(body) or binding.fingerprint!=sha256(_json({"endpoint":binding.endpoint,"body":body,"webhook":binding.webhook,"retention":binding.retention})).hexdigest():return None
        except (ValueError,TypeError):return None
        r=self._run("prepare",fingerprint=binding.fingerprint,model=binding.endpoint[1:],retention=binding.retention)
        return r[0] if r else None
    def load(self,scope):
        if scope!=self._scope:return None
        r=self._run("load")
        return r[0] if r else None
    def _claim_key(self,r):return (r.idempotency_key,r.revision)
    def authorize_io(self,r,operation):
        if operation not in ("submit","poll","cancel") or not self._matches(r):return False
        token=str(uuid4()); key=self._claim_key(r)
        if key in self._claims:return False
        out=self._run(operation,record=r,token=token)
        if out is None or out!=(r,True):return False
        self._claims[key]=token
        return True
    def record(self,r,o):
        if not self._matches(r) or type(o) is not Observation or not _uuid(o.request_id) or not isinstance(o.body_sha256,str) or not HASH.fullmatch(o.body_sha256):
            raise ValueError("media_observation")
        token=self._claims.get(self._claim_key(r))
        if token is None:raise ValueError("media_claim")
        cipher=None
        if o.output_error and o.state!="completed":raise ValueError("media_output_error")
        if (o.state=="completed" and not o.output_error)!=bool(o.output_urls):raise ValueError("media_locator")
        if o.output_urls:
            if o.state!="completed" or o.output_error or not isinstance(o.expires_at,str):raise ValueError("media_locator")
            # Seal receives exact associated immutable identity. Private ingestion
            # can open only with independent scoped sealed-locator authority.
            aad=json.dumps([r.scope.tenant,r.scope.subject,r.scope.job,r.scope.intent,r.fingerprint,o.request_id],separators=(",",":")).encode()
            cipher=self._seal(aad,json.dumps([o.output_urls,o.expires_at],separators=(",",":")).encode())
            if type(cipher) is not bytes or not 32<=len(cipher)<=16384:raise ValueError("media_locator_seal")
        out=self._run("record",record=r,token=token,obs=o,cipher=cipher)
        if out is None or not out[1]:raise ValueError("media_record")
        self._claims.pop(self._claim_key(r),None)
        return out[0]
    def record_reason(self,r,reason):
        if not self._matches(r) or reason not in ("invalid_transport","provider_422","submission_unconfirmed","poll_unconfirmed","status_regression","cancel_unconfirmed","cancel_acknowledged"):
            raise ValueError("media_reason")
        token=self._claims.get(self._claim_key(r))
        if token is None:raise ValueError("media_claim")
        op="cancel_release" if reason=="cancel_acknowledged" else "reason"
        out=self._run(op,record=r,token=token,reason=reason)
        if out is None or not out[1]:raise ValueError("media_record")
        self._claims.pop(self._claim_key(r),None)
    def settle_verified(self,r):
        # MediaRepository protocol callback reports deliberately not settled.
        # No worker credential, code path or injected factory can settle costs.
        return False


class MediaPostgresReconciler(_MediaDB):
    """Separate trusted process, historical scope from verified receipt authority.

    Not part of worker composition. Current worker/member/grant revocation
    does not erase historical financial liability. Exact terminal receipt
    identity, fingerprint, UUID and revision are still mandatory in SQL.
    """
    def __init__(self,*,reconciler,expected_database,expected_tls_ca,scope,historical_worker_actor,lease_generation):
        super().__init__(connections=reconciler,db_role="media_reconciler",expected_database=expected_database,
                         expected_tls_ca=expected_tls_ca,scope=scope,worker_actor=historical_worker_actor,lease_generation=lease_generation)
    def settle_verified(self,r):
        if not self._matches(r) or r.state not in TERMINAL:return False
        out=self._run("settle",record=r)
        return out is not None and out[1] is True
