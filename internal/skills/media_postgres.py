"""Review-only MediaRepository for the exact CR18 PostgreSQL proposal.

Connection/authority and private locator sealer provided by trusted worker
composition; no provider, environment/key probing, or implicit migrations.
One instance per worker attempt. SQL roles distinct from customer/runtime GPT.
"""
from contextlib import closing
from uuid import uuid4
from hashlib import sha256
from datetime import datetime
import time
import json
from .higgsfield_transport import (
    MediaScope, Binding, Record, Observation, DispatchPermit, _scope_ok, _record_ok, _uuid, _id, _json, _parse, _https_url, HASH, TERMINAL, MODEL_IMAGE, MODEL_VIDEO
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
    def _run(self,op,*,fingerprint=None,record=None,token=None,obs=None,reason=None,cipher=None,model=None,retention=None,locator_expiry=None):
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
                answer=db.execute("""SELECT snapshot_v1.media_apply(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s::uuid,%s::uuid,%s,%s,%s,%s,%s,%s,%s)""",
                  (s.tenant,s.subject,s.job,s.intent,s.account_ref,s.role,self._actor,self._generation,op,
                   record.fingerprint if record else fingerprint,record.revision if record else None,record.idempotency_key if record else None,token,
                   obs.request_id if obs else (record.request_id if op=="settle" else None),obs.state if obs else reason,obs.body_sha256 if obs else None,cipher,obs.output_error if obs else None,model,retention,locator_expiry)).fetchone()
                if type(answer) is not tuple or len(answer)!=1:raise ValueError("media_answer")
                result=answer[0]
                if result is None:return None
                if type(result) is not dict or set(result)!={"tenant","subject","job","intent","account","role","fingerprint","key","request","state","revision","ok","claim_until","retention","replay_until","output_error"} or type(result["ok"]) is not bool:
                    raise ValueError("media_answer")
                scope=MediaScope(result["tenant"],result["subject"],result["job"],result["intent"],result["account"],result["role"])
                logical=lambda x:(x.tenant,x.subject,x.job,x.intent)
                if logical(scope)!=logical(s):raise ValueError("media_scope")
                r=Record(scope,result["fingerprint"],result["key"],result["request"],result["state"],result["revision"],result["output_error"])
                if not _record_ok(r,scope) or (op!="prepare" and scope!=s):raise ValueError("media_answer")
            # Return only after transaction commit.
            return r,result["ok"],result["claim_until"],result["retention"],result["replay_until"]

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
        if out is None or out[:2]!=(r,True) or type(out[2]) is not int or out[2]<=time.time()*1000 or type(out[3]) is not int or type(out[4]) is not int:return False
        self._claims[key]=(token,DispatchPermit(r,operation,out[2],out[3],out[4]))
        return True
    def dispatch_permit(self,r,operation):
        if not self._matches(r):return None
        item=self._claims.get(self._claim_key(r))
        if item is None or item[1].operation!=operation or item[1].expiry_ms<=time.time()*1000:return None
        return item[1]
    def presend(self,permit):
        if type(permit) is not DispatchPermit or not self._matches(permit.record) or permit.expiry_ms<=time.time()*1000:return False
        item=self._claims.get(self._claim_key(permit.record))
        if item is None or item[1]!=permit:return False
        out=self._run("presend",record=permit.record,token=item[0],reason=permit.operation)
        return out is not None and out[:2]==(permit.record,True) and out[2]==permit.expiry_ms and out[3]==permit.retention_seconds and out[4]==permit.replay_until_ms and permit.expiry_ms>time.time()*1000
    def record(self,r,o):
        if not self._matches(r) or type(o) is not Observation or not _uuid(o.request_id) or not isinstance(o.body_sha256,str) or not HASH.fullmatch(o.body_sha256):
            raise ValueError("media_observation")
        item=self._claims.get(self._claim_key(r))
        if item is None:raise ValueError("media_claim")
        token=item[0]
        cipher=None; locator_expiry=None
        if o.output_error and o.state!="completed":raise ValueError("media_output_error")
        if (o.state=="completed" and not o.output_error)!=bool(o.output_urls):raise ValueError("media_locator")
        if o.output_urls:
            if o.state!="completed" or o.output_error or not isinstance(o.expires_at,str):raise ValueError("media_locator")
            try:
                if type(o.output_urls) is not tuple or len(o.output_urls)!=1 or not _https_url(o.output_urls[0]):raise ValueError("media_locator")
                expiry=datetime.fromisoformat(o.expires_at.replace("Z","+00:00"))
                now=time.time()
                if expiry.tzinfo is None or not now<expiry.timestamp()<=now+item[1].retention_seconds:raise ValueError("media_locator_expiry")
                locator_expiry=expiry
                aad=json.dumps([r.scope.tenant,r.scope.subject,r.scope.job,r.scope.intent,r.fingerprint,o.request_id],separators=(",",":")).encode()
                cipher=self._seal(aad,json.dumps([o.output_urls,o.expires_at],separators=(",",":")).encode())
                if type(cipher) is not bytes or not 32<=len(cipher)<=16384:raise ValueError("media_locator_seal")
            except Exception:
                # The completed provider identity remains reconcilable even if
                # private storage/retention validation failed.
                o=Observation(o.request_id,o.state,body_sha256=o.body_sha256,output_error=True)
                cipher=None; locator_expiry=None
        out=self._run("record",record=r,token=token,obs=o,cipher=cipher,locator_expiry=locator_expiry)
        if out is None or not out[1]:raise ValueError("media_record")
        self._claims.pop(self._claim_key(r),None)
        return out[0]
    def record_reason(self,r,reason):
        if not self._matches(r) or reason not in ("invalid_transport","provider_422","submission_unconfirmed","poll_unconfirmed","status_regression","cancel_unconfirmed","cancel_acknowledged"):
            raise ValueError("media_reason")
        item=self._claims.get(self._claim_key(r))
        if item is None:raise ValueError("media_claim")
        token=item[0]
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
