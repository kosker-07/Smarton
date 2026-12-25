"""Protected synthetic-local specialist broker over canonical PG16 authority.

Private composition only: independent broker metadata login + private
role_attempt_runtime connection, root-held synthetic VaultCipher and exact
launch descriptor; no worker-facing DSN, key, resolver, URL, or real provider.
Durable admission and canonical dispatch precede TLS; after TLS one-shot
PRESEND is committed, then exact current locks remain through bytes/observation.
Independent final response receipt/finish/promotion is separate.
"""
from contextlib import closing
from secrets import token_bytes
from hashlib import sha256
from internal.runtime.openai_specialist_shared_review import SpecialistReviewGateway, MODEL
from internal.runtime.openai_specialist_canonical_current import SpecialistCanonicalCurrent
from internal.runtime.provider_transport_broker_proposal import BrokerLaunch
from internal.skills.role_attempts import RoleAttemptRepository, _key_tuple
from internal.runtime.openai_specialist_115_role_attempts import Specialist115RoleAttemptRepository
from internal.skills.role_execution import Authority, _key_ok, _sha
from internal.skills.openai_transport import DispatchPermit, ResponseEvidence
from internal.skills.model_output import Usage
from internal.vault.customer_keys import VaultCipher, EncryptedSecret

def _need(ok):
    if not ok:raise ValueError("specialist protected review unavailable")

class SpecialistCanonicalReviewGateway(SpecialistReviewGateway):
    def __init__(self,meta_connections,canonical_connections,key,role_job_loader,evidence,
                 manifest,content,launch,cipher,*,expected_database,enabled=False,profile="legacy-review"):
        if (type(enabled) is not bool or type(profile) is not str or not all(callable(v) for v in
                (meta_connections,canonical_connections,role_job_loader,evidence))
                or not _key_ok(key) or type(launch) is not BrokerLaunch or launch.key!=key
                or type(cipher) is not VaultCipher or (profile,expected_database) not in (("legacy-review","smarton_strategy_fixture"),("corrected-115-review","smarton"),("guarded-mixed-review","smarton_w07_service"))):
            raise ValueError("specialist protected configuration")
        self._meta=meta_connections;self._canonical=canonical_connections;self._key=key
        self._loader=role_job_loader;self._evidence=evidence;self.manifest=manifest;self.content=content
        self._launch=launch;self._cipher=cipher;self._database=expected_database
        self._enabled=enabled;self._review_profile=profile
        self._reader=SpecialistCanonicalCurrent(canonical_connections,key,role_job_loader,expected_database=expected_database,enabled=enabled,profile=profile)
        if profile in ("corrected-115-review","guarded-mixed-review"):
            self._repository=Specialist115RoleAttemptRepository(canonical_connections,key,role_job_loader,expected_database=expected_database,enabled=enabled,profile=profile)
        else:
            self._repository=RoleAttemptRepository(canonical_connections,key,role_job_loader,expected_database=expected_database,production_mode=enabled,provider_mode="openai")
        self._challenge=None;self._permit=None;self._key_value=None;self._evidence_value=None
        self._wire_db=None;self._wire_tx=None;self._used=False

    def authenticated_launch(self):
        if not self._enabled or self._used:return None
        c=self._reader.candidate(manifest=self.manifest,content=self.content,evidence=self._evidence);l=self._launch
        if c is None or (c.launch_sha256,c.epoch,c.owner_decision_sha256,c.configuration_sha256,c.credential_generation,
                c.request_sha256,c.payload_sha256,c.shape_sha256,c.expires_at)!=(
                l.launch_sha256,l.epoch,l.owner_decision_sha256,l.configuration_sha256,l.credential_generation,
                l.request_sha256,l.payload_sha256,l.request_shape_sha256,l.expires_at):return None
        return l

    def current(self,key):return self._repository.current(key)
    def evidence(self,key,artifact_id):return self._evidence(key,artifact_id)
    def audit(self,event):return self._repository.audit(event)

    def _identity(self,db,role):
        _need(db.autocommit is False)
        db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
        db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
        db.execute("SET LOCAL lock_timeout='3s'")
        db.execute("SET LOCAL statement_timeout='5s'")
        value=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
           nullif(current_setting('smarton.tenant',true),''),
           nullif(current_setting('smarton.attempt_worker',true),''),
           NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
           AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
           NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
           FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
        _need(value==(self._database,role,role,True,None,None,True,True))

    def consume_exact(self,launch,plan):
        if self._used or not self._enabled or launch!=self._launch:return None
        self._used=True
        _need(plan.authority.key==self._key and plan.request.model==MODEL and
              (plan.request.request_sha256,plan.payload_sha256,plan.shape_sha256)==
              (launch.request_sha256,launch.payload_sha256,launch.request_shape_sha256))
        challenge=token_bytes(32);digest=sha256(challenge).hexdigest()
        with closing(self._meta()) as db:
            with db.transaction():
                self._identity(db,"customer_strategy_specialist_broker")
                rows=db.execute("SELECT snapshot_v1.specialist_broker_request_launch(%s,%s,%s,%s,%s,%s)",
                    (self._key.tenant,self._key.subject,self._key.job_id,self._key.lease_generation,launch.launch_sha256,digest)).fetchall()
        if rows==[(False,)]:return None
        _need(rows==[(True,)])
        self._challenge=challenge
        rows=self._repository._run("SELECT * FROM snapshot_v1.specialist_broker_consume_and_cipher(%s,%s,%s,%s,%s,%s)",
            (*_key_tuple(self._key),challenge))
        if not rows:return None
        try:
            _need(len(rows)==1 and len(rows[0])==11)
            ref,gen,version,nonce,ciphertext,config,deadline,inp,ir,out_rate,cap=rows[0]
            _need((ref,gen,version,config)==(launch.credential_ref,launch.credential_generation,"fixture-v1",launch.configuration_sha256))
            value=self._cipher.decrypt(self._key.tenant,EncryptedSecret(ref,gen,version,nonce,ciphertext))
            _need(type(value) is str and (value=="sk-synthetic-never-sent-a01" if self._review_profile=="guarded-mixed-review" else value.startswith("sk-smarton_fixture_")))
            self._key_value=value
            self._permit=DispatchPermit(launch.request_sha256,launch.payload_sha256,MODEL,ref,config,deadline,inp,ir,out_rate,cap)
            return self._permit
        except Exception:
            self._mark_unknown();raise

    def count_exact(self,launch,permit,body):
        # Disposable conservative exact byte bound, never a real tokenizer.
        _need(launch==self._launch and permit==self._permit and _sha(body)==permit.payload_sha256)
        return len(body)

    def resolve_synthetic_credential(self,launch,permit):
        if launch!=self._launch or permit!=self._permit:return None
        value=self._key_value;self._key_value=None
        return value

    def consume_presend_after_tls(self,launch,plan,permit):
        _need(launch==self._launch and permit==self._permit and self._wire_db is None and self._challenge is not None)
        # Irreversible one-shot PRESEND is committed before bytes. Only the
        # private wire transaction can then recheck current and retain locks.
        args=(*_key_tuple(self._key),self._challenge)
        rows=self._repository._run("SELECT snapshot_v1.specialist_broker_wire_arm(%s,%s,%s,%s,%s,%s)",args)
        if rows==[(False,)]:return None
        _need(rows==[(True,)])
        db=self._canonical();tx=db.transaction()
        try:
            tx.__enter__();self._identity(db,"role_attempt_runtime")
            _need(db.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(self._key.tenant,self._key.worker_actor)).fetchone()==(self._key.tenant,self._key.worker_actor))
            _need(db.execute("SELECT snapshot_v1.specialist_broker_wire_current(%s,%s,%s,%s,%s,%s)",args).fetchone()==(True,))
            self._wire_db=db;self._wire_tx=tx
            return permit
        except Exception as exc:
            try:tx.__exit__(type(exc),exc,exc.__traceback__)
            finally:db.close()
            raise

    def verify_usage(self,launch,evidence):
        if (launch!=self._launch or type(evidence) is not ResponseEvidence or self._wire_db is None
                or (evidence.request_sha256,evidence.payload_sha256,evidence.configuration_sha256,evidence.model)
                !=(launch.request_sha256,launch.payload_sha256,launch.configuration_sha256,MODEL)):
            return None
        self._evidence_value=evidence
        p=self._permit
        cost=(evidence.input_tokens*p.input_rate_microusd_per_million+evidence.output_tokens*p.output_rate_microusd_per_million+999999)//1000000
        return Usage(evidence.input_tokens,evidence.output_tokens,cost)

    def _close_wire(self,ok):
        db,tx=self._wire_db,self._wire_tx;self._wire_db=None;self._wire_tx=None
        if db is None:return
        try:
            if ok:tx.__exit__(None,None,None)
            else:
                exc=ValueError("specialist wire unknown");tx.__exit__(ValueError,exc,None)
        finally:db.close()

    def _mark_unknown(self):
        self._key_value=None
        if self._challenge is None:return False
        try:return self._repository._run("SELECT snapshot_v1.specialist_broker_mark_unknown(%s,%s,%s,%s,%s,%s)",
                   (*_key_tuple(self._key),self._challenge))==[(True,)]
        except Exception:return False

    def record_terminal(self,launch,outcome,response_sha256,normalized_sha256):
        if launch!=self._launch:return False
        if outcome not in ("REVIEW_PENDING","BLOCKED") or self._wire_db is None or self._evidence_value is None:
            self._close_wire(False);self._mark_unknown();return False
        e=self._evidence_value;p=self._permit
        try:
            _need(e.response_sha256==response_sha256)
            cost=(e.input_tokens*p.input_rate_microusd_per_million+e.output_tokens*p.output_rate_microusd_per_million+999999)//1000000
            row=self._wire_db.execute("SELECT snapshot_v1.specialist_broker_observe("+",".join(["%s"]*13)+")",
              (*_key_tuple(self._key),self._challenge,e.response_id_sha256,e.response_sha256,e.reply_sha256,normalized_sha256,e.input_tokens,e.output_tokens,cost)).fetchone()
            _need(row==(True,))
            self._close_wire(True);self._challenge=None;return True
        except Exception:
            self._close_wire(False);self._mark_unknown();return False
