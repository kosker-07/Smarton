"""Opt-in review-only PG-vault -> exact local TLS fixture composition.

No production endpoint, real secret, new SQL or canonical authorization. A
consumed SQL grant is not a receipt; failures retain prior cost reconciliation.
"""
from contextlib import closing
import os,threading,time
from .media_postgres import MediaPostgresRepository
from .higgsfield_transport import DispatchPermit
from .higgsfield_bounded_transport import BoundedMediaTransport,ExchangeDeadline
from .higgsfield_https_fixture import (FixedHiggsfieldHTTPS,ResolvedFixtureCredential,
 FIXTURE_SCOPE,FIXTURE_IMAGE_SCOPE,FIXTURE_ACCOUNT_SHA,FIXTURE_OWNER_CAP_SHA,FIXTURE_AUTHORIZATION)
from internal.vault.media_credentials_proposal import (AccountBinding,FixtureMediaCipher,WireClaim,wire_sha256,parse_resolution)

FIXTURE_TOKEN=b'CR18-FIXTURE-ONLY:synthetic'
FIXTURE_DB='smarton_w07_service'

def _fixture_env():
    return all(os.environ.get(k)=='yes' for k in ('SMARTON_CR18_DISPOSABLE_ONLY','SMARTON_CR18_VAULT_FIXTURE_ONLY','SMARTON_CR18_RUNTIME_ONLY'))

class FixtureVaultRepository(MediaPostgresRepository):
    """Per-worker private claims only; original generic presend never used."""
    def __init__(self,*,account,cipher,fixture_enabled=False,**kwargs):
        if fixture_enabled is not True or type(account) is not AccountBinding or type(cipher) is not FixtureMediaCipher:
            raise ValueError('media_fixture_configuration')
        if not _fixture_env() or kwargs.get('expected_database')!=FIXTURE_DB:raise ValueError('media_fixture_configuration')
        super().__init__(**kwargs)
        factory=self._connections
        def checked_connection():
            if not _fixture_env():raise ValueError('media_fixture_configuration')
            db=factory()
            try:
                params=db.info.get_parameters()
                if (db.info.host,str(db.info.port),db.info.dbname,db.info.server_version//10000)!=("127.0.0.1","55432",FIXTURE_DB,16) or params.get('hostaddr','127.0.0.1')!='127.0.0.1' or params.get('sslmode')!='verify-full' or params.get('sslrootcert')!=self._ca:raise ValueError('media_fixture_connection')
                return db
            except Exception:
                db.close();raise ValueError('media_fixture_connection') from None
        self._connections=checked_connection
        s=self._scope
        if s not in (FIXTURE_SCOPE,FIXTURE_IMAGE_SCOPE) or (account.tenant,account.account_ref,account.account_sha256)!=(s.tenant,s.account_ref,FIXTURE_ACCOUNT_SHA):
            raise ValueError('media_fixture_configuration')
        self._account=account;self._cipher=cipher;self._attempted=set();self._lock=threading.Lock()

    def _vault_call(self,claim,operation):
        # Fixed SQL name, committed answer only. Same dedicated TLS identity
        # and least-role preflight used by original _MediaDB.
        if operation not in ('resolve','consume'):raise ValueError('media_fixture_operation')
        p=claim.permit;r=p.record;s=r.scope
        args=(s.tenant,s.subject,s.job,s.intent,s.account_ref,s.role,self._actor,self._generation,r.revision,r.idempotency_key,claim.claim_token,p.operation,r.fingerprint,wire_sha256(claim))
        q={'resolve':'SELECT snapshot_v1.resolve_media_cipher(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s::uuid,%s,%s,%s)',
           'consume':'SELECT snapshot_v1.media_vault_presend(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s::uuid,%s,%s,%s)'}[operation]
        with closing(self._connections()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError('media_connection')
            params=db.info.get_parameters()
            if params.get('sslmode')!='verify-full' or params.get('sslrootcert')!=self._ca:raise ValueError('media_tls')
            with db.transaction():
                db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                db.execute("SET LOCAL lock_timeout='3s'")
                db.execute("SET LOCAL statement_timeout='5s'")
                ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                    nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.media_subject',true),''),
                    nullif(current_setting('smarton.media_worker',true),''),nullif(current_setting('smarton.media_account',true),''), NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                    NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid) FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                if ident!=(self._db,'media_runtime','media_runtime',True,None,None,None,None,True,True):raise ValueError('media_connection')
                if db.execute('SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone()!=(True,):raise ValueError('media_tls')
                for k,v in (('smarton.tenant',s.tenant),('smarton.media_subject',s.subject),('smarton.media_worker',self._actor),('smarton.media_account',s.account_ref)):
                    if db.execute('SELECT set_config(%s,%s,true)',(k,v)).fetchone()!=(v,):raise ValueError('media_scope')
                row=db.execute(q,args).fetchone()
                if type(row) is not tuple or len(row)!=1:raise ValueError('media_answer')
            return row[0]

    def _resolve_and_consume_fixture(self,permit,deadline):
        try:
            if type(permit) is not DispatchPermit or type(deadline) is not ExchangeDeadline or deadline.remaining()<=0 or not self._matches(permit.record):raise ValueError('media_fixture_denied')
            k=self._claim_key(permit.record)
            with self._lock:
                item=self._claims.get(k)
                if item is None or item[1]!=permit or k in self._attempted:raise ValueError('media_fixture_denied')
                # Do not retry ambiguity, even before SQL returns or on rollback.
                self._attempted.add(k)
            claim=WireClaim(permit,self._actor,self._generation,item[0])
            now=lambda:int(time.time()*1000)
            resolved=parse_resolution(claim,self._account,self._vault_call(claim,'resolve'),now_ms=now())
            if deadline.remaining()<=0:raise ValueError('media_fixture_denied')
            row=self._vault_call(claim,'consume')
            if deadline.remaining()<=0:raise ValueError('media_fixture_denied')
            # No decryption before committed one-use pre-send response; exact
            # ciphertext only. Unknown secret format never becomes auth.
            if self._cipher.release_fixture_after_presend(self._account,resolved,row,now_ms=now())!=FIXTURE_TOKEN:raise ValueError('media_fixture_denied')
            if deadline.remaining()<=0 or now()>=resolved.effective_until_ms:raise ValueError('media_fixture_denied')
            return ResolvedFixtureCredential(permit.record.scope,FIXTURE_ACCOUNT_SHA,FIXTURE_OWNER_CAP_SHA,resolved.effective_until_ms,FIXTURE_AUTHORIZATION,True)
        except Exception:raise ValueError('media_fixture_denied') from None

    def presend(self,permit):
        # Public legacy callback deliberately cannot consume or recover proof.
        return False

class FixtureVaultTransport:
    """Each instance accepts one operation, private proof stays in that exchange."""
    def __init__(self,*,repository,fixture_port,fixture_ca_pem,fixture_enabled=False):
        if type(repository) is not FixtureVaultRepository or fixture_enabled is not True or not _fixture_env():raise ValueError('media_fixture_configuration')
        self._repository=repository;self._active=threading.Lock();self._used=False
        self._port=fixture_port;self._ca=fixture_ca_pem
    def __call__(self,scope,method,url,headers,body,permit,presend):
        if presend!=self._repository.presend or not _fixture_env() or not self._active.acquire(blocking=False):raise ValueError('media_fixture_denied')
        try:
            if self._used:raise ValueError('media_fixture_denied')
            self._used=True
            # A private per-call closure. Only the actual TLS exchange thread
            # can consume proof; direct legacy presend always denies. No cache
            # survives return/abort, timeout, or even late resolver completion.
            alive=True;proof=None;gate=threading.Lock()
            def resolve(scope,deadline):
                nonlocal proof
                if scope!=permit.record.scope:raise ValueError('media_fixture_denied')
                c=self._repository._resolve_and_consume_fixture(permit,deadline)
                with gate:
                    if not alive or deadline.remaining()<=0:raise ValueError('media_fixture_denied')
                    proof=(threading.get_ident(),deadline,c.expires_at_ms)
                return c
            def private_presend(p):
                nonlocal proof
                with gate:
                    x=proof;proof=None
                    return bool(alive and x and p==permit and x[0]==threading.get_ident() and x[1].remaining()>0 and int(time.time()*1000)<x[2])
            t=BoundedMediaTransport(exchange=FixedHiggsfieldHTTPS(enabled=True,fixture_port=self._port,fixture_ca_pem=self._ca,resolve_fixture=resolve))
            try:return t(scope,method,url,headers,body,permit,private_presend)
            finally:
                with gate:alive=False;proof=None
        finally:self._active.release()
