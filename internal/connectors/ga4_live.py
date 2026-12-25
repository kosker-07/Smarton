"""GA4 real read transport. No write APIs, arbitrary URLs or customer selectors."""
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
import http.client
import json
import re
import ssl
import time
from zoneinfo import ZoneInfo

from internal.contracts.service import Context
from internal.contracts.provider_response import json_body_length, verified_body
from internal.connectors.read_broker import Aggregate, Decision, ReadBroker, ReviewedAdapter, Result
from internal.connectors.marketing_reports import MarketingBinding, _binding_ok, _json, GOOGLE, _body

HOST = "analyticsdata.googleapis.com"
SCOPE = "https://www.googleapis.com/auth/analytics.readonly"
MAX_RESPONSE = 32768


@dataclass(frozen=True, repr=False)
class Binding:
    inventory: MarketingBinding
    subject: str
    credential_ref: str
    # Generation of the database approval of this reference. Without one nothing is read.
    credential_generation: int|None = None

    @property
    def credential_sha256(self):return sha256(self.credential_ref.encode()).digest()


@dataclass(frozen=True, repr=False)
class ScopedToken:
    value: str
    scope: str
    expires_at: int
    credential_ref: str


@dataclass(frozen=True)
class Observation:
    """No raw provider payload, credentials or individual user data."""
    binding_sha256: bytes
    grant_generation: int
    request_sha256: bytes
    response_sha256: bytes
    day: str
    as_of: int
    sessions: int
    # None: the old request form, whose answer names no stream. The report client never makes it.
    credential_sha256: bytes|None = None
    credential_generation: int|None = None


def _reject():
    raise ValueError("GA4 aggregate unavailable")


def _request(binding, day):
    b = binding.inventory
    return _json({"dateRanges":[{"startDate":day,"endDate":day}],
                  "metrics":[{"name":"sessions"}],"dimensionFilter":{"andGroup":{"expressions":[
                  {"filter":{"fieldName":"streamId","stringFilter":{"matchType":"EXACT","value":b.stream_id,"caseSensitive":True}}},
                  {"filter":{"fieldName":"platform","stringFilter":{"matchType":"EXACT","value":b.platform,"caseSensitive":True}}}]}},
                  "limit":"1","offset":"0","keepEmptyRows":False})


def _stream_request(binding, day):
    """Request form 2. runReport does not repeat the property or the stream by itself, so the
    stream is asked for as a dimension and the row must name it. The property is bound by the
    request path and the receipt; no answer field proves it."""
    return _json({**json.loads(_request(binding,day)),"dimensions":[{"name":"streamId"}]})


def _fixed_post(host,path,body,headers,max_bytes,*,before_send=None):
    """TLS only, bounded response size and wall-clock response deadline.

    Connect uses the socket timeout; after TLS handshake a watchdog interrupts
    slow-drip headers/body across the fixed request deadline, including a
    connection that http.client detaches from the socket on Connection: close.
    """
    import os,socket
    from threading import Timer
    conn=http.client.HTTPSConnection(host,443,timeout=10,context=ssl.create_default_context())
    timer=None;watch_socket=None;reply=None
    try:
        conn.connect()
        sock=conn.sock
        if sock is None:_reject()
        # Duplicate only the underlying TCP descriptor for shutdown. The
        # original SSL socket may be logically closed by http.client while
        # a response file still holds the descriptor. Never read/write via
        # this duplicate; it only interrupts the same TCP stream.
        watch_socket=socket.socket(fileno=os.dup(sock.fileno()))
        deadline=time.monotonic()+10
        def interrupt():
            try:watch_socket.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        timer=Timer(10,interrupt);timer.daemon=True;timer.start()
        if before_send is not None:
            if not callable(before_send) or before_send() is not True or time.monotonic()>=deadline:_reject()
        conn.request("POST",path,body,{**headers,"Accept":"application/json","Accept-Encoding":"identity"})
        reply=conn.getresponse()
        if reply.status!=200:_reject()
        declared=json_body_length(reply,max_bytes)
        raw=reply.read(max_bytes+1)
        if time.monotonic()>=deadline:_reject()
        return verified_body(raw,declared,max_bytes)
    finally:
        if timer is not None:timer.cancel()
        if watch_socket is not None:watch_socket.close()
        try:
            if reply is not None:reply.close()
        finally:conn.close()


def _https(path, body, token, *, before_send=None):
    # Fixed host, TLS validation, no redirect handling, no proxies or retries.
    headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"}
    if before_send is None:return _fixed_post(HOST,path,body,headers,MAX_RESPONSE)
    return _fixed_post(HOST,path,body,headers,MAX_RESPONSE,before_send=before_send)


def _count(raw,b):
    # Reject absent/empty/sampled/thresholded/restricted/truncated data, not fake zero.
    body=_body(raw)
    if (body.get("kind")!="analyticsData#runReport" or
        set(body)-{"kind","dimensionHeaders","metricHeaders","rows","rowCount","metadata"} or
        body.get("dimensionHeaders")!=[{"name":"streamId"}] or body.get("metricHeaders")!=[{"name":"sessions","type":"TYPE_INTEGER"}] or
        type(body.get("rowCount")) is not int or body["rowCount"]!=1 or
        type(body.get("rows")) is not list or len(body["rows"])!=1):_reject()
    meta=body.get("metadata")
    if type(meta) is not dict or set(meta)-{"timeZone","currencyCode","subjectToThresholding","dataLossFromOtherRow","samplingMetadatas","schemaRestrictionResponse"}:_reject()
    if (meta.get("timeZone")!=b.time_zone or meta.get("currencyCode")!=b.currency or
        any(meta.get(k,False) is not False for k in ("subjectToThresholding","dataLossFromOtherRow")) or
        meta.get("samplingMetadatas",[])!=[] or
        meta.get("schemaRestrictionResponse",{}) not in ({},{"activeMetricRestrictions":[]})):_reject()
    row=body["rows"][0]
    if type(row) is not dict or set(row)-{"dimensionValues","metricValues"} or row.get("dimensionValues")!=[{"value":b.stream_id}]:_reject()
    values=row.get("metricValues")
    if type(values) is not list or len(values)!=1 or type(values[0]) is not dict or set(values[0])!={"value"}:_reject()
    value=values[0]["value"]
    if type(value) is not str or not re.fullmatch(r"(0|[1-9][0-9]{0,15})",value) or int(value)>2**53-1:_reject()
    return int(value)


class GA4ReportClient:
    def __init__(self, token_resolver, *, enabled=False, transport=None, clock=time.time):
        if not callable(token_resolver) or (transport is not None and not callable(transport)) or not callable(clock):_reject()
        self.enabled=enabled is True
        self._resolver=token_resolver
        self._transport=transport or _https
        self._clock=clock
        # An injected fixture transport can exercise parsing, but must never attest actual provenance.
        self.actual_transport=transport is None

    def read(self,binding,grant,*,source_authorizer=None):
        if not self.enabled or type(binding) is not Binding or type(binding.credential_ref) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,96}",binding.credential_ref) or type(binding.credential_generation) is not int or not 1<=binding.credential_generation<=2**53-1:_reject()
        b=binding.inventory
        now=int(self._clock())
        if (not _binding_ok(b,b.tenant,GOOGLE,b.account,grant) or
            (grant.tenant,grant.subject,grant.source,grant.account)!=(b.tenant,binding.subject,GOOGLE,b.account) or
            grant.active is not True or grant.membership_active is not True or grant.scopes!=frozenset({"property:read:sessions"}) or
            not now<grant.expires_at):_reject()
        # A real fixed-HTTPS request requires fresh DB authority, including
        # after the TLS handshake. An injected transport remains test-only.
        if (source_authorizer is not None and not callable(source_authorizer)) or (self.actual_transport and source_authorizer is None):_reject()
        def authorized(expiry):
            instant=int(self._clock())
            if instant<now or instant+15>=expiry:return False
            try:
                if source_authorizer is not None and source_authorizer() is not True:return False
            except Exception:return False
            checked=int(self._clock())
            return instant<=checked and checked+15<expiry
        if source_authorizer is not None and not authorized(grant.expires_at):_reject()
        if type(self._resolver) is GoogleServiceAccountTokens and source_authorizer is not None:
            token=self._resolver(binding.credential_ref,before_send=lambda:authorized(grant.expires_at))
        else:
            token=self._resolver(binding.credential_ref)
        if (type(token) is not ScopedToken or token.scope!=SCOPE or token.credential_ref!=binding.credential_ref or
            type(token.expires_at) is not int or token.expires_at<=now+15 or type(token.value) is not str or
            not re.fullmatch(r"[A-Za-z0-9._~+/=-]{20,4096}",token.value)):_reject()
        day=(datetime.fromtimestamp(now,ZoneInfo(b.time_zone)).date()-timedelta(days=1)).isoformat()
        path="/v1beta/properties/"+b.property_id+":runReport"
        body=_stream_request(binding,day)
        expiry=min(grant.expires_at,token.expires_at)
        if source_authorizer is not None and not authorized(expiry):_reject()
        if self.actual_transport:
            raw=self._transport(path,body,token.value,before_send=lambda:authorized(expiry))
        else:
            raw=self._transport(path,body,token.value)
        count=_count(raw,b)
        if source_authorizer is not None and not authorized(expiry):_reject()
        end=int(self._clock())
        if end<now or end>=expiry:_reject()
        return Observation(b.fingerprint,grant.generation,sha256(body).digest(),sha256(raw).digest(),day,end,count,binding.credential_sha256,binding.credential_generation)


def _proof_ok(proof,binding,grant,as_of=None):
    """The stream check made for exactly this binding, grant and credential, by the fixed transport, at most two minutes before the report."""
    from internal.connectors.ga4_admin_stream import StreamSetupProof
    return (type(proof) is StreamSetupProof and proof.fixed_transport is True
        and (proof.binding_sha256,proof.grant_generation,proof.credential_sha256,proof.credential_generation)
            ==(binding.inventory.fingerprint,grant.generation,binding.credential_sha256,binding.credential_generation)
        and all(type(x) is bytes and len(x)==32 for x in (proof.request_sha256,proof.response_sha256))
        and type(proof.observed_at) is int and (as_of is None or as_of-120<=proof.observed_at<=as_of))


class GA4LiveBroker:
    """Reuse current DB grant + final authorization + committed audit gates.

    Receipt writer must commit exact aggregate provenance before disclosure. Only
    real fixed-HTTPS transport is admitted by this production composition.
    """
    def __init__(self, postgres, binding_repository, client, receipt_writer, *, source_authorizer, setup_verifier, clock=time.time):
        from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier  # that module needs Binding from here
        if not callable(binding_repository) or type(client) is not GA4ReportClient or not callable(receipt_writer) or not callable(source_authorizer) or type(setup_verifier) is not GA4AdminStreamVerifier:_reject()
        self._setup=setup_verifier;self._db=postgres;self._binding=binding_repository;self._client=client;self._receipt=receipt_writer;self._authorize_source=source_authorizer;self._clock=clock

    def handle(self, context, request):
        # The stream check and the report are one unit: without the first there is no second.
        if not self._client.enabled or not self._client.actual_transport or not self._setup.enabled or not self._setup.actual_transport:
            return Result(Decision.UNAVAILABLE)
        scopes=[]; observations=[]; proofs=[]
        def grant_repo(tenant,subject,source,account):
            if source!=GOOGLE:return None
            binding=self._binding(tenant,subject,account)
            grant=self._db._grant(context,tenant,subject,source,account)
            if (type(binding) is not Binding or binding.subject!=subject or
                not _binding_ok(binding.inventory,tenant,source,account,grant)):
                return None
            if scopes and scopes[0]!=(binding,grant):return None
            if not scopes:scopes.append((binding,grant))
            return grant
        def read(tenant,account,metric):
            if not scopes:return None
            binding,grant=scopes[0]
            if self._authorize_source(context,binding,grant) is not True:return None
            # Google names exactly this app stream now, under the same binding, grant and credential; else no report is asked for.
            proof=self._setup.verify(context,binding,grant)
            if not _proof_ok(proof,binding,grant):return None
            # The right may have ended while Google answered.
            if self._authorize_source(context,binding,grant) is not True:return None
            def report_authorized():
                return (grant_repo(tenant,context.subject,GOOGLE,account)==grant
                        and self._authorize_source(context,binding,grant) is True)
            observation=self._client.read(binding,grant,source_authorizer=report_authorized)
            # Confirm current server inventory/grant again before persisting.
            if grant_repo(tenant,context.subject,GOOGLE,account)!=grant:return None
            observations.append(observation);proofs.append(proof)
            return Aggregate(tenant,account,GOOGLE,metric,observation.day,observation.as_of,observation.sessions)
        broker=ReadBroker(grant_repo,[ReviewedAdapter(GOOGLE,read)],clock=self._clock,audit=lambda d:self._db._audit(context,d))
        result=broker.handle(context,request)
        if result.decision is Decision.OK:
            if len(scopes)!=1 or len(observations)!=1 or len(proofs)!=1:return Result(Decision.UNAVAILABLE)
            binding,grant=scopes[0];observation=observations[0];proof=proofs[0]
            try:
                if not _proof_ok(proof,binding,grant,observation.as_of):return Result(Decision.UNAVAILABLE)
                receipt=self._receipt(context,binding,grant,observation,proof)
                if type(receipt) is not bytes or len(receipt)!=32:return Result(Decision.UNAVAILABLE)
                if grant_repo(context.tenant,context.subject,GOOGLE,binding.inventory.account)!=grant:return Result(Decision.UNAVAILABLE)
            except Exception:return Result(Decision.UNAVAILABLE)
            return Result(Decision.OK,{**result.data,"provider":"GA4 Data API","quality":"observed_not_final","receiptSha":receipt.hex()})
        return result

class PostgresObservationWriter:
    """Separate least-role DB writer; append-only aggregate evidence.

    Requires the reviewed additive GA4 migration (none of its permissions are
    granted to connector_reader/connector_seed or general runtime).
    """
    def __init__(self, factory, *, expected_database):
        if not callable(factory) or type(expected_database) is not str or not expected_database:_reject()
        self._factory=factory;self._database=expected_database

    def authorize(self, context,binding,grant):
        from contextlib import closing
        try:
            b=binding.inventory
            if type(context) is not Context or context.mfa is not True or (context.tenant,context.subject)!=(b.tenant,binding.subject):return False
            with closing(self._factory()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":return False
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    role=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                    nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.connector_subject',true),''),
                    NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                    NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                    FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if role!=(self._database,"ga4_observation_writer","ga4_observation_writer",True,None,None,True,True):return False
                    db.execute("SELECT set_config('smarton.tenant',%s,true)",(context.tenant,))
                    db.execute("SELECT set_config('smarton.connector_subject',%s,true)",(context.subject,))
                    answer=db.execute("SELECT snapshot_v1.ga4_source_allowed(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                      (context.tenant,context.subject,b.account,grant.generation,b.generation,b.fingerprint,b.property_id,b.stream_id,b.platform,b.time_zone)).fetchone()
                    # Before any credential is used: this reference, in this generation, is approved for this stream.
                    if answer==(True,) and binding.credential_generation is not None:
                        answer=db.execute("SELECT snapshot_v1.ga4_credential_allowed(%s,%s,%s,%s,%s,%s,%s,%s)",
                          (context.tenant,context.subject,b.account,grant.generation,b.generation,b.fingerprint,binding.credential_sha256,binding.credential_generation)).fetchone()
            return answer==(True,)
        except Exception:return False

    def __call__(self, context,binding,grant,observation,proof=None):
        from contextlib import closing
        try:
            b=binding.inventory
            if type(context) is not Context or context.mfa is not True or (context.tenant,context.subject)!=(b.tenant,binding.subject) or observation.binding_sha256!=b.fingerprint or observation.grant_generation!=grant.generation:return False
            cred=observation.credential_sha256
            if cred is not None and (cred,observation.credential_generation)!=(binding.credential_sha256,binding.credential_generation):return False
            # Each request form has its own function. After the upgrade the old one is closed; there is no fallback.
            name,extra=("ga4_append",()) if cred is None else ("ga4_append_stream",(cred,observation.credential_generation))
            if proof is not None:
                if cred is None or not _proof_ok(proof,binding,grant,observation.as_of):return False
                name,extra="ga4_append_proven",(*extra,proof.request_sha256,proof.response_sha256,proof.observed_at)
            with closing(self._factory()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":return False
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                    nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.connector_subject',true),''),
                    NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                    NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                    FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if row!=(self._database,"ga4_observation_writer","ga4_observation_writer",True,None,None,True,True):raise ValueError()
                    db.execute("SELECT set_config('smarton.tenant',%s,true)",(context.tenant,))
                    db.execute("SELECT set_config('smarton.connector_subject',%s,true)",(context.subject,))
                    saved=db.execute("SELECT snapshot_v1."+name+"(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::date,%s,%s"+",%s"*len(extra)+")",
                      (context.tenant,context.subject,b.account,grant.generation,b.generation,observation.binding_sha256,
                       b.property_id,b.stream_id,b.platform,observation.request_sha256,observation.response_sha256,
                       observation.day,observation.as_of,observation.sessions,*extra)).fetchone()
                    if saved is None or type(saved[0]) is not bytes or len(saved[0])!=32:raise ValueError()
            return saved[0]
        except Exception:return False


class GoogleServiceAccountTokens:
    """Fixed OAuth token exchange; secret document supplied by trusted resolver.

    Expects a service-account JSON object from a protected mount, not Git,
    customer input or model. Private key remains process memory only.
    """
    def __init__(self, secret_resolver, *, clock=time.time):
        if not callable(secret_resolver):_reject()
        self._secret=secret_resolver;self._clock=clock

    def __call__(self, reference, *, before_send=None):
        import jwt
        from urllib.parse import urlencode
        if before_send is not None and (not callable(before_send) or before_send() is not True):_reject()
        secret=self._secret(reference)
        if (type(secret) is not dict or secret.get("type")!="service_account" or
            secret.get("token_uri")!="https://oauth2.googleapis.com/token" or
            type(secret.get("client_email")) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+\.gserviceaccount\.com",secret["client_email"]) or
            type(secret.get("private_key")) is not str or not secret["private_key"].startswith("-----BEGIN PRIVATE KEY-----")):_reject()
        now=int(self._clock())
        assertion=jwt.encode({"iss":secret["client_email"],"scope":SCOPE,
            "aud":"https://oauth2.googleapis.com/token","iat":now,"exp":now+300},secret["private_key"],algorithm="RS256")
        body=urlencode({"grant_type":"urn:ietf:params:oauth:grant-type:jwt-bearer","assertion":assertion}).encode("ascii")
        if before_send is not None and before_send() is not True:_reject()
        if before_send is None:
            raw=_fixed_post("oauth2.googleapis.com","/token",body,{"Content-Type":"application/x-www-form-urlencoded"},8192)
        else:
            raw=_fixed_post("oauth2.googleapis.com","/token",body,{"Content-Type":"application/x-www-form-urlencoded"},8192,before_send=before_send)
        token=_body(raw)
        if (token.get("token_type")!="Bearer" or type(token.get("expires_in")) is not int or
            not 30<=token["expires_in"]<=3600 or token.get("scope",SCOPE)!=SCOPE or
            type(token.get("access_token")) is not str):_reject()
        return ScopedToken(token["access_token"],SCOPE,now+token["expires_in"],reference)

class ExactBindingRepository:
    """Immutable server-private inventory. Never select a property from user input."""
    def __init__(self, rows):
        if type(rows) is not tuple or len(rows)>32:_reject()
        self._rows={}
        for row in rows:
            if type(row) is not Binding:_reject()
            b=row.inventory
            key=(b.tenant,row.subject,b.account)
            if key in self._rows:_reject()
            self._rows[key]=row
    def __call__(self,tenant,subject,account):
        return self._rows.get((tenant,subject,account))


def create_ga4_live_broker(postgres, observation_factory, *, expected_database, bindings,
                           secret_resolver, enabled=False, clock=time.time):
    """Composition root called only from trusted startup after migrations/approval."""
    from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier
    repository=ExactBindingRepository(bindings)
    if enabled is True and not bindings:_reject()
    tokens=GoogleServiceAccountTokens(secret_resolver,clock=clock)
    client=GA4ReportClient(tokens,enabled=enabled,clock=clock)
    receipt=PostgresObservationWriter(observation_factory,expected_database=expected_database)
    return GA4LiveBroker(postgres,repository,client,receipt,source_authorizer=receipt.authorize,
        setup_verifier=GA4AdminStreamVerifier(tokens,receipt.authorize,enabled=enabled,clock=clock),clock=clock)


def load_live_ga4_factory(environ, parse_conninfo, connect, *, expected_database, existing_connections=None, read_secret=None):
    """Production startup wiring, fixed mounts, no user-controlled paths.

    Called by trusted launch only. Disabled returns None without reading any
    mounted credential. The service account is read lazily only after grant.
    """
    from pathlib import Path
    def limited_read(path):
        with Path(path).open("rb") as f:data=f.read(16385)
        if len(data)>16384:_reject()
        return data.decode("utf-8")
    reader=read_secret or limited_read
    def bounded(path,limit):
        raw=reader(path)
        if type(raw) is not str or not 1<=len(raw.encode("utf-8"))<=limit:_reject()
        return raw
    def strict_json(raw):
        def unique(pairs):
            obj=dict(pairs)
            if len(obj)!=len(pairs):_reject()
            return obj
        return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _: _reject())
    if environ.get("SMARTON_GA4_ENABLE","0")=="0":return None
    if environ.get("SMARTON_GA4_ENABLE")!="1":_reject()
    try:
        cfg=strict_json(bounded("/run/secrets/smarton-ga4-binding.json",16384))
        if type(cfg) is not dict or set(cfg)!={"subject","inventory","credentialRef","credentialGeneration"} or type(cfg["credentialGeneration"]) is not int or cfg["credentialGeneration"]<1 or cfg["credentialRef"]!="ga4-mvp-viewer":_reject()
        if type(cfg["inventory"]) is not dict or set(cfg["inventory"])!=set(MarketingBinding.__dataclass_fields__):_reject()
        inventory=MarketingBinding(**cfg["inventory"])
        binding=Binding(inventory,cfg["subject"],cfg["credentialRef"],cfg["credentialGeneration"])
        if inventory.source!=GOOGLE or type(binding.subject) is not str or not binding.subject:_reject()
        dsn=parse_conninfo(bounded("/run/secrets/smarton-ga4-observation-dsn",4096))
        expected={"host","port","dbname","user","password","sslmode","sslrootcert","connect_timeout"}
        if (type(dsn) is not dict or set(dsn)-expected or dsn.get("dbname")!=expected_database or
            dsn.get("user")!="ga4_observation_writer" or dsn.get("sslmode")!="verify-full" or
            dsn.get("sslrootcert") not in ("/run/secrets/smarton-db-ca.pem","/etc/ssl/certs/ca-certificates.crt") or
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,253}",dsn.get("host","")) or
            not dsn.get("password") or dsn.get("connect_timeout","5") not in ("2","3","4","5") or
            not str(dsn.get("port","5432")).isdigit() or not 1<=int(dsn.get("port","5432"))<=65535):_reject()
        if existing_connections is None or not existing_connections:_reject()
        endpoints={(v.get("host"),v.get("port","5432")) for v in existing_connections.values()}
        passwords={v.get("password") for v in existing_connections.values()}
        if endpoints!={(dsn["host"],dsn.get("port","5432"))} or dsn["password"] in passwords:_reject()
        if type(dsn["password"]) is not str or not 1<=len(dsn["password"])<=1024 or "\0" in dsn["password"] or ".." in dsn["host"]:_reject()
        def credential(ref):
            if ref!="ga4-mvp-viewer":_reject()
            return strict_json(bounded("/run/secrets/smarton-ga4-service-account.json",16384))
        def connection():return connect(**dsn,autocommit=False,application_name="smarton-ga4-observation")
        return lambda postgres:create_ga4_live_broker(postgres,connection,expected_database=expected_database,
            bindings=(binding,),secret_resolver=credential,enabled=True)
    except Exception:_reject()


class GA4StrategyReader:
    """Read exact safe committed GA4 receipt only for an active A13 job lease."""
    def __init__(self, factory, *, expected_database):
        if not callable(factory) or type(expected_database) is not str or not expected_database:_reject()
        self._factory=factory;self._database=expected_database

    def read(self,tenant,subject,job_id,worker,generation,account,receipt_sha):
        from contextlib import closing
        from datetime import date, timezone
        try:
            if any(type(v) is not str or not 0<len(v)<=96 for v in (tenant,subject,job_id,worker,account)) or type(generation) is not int or generation not in (1,2) or type(receipt_sha) is not str or not re.fullmatch(r"[a-f0-9]{64}",receipt_sha):return None
            with closing(self._factory()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":return None
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    role=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                    nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.connector_subject',true),''),
                    nullif(current_setting('smarton.ga4_worker',true),''),
                    NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                    NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                    FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if role!=(self._database,"ga4_strategy_reader","ga4_strategy_reader",True,None,None,None,True,True):return None
                    for key,value in (("smarton.tenant",tenant),("smarton.connector_subject",subject),("smarton.ga4_worker",worker)):
                        db.execute("SELECT set_config(%s,%s,true)",(key,value))
                    row=db.execute("SELECT * FROM snapshot_v1.ga4_strategy_projection(%s,%s,%s,%s,%s,%s,%s)",
                        (tenant,subject,job_id,worker,generation,account,bytes.fromhex(receipt_sha))).fetchone()
                    if (row is None or type(row[0]) is not date or type(row[1]) is not int or type(row[2]) is not int
                      or not 0<=row[2]<=2**53-1 or row[3]!=bytes.fromhex(receipt_sha)):return None
                    result={"day":row[0].isoformat(),"asOf":datetime.fromtimestamp(row[1],timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),"sessions":row[2],"quality":"observed_not_final","provider":"GA4 Data API","receiptSha":receipt_sha}
            return result
        except Exception:return None

