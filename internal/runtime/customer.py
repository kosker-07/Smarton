"""Trusted WSGI composition for the customer shell and existing restricted APIs.

No process starts, credentials are read, or external identity is assumed here.
The deployment composition must supply dedicated exclusive PostgreSQL factories
and actual trusted identity-provider readiness; no public login route exists.
"""
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit
from http import HTTPStatus
import secrets

from internal.auth.postgres import PostgresSnapshotReader
from internal.auth.session import PostgresSessionAuthority, VerifiedIdentity, SessionUnavailable
from internal.contracts.http_boundary import HttpBoundary, _path, _decode_body, _SPOOF, BadInput
from internal.contracts.service import Service
from internal.queue.postgres import PostgresQueue
from internal.connectors.postgres import PostgresReadBroker
from internal.connectors.ga4_live import GA4LiveBroker
from internal.connectors.read_broker import Result,Decision
from internal.contracts.service import Context
from internal.auth.oidc_identity import OIDCIdentityVerifier
from internal.budget.http_adapter import BudgetHttpAdapter
from internal.vault.customer_keys import VaultAdminRepository

_ASSET_ROOT=Path(__file__).resolve().parents[2]/"web"/"customer"
_ASSETS={
    "/customer/":("index.html","text/html; charset=utf-8"),
    "/customer/index.html":("index.html","text/html; charset=utf-8"),
    "/customer/panel.css":("panel.css","text/css; charset=utf-8"),
    "/customer/main.mjs":("main.mjs","text/javascript; charset=utf-8"),
    "/customer/api.mjs":("api.mjs","text/javascript; charset=utf-8"),
    "/customer/gm-readiness.mjs":("gm-readiness.mjs","text/javascript; charset=utf-8"),
    "/customer/gm-customer-draft.mjs":("gm-customer-draft.mjs","text/javascript; charset=utf-8"),
    "/customer/gm-final-status.mjs":("gm-final-status.mjs","text/javascript; charset=utf-8"),
    "/customer/a13.mjs":("a13.mjs","text/javascript; charset=utf-8"),
    "/customer/strategy.mjs":("strategy.mjs","text/javascript; charset=utf-8"),
    "/customer/ga4.mjs":("ga4.mjs","text/javascript; charset=utf-8"),
    "/customer/ga4-extended.mjs":("ga4-extended.mjs","text/javascript; charset=utf-8"),
    "/customer/profile.mjs":("profile.mjs","text/javascript; charset=utf-8"),
    "/customer/panel.mjs":("panel.mjs","text/javascript; charset=utf-8"),
    "/customer/locale.mjs":("locale.mjs","text/javascript; charset=utf-8"),
}
_CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"
_SECURITY=(("Content-Security-Policy",_CSP),("Referrer-Policy","no-referrer"),
          ("X-Frame-Options","DENY"),("Permissions-Policy","camera=(), microphone=(), geolocation=()"))
_SIGNATURES=(("session_resolver","snapshot_v1.resolve_customer_session(bytea)"),
             ("session_issuer","snapshot_v1.issue_customer_session(bytea,text,text,boolean,integer)"),
             ("session_revoker","snapshot_v1.revoke_customer_session(bytea,text,text)"),
             ("session_revoker","snapshot_v1.revoke_customer_session_by_digest(bytea)"))
_SESSION_ROLES=("session_resolver","session_issuer","session_revoker")


@dataclass(frozen=True,slots=True,repr=False)
class ConnectionFactories:
    snapshot_reader: Callable
    queue_runtime: Callable
    queue_reviewer: Callable
    session_resolver: Callable
    session_issuer: Callable
    session_revoker: Callable
    connector_reader: Callable
    connector_audit: Callable


def _guard(factory,role,database):
    """Verify connection identity without returning a connection on ambiguity."""
    def connect():
        conn=None
        try:
            conn=factory()
            if conn.autocommit is not False or conn.info.transaction_status.name!="IDLE":
                raise ValueError("connection")
            with conn.transaction():
                conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY")
                conn.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                conn.execute("SET LOCAL statement_timeout='5s'")
                row=conn.execute("""SELECT current_database(),current_user,session_user,
                    pg_my_temp_schema()=0,nullif(current_setting('smarton.tenant',true),''),
                    nullif(current_setting('smarton.session_digest',true),''),
                    nullif(current_setting('smarton.connector_subject',true),''),
                    NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                    AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                    NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                    FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                if row!=(database,role,role,True,None,None,None,True,True):raise ValueError("connection")
            return conn
        except Exception:
            if conn is not None:
                try:conn.close()
                except Exception:pass
            raise SessionUnavailable("runtime connection unavailable") from None
    return connect


def _sessions_ready(factories):
    """Check all session identities and exact permitted function, no user data."""
    for role in _SESSION_ROLES:
        with closing(factories[role]()) as conn:
            with conn.transaction():
                conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY")
                conn.execute("SET LOCAL statement_timeout='5s'")
                conn.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                row=conn.execute("""SELECT
                    has_schema_privilege(current_user,'snapshot_v1','USAGE'),
                    NOT has_schema_privilege(current_user,'snapshot_v1','CREATE'),
                    c.relrowsecurity AND c.relforcerowsecurity
                    FROM pg_catalog.pg_class c WHERE c.oid=to_regclass('snapshot_v1.customer_session')""").fetchone()
                if row!=(True,)*3:return False
                # Session logins are execute-only across the entire canonical
                # schema, including grants, membership, queue and migration ledger.
                row=conn.execute("""SELECT NOT EXISTS(
                    SELECT 1 FROM pg_catalog.pg_class c
                    JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                    WHERE n.nspname='snapshot_v1' AND c.relkind IN ('r','p','v','m','f')
                    AND (has_any_column_privilege(current_user,c.oid,'SELECT')
                      OR has_any_column_privilege(current_user,c.oid,'INSERT')
                      OR has_any_column_privilege(current_user,c.oid,'UPDATE')
                      OR has_any_column_privilege(current_user,c.oid,'REFERENCES')
                      OR has_table_privilege(current_user,c.oid,'DELETE')
                      OR has_table_privilege(current_user,c.oid,'TRUNCATE')
                      OR has_table_privilege(current_user,c.oid,'TRIGGER')))""").fetchone()
                if row!=(True,):return False
                # An unexpected new executable routine would also expand scope.
                row=conn.execute("""SELECT NOT EXISTS(
                    SELECT 1 FROM pg_catalog.pg_proc p
                    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                    WHERE n.nspname='snapshot_v1' AND p.oid NOT IN (
                        SELECT to_regprocedure(s)::oid FROM unnest(%s::text[]) AS s)
                    AND has_function_privilege(current_user,p.oid,'EXECUTE'))""",
                    ([signature for allowed,signature in _SIGNATURES if role==allowed],)).fetchone()
                if row!=(True,):return False
                for allowed,signature in _SIGNATURES:
                    row=conn.execute("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),
                        p.prosecdef,pg_get_userbyid(p.proowner),
                        p.prokind='f' AND p.provolatile='v' AND cardinality(p.proconfig)=1
                        AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                        FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure(%s)""",(signature,)).fetchone()
                    if row!=(role==allowed,True,"snapshot_owner",True):return False
    return True


from .profile_repository import ProfileRepository
from .ga4_customer_repository import CustomerGA4Repository
from .ga4_extended_customer_repository import CustomerGA4ExtendedRepository
from .a13_customer_repository import CustomerA13ProjectionReader
from .gm_readiness_repository import GMReadinessRepository
from .gm_final_status_repository import GMFinalStatusRepository
from .gm_customer_draft_repository import GMCustomerDraftRepository
from .customer_strategy_request import CustomerStrategyRequest
from .play_country_status_repository import PlayCountryStatusRepository
from .apple_customer_repository import CustomerAppleRepository


class CustomerRuntime:
    """WSGI callable; session management methods are trusted server-only APIs."""
    def __init__(self, factories, *, expected_database, allowed_origin, identity_provider_ready=None,
                 snapshot_clock=None, oidc_verifier=None,budget_adapter=None,ga4_broker_factory=None,vault_admin=None,profile_repository=None,ga4_customer_repository=None,a13_customer_repository=None,gm_readiness_repository=None,ga4_extended_repository=None,gm_final_status_repository=None,play_country_status_repository=None,apple_customer_repository=None,gm_customer_draft_repository=None,strategy_request=None,budget_reader=None):
        if budget_reader is not None:
            from .customer_budget_reader import CustomerBudgetReader
            if type(budget_reader) is not CustomerBudgetReader:raise ValueError("budget reader configuration")
        if (type(factories) is not ConnectionFactories or not all(callable(getattr(factories,name))
                for name in ConnectionFactories.__dataclass_fields__) or type(expected_database) is not str
                or not 1<=len(expected_database)<=63 or "\x00" in expected_database
                or (identity_provider_ready is not None and not callable(identity_provider_ready))
                or (oidc_verifier is not None and type(oidc_verifier) is not OIDCIdentityVerifier)
                or (budget_adapter is not None and type(budget_adapter) is not BudgetHttpAdapter)
                or (ga4_broker_factory is not None and not callable(ga4_broker_factory))
                or (vault_admin is not None and type(vault_admin) is not VaultAdminRepository)
                or (profile_repository is not None and type(profile_repository) is not ProfileRepository)
                or (ga4_customer_repository is not None and type(ga4_customer_repository) is not CustomerGA4Repository)
                or (a13_customer_repository is not None and type(a13_customer_repository) is not CustomerA13ProjectionReader)
                or (gm_readiness_repository is not None and type(gm_readiness_repository) is not GMReadinessRepository)
                or (gm_final_status_repository is not None and type(gm_final_status_repository) is not GMFinalStatusRepository)
                or (gm_customer_draft_repository is not None and type(gm_customer_draft_repository) is not GMCustomerDraftRepository)
                or (strategy_request is not None and type(strategy_request) is not CustomerStrategyRequest)
                or (apple_customer_repository is not None and type(apple_customer_repository) is not CustomerAppleRepository)
                or (play_country_status_repository is not None and type(play_country_status_repository) is not PlayCountryStatusRepository)
                or (ga4_extended_repository is not None and type(ga4_extended_repository) is not CustomerGA4ExtendedRepository)):
            raise ValueError("runtime configuration")
        origin=urlsplit(allowed_origin)
        if origin.scheme!="https" or not origin.hostname or origin.path or origin.query or origin.fragment or origin.username or origin.password:
            raise ValueError("runtime origin")
        self._origin=allowed_origin
        self._idp_ready=identity_provider_ready
        self._oidc=oidc_verifier
        self._profile=profile_repository
        self._ga4_customer=ga4_customer_repository
        self._a13_customer=a13_customer_repository
        self._gm_readiness=gm_readiness_repository
        self._gm_final_status=gm_final_status_repository
        self._gm_customer_draft=gm_customer_draft_repository
        self._strategy_request=strategy_request
        self._budget_reader=budget_reader
        self._play_country_status=play_country_status_repository
        self._apple_customer=apple_customer_repository
        self._ga4_extended=ga4_extended_repository
        guarded={name:_guard(getattr(factories,name),name,expected_database) for name in ConnectionFactories.__dataclass_fields__}
        self._authority=PostgresSessionAuthority(guarded["session_resolver"],guarded["session_issuer"],
                                                guarded["session_revoker"],expected_database=expected_database)
        reader_options={} if snapshot_clock is None else {"clock":snapshot_clock}
        reader=PostgresSnapshotReader(guarded["snapshot_reader"],**reader_options)
        queue=PostgresQueue(guarded["queue_runtime"],guarded["queue_reviewer"])
        self._broker=PostgresReadBroker(guarded["connector_reader"],guarded["connector_audit"],
                                       expected_database=expected_database)
        self._ga4_live=ga4_broker_factory(self._broker) if ga4_broker_factory is not None else None
        if self._ga4_live is not None and type(self._ga4_live) is not GA4LiveBroker:raise ValueError("runtime configuration")
        def all_ready():
            return (self._identity_ready() and _sessions_ready(guarded)
                    and self._authority.verify(secrets.token_urlsafe(32)) is None and queue.ready() and self._broker.ready()
                    and (self._profile is None or self._profile.ready())
                    and (self._ga4_customer is None or self._ga4_customer.ready())
                    and (self._a13_customer is None or self._a13_customer.ready())
                    and (self._gm_readiness is None or self._gm_readiness.ready())
                    and (self._gm_final_status is None or self._gm_final_status.ready())
                    and (self._gm_customer_draft is None or self._gm_customer_draft.ready())
                    and (self._strategy_request is None or self._strategy_request.ready())
                    and (self._budget_reader is None or self._budget_reader.ready())
                    and (self._play_country_status is None or self._play_country_status.ready())
                    and (self._apple_customer is None or self._apple_customer.ready())
                    and (self._ga4_extended is None or self._ga4_extended.ready()))
        self._boundary=HttpBoundary(Service.from_reader(reader,submit=queue.submit,queue_ready=all_ready,job_status=queue.status,
                                    budget_report=budget_adapter.read if budget_adapter is not None else None,
                                    vault_admin=vault_admin.handle if vault_admin is not None else None),
                                    self._authority.verify,allowed_origin)
        # Read exact, shipped assets at composition. No runtime path-to-file translation.
        self._assets={route:(media,(_ASSET_ROOT/name).read_bytes()) for route,(name,media) in _ASSETS.items()}

    def _identity_ready(self):
        try:return self._oidc is not None and self._idp_ready is not None and self._idp_ready() is True
        except Exception:return False

    def issue_verified_session(self,identity,ttl=900):
        """Legacy computed-identity route intentionally disabled at this boundary."""
        return None

    def issue_oidc_session(self,id_token,*,expected_nonce,ttl=900):
        """Trusted completed code/PKCE callback only; no public HTTP route."""
        if not self._identity_ready():return None
        if type(ttl) is not int or not 1<=ttl<=900:return None
        identity=self._oidc.verify(id_token,expected_nonce=expected_nonce)
        return self._authority.issue(identity,ttl) if type(identity) is VerifiedIdentity else None

    def read_verified_aggregate(self,token,request):
        """Internal broker call from a verified session only; no new web endpoint."""
        try:
            context=self._authority.verify(token)
            if type(request) is dict and request.get("source")=="ga4_firebase":
                if context is None or type(context) is not Context or context.mfa is not True:return Result(Decision.UNAUTHORIZED)
                if self._ga4_live is None:return Result(Decision.UNAVAILABLE)
                result=self._ga4_live.handle(context,request)
                if result.decision is Decision.OK and self._authority.verify(token)!=context:
                    return Result(Decision.UNAUTHORIZED)
                return result
            return self._broker.handle(context,request)
        except Exception:return Result(Decision.UNAVAILABLE)

    def revoke_verified_session(self,identity,token):
        """Allow trusted verified identity to revoke even during IdP outage."""
        return self._authority.revoke(identity,token)

    def __call__(self,environ,start_response):
        def secure_start(status,headers,exc_info=None):
            return start_response(status,[*headers,*_SECURITY],exc_info) if exc_info is not None else start_response(status,[*headers,*_SECURITY])
        try:
            path=_path(environ)
        except BadInput:
            return self._boundary(environ,secure_start)
        if path!="/customer" and path not in self._assets:
            return self._boundary(environ,secure_start)
        method=environ.get("REQUEST_METHOD")
        status=200;media="text/plain; charset=utf-8";payload=b"";extra=[]
        try:
            if method not in ("GET","HEAD"):status=405
            elif _decode_body(environ,method) is not None:status=400
            elif any(name in environ for name in _SPOOF):status=400
            elif environ.get("HTTP_ORIGIN") not in (None,self._origin):status=403
            elif path=="/customer":
                status=308;extra=[("Location","/customer/")]
            else:
                media,payload=self._assets[path]
        except BadInput:status=400
        secure_start(f"{status} {HTTPStatus(status).phrase}",[("Content-Type",media),("Cache-Control","no-store"),
                     ("X-Content-Type-Options","nosniff"),("Content-Length",str(len(payload))),*extra])
        return [b"" if method=="HEAD" else payload]

