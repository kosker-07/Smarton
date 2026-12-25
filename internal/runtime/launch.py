"""Fail-closed process configuration for the actual customer WSGI runtime.

No provider callback is registered here. A valid database config is not a
working customer login. /ready remains false until a later genuine trusted
identity composition is integrated. Importing this module makes no connection.
"""
from dataclasses import dataclass
from types import MappingProxyType
from urllib.parse import urlsplit
import os
import re

from .customer import ConnectionFactories, CustomerRuntime, _SECURITY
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
from .public_oidc import GenerationOIDC,load_provider_files
from internal.auth.browser_generation import BrowserGenerations
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_identity import OIDCIdentityVerifier
from internal.contracts.http_boundary import _path, BadInput
from internal.connectors.ga4_live import load_live_ga4_factory
from internal.vault.customer_keys import load_delivery_configuration,load_master_key,VaultCipher,VaultAdminRepository

_ROLES = tuple(ConnectionFactories.__dataclass_fields__)
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", re.ASCII)
_DB = re.compile(r"[A-Za-z0-9_]{1,63}", re.ASCII)
_EXPECTED = {"host", "port", "dbname", "user", "password", "sslmode", "sslrootcert", "connect_timeout"}
_PREFIX = "SMARTON_DB_"


class LaunchConfigurationError(RuntimeError):
    """Never reveal connection strings or driver diagnostics."""


@dataclass(frozen=True, repr=False)
class RuntimeConfiguration:
    origin: str
    database: str
    connections: object
    identity_enabled: bool=False
    vault_configuration: object=None
    profile_enabled: bool=False
    ga4_customer_enabled: bool=False
    a13_customer_enabled: bool=False
    gm_readiness_enabled: bool=False
    ga4_extended_enabled: bool=False
    gm_final_status_enabled: bool=False
    play_country_status_enabled: bool=False
    apple_customer_enabled: bool=False
    gm_customer_draft_enabled: bool=False
    strategy_request_enabled: bool=False
    accepted_display_enabled: bool=False
    customer_budget_enabled: bool=False


def load_configuration(environ, parse_conninfo):
    try:
        if environ.get('SMARTON_PROFILE_OPERATOR_ENABLE','0')!='0' or any(k in environ for k in ('SMARTON_DB_PROFILE_WRITER','SMARTON_DB_PROFILE_APPROVER','SMARTON_DB_PROFILE_OWNER','SMARTON_DB_ADMIN')):
            raise ValueError('profile operator credential unavailable to customer')
        # libpq has numerous implicit PG* overrides. Refuse rather than use a
        # hidden second configuration source (including service files/options).
        if any(type(k) is str and k.startswith("PG") for k in environ):
            raise ValueError("configuration")
        origin = environ["SMARTON_ORIGIN"]
        dbname = environ["SMARTON_DATABASE"]
        if type(origin) is not str or type(dbname) is not str or not _DB.fullmatch(dbname):
            raise ValueError("configuration")
        parsed = urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname or not _HOST.fullmatch(parsed.hostname) or
            parsed.username or parsed.password or parsed.port not in (None, 443) or
            parsed.path or parsed.query or parsed.fragment or any(ord(c) < 33 for c in origin)):
            raise ValueError("configuration")
        enabled=environ.get("SMARTON_OIDC_ENABLE","0")
        if enabled not in ("0","1"):raise ValueError("configuration")
        vault_config=load_delivery_configuration(environ)
        if vault_config.customer_key_enabled and enabled!="1":raise ValueError("vault requires identity")
        roles=(*_ROLES,"oidc_challenge_runtime","browser_session_runtime") if enabled=="1" else _ROLES
        if vault_config.customer_key_enabled:roles=(*roles,"vault_writer")
        profile=environ.get("SMARTON_PROFILE_ENABLE","0")
        if profile not in ("0","1") or (profile=="1" and enabled!="1"):raise ValueError("profile configuration")
        if profile=="1":roles=(*roles,"profile_reader")
        elif _PREFIX+"PROFILE_READER" in environ:raise ValueError("unexpected profile connection")
        if any(_PREFIX+role in environ for role in ("PROFILE_OWNER","PROFILE_WRITER","PROFILE_APPROVER")):raise ValueError("unexpected profile credential")
        ga4_customer=environ.get("SMARTON_GA4_CUSTOMER_ENABLE","0")
        if environ.get('SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE','0')!='0' or ga4_customer not in ("0","1") or (ga4_customer=="1" and (enabled!="1" or profile!="1" or environ.get('SMARTON_GA4_CUSTOMER_READ_AUTHORIZED')!='1')) or (ga4_customer=="0" and environ.get('SMARTON_GA4_CUSTOMER_READ_AUTHORIZED','0')!='0'):raise ValueError("GA4 customer configuration")
        if ga4_customer=="1":roles=(*roles,"ga4_customer_reader")
        elif _PREFIX+"GA4_CUSTOMER_READER" in environ:raise ValueError("unexpected GA4 customer connection")
        a13_customer=environ.get("SMARTON_A13_CUSTOMER_ENABLE","0")
        if (a13_customer not in ("0","1") or
            (a13_customer=="1" and (enabled!="1" or ga4_customer!="1" or environ.get("SMARTON_A13_CUSTOMER_READ_AUTHORIZED")!="1")) or
            (a13_customer=="0" and environ.get("SMARTON_A13_CUSTOMER_READ_AUTHORIZED","0")!="0") or
            environ.get("SMARTON_A13_CUSTOMER_OPERATOR_ENABLE","0")!="0" or
            any(_PREFIX+role in environ for role in ("A13_PROJECTION_WRITER","A13_PROMOTION_WRITER","A13_OWNER"))):
            raise ValueError("A13 customer configuration")
        if a13_customer=="1":roles=(*roles,"a13_customer_reader")
        elif _PREFIX+"A13_CUSTOMER_READER" in environ:raise ValueError("unexpected A13 customer connection")
        gm_readiness=environ.get("SMARTON_GM_READINESS_ENABLE","0")
        if (gm_readiness not in ("0","1") or
            (gm_readiness=="1" and (enabled!="1" or a13_customer!="1" or environ.get("SMARTON_GM_READINESS_READ_AUTHORIZED")!="1")) or
            (gm_readiness=="0" and environ.get("SMARTON_GM_READINESS_READ_AUTHORIZED","0")!="0") or
            environ.get("SMARTON_GM_READINESS_OPERATOR_ENABLE","0")!="0" or
            any(_PREFIX+role in environ for role in ("GM_EVIDENCE_APPROVER","GM_READINESS_OWNER","GM_GENERATION_WRITER"))):
            raise ValueError("GM readiness configuration")
        if gm_readiness=="1":roles=(*roles,"gm_readiness_reader")
        elif _PREFIX+"GM_READINESS_READER" in environ:raise ValueError("unexpected GM readiness connection")
        ga4_extended=environ.get("SMARTON_GA4_EXTENDED_ENABLE","0")
        if (ga4_extended not in ("0","1") or
            (ga4_extended=="1" and (enabled!="1" or ga4_customer!="1" or environ.get("SMARTON_GA4_EXTENDED_READ_AUTHORIZED")!="1")) or
            (ga4_extended=="0" and environ.get("SMARTON_GA4_EXTENDED_READ_AUTHORIZED","0")!="0") or
            any(_PREFIX+role in environ for role in ("GA4_REPORT_APPROVER","GA4_REPORT_WRITER"))):raise ValueError("GA4 extended configuration")
        if ga4_extended=="1":roles=(*roles,"ga4_report_reader")
        elif _PREFIX+"GA4_REPORT_READER" in environ:raise ValueError("unexpected GA4 report connection")
        gm_final_status=environ.get("SMARTON_GM_FINAL_STATUS_ENABLE","0")
        if (gm_final_status not in ("0","1") or
            (gm_final_status=="1" and (enabled!="1" or gm_readiness!="1" or environ.get("SMARTON_GM_FINAL_STATUS_READ_AUTHORIZED")!="1")) or
            (gm_final_status=="0" and environ.get("SMARTON_GM_FINAL_STATUS_READ_AUTHORIZED","0")!="0") or
            any(_PREFIX+role in environ for role in ("GM_FINAL_REVIEW_WRITER","GM_HOLD_WRITER","GM_PROMOTION_WRITER"))):raise ValueError("GM final status configuration")
        gm_customer_draft=environ.get("SMARTON_GM_CUSTOMER_DRAFT_ENABLE","0")
        if (gm_customer_draft not in ("0","1") or
            (gm_customer_draft=="1" and (enabled!="1" or gm_final_status!="1" or environ.get("SMARTON_GM_CUSTOMER_DRAFT_READ_AUTHORIZED")!="1")) or
            (gm_customer_draft=="0" and environ.get("SMARTON_GM_CUSTOMER_DRAFT_READ_AUTHORIZED","0")!="0") or
            _PREFIX+"GM_CUSTOMER_DRAFT_WRITER" in environ):raise ValueError("GM draft read configuration")
        if gm_customer_draft=="1":roles=(*roles,"gm_customer_draft_reader")
        elif _PREFIX+"GM_CUSTOMER_DRAFT_READER" in environ:raise ValueError("unexpected GM draft connection")
        # Which of the two reader functions this database gives; the program is not ready with the wrong one.
        accepted_display=environ.get("SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1","0")
        if accepted_display not in ("0","1") or (accepted_display=="1" and gm_customer_draft!="1"):raise ValueError("accepted display configuration")
        # Asking for a draft needs its own two switches and the reader that will show the result.
        strategy_request=environ.get("SMARTON_CUSTOMER_STRATEGY_REQUEST_ENABLE","0")
        if (strategy_request not in ("0","1") or environ.get("SMARTON_CUSTOMER_STRATEGY_REQUEST_AUTHORIZED","0")!=strategy_request or
            # A new request must not take the earlier approved draft away, so it needs the reader with the display approval.
            (strategy_request=="1" and accepted_display!="1")):raise ValueError("strategy request configuration")
        if strategy_request=="1":roles=(*roles,"customer_strategy_requester")
        elif _PREFIX+"CUSTOMER_STRATEGY_REQUESTER" in environ:raise ValueError("unexpected strategy request connection")
        if gm_final_status=="1":roles=(*roles,"gm_final_status_reader")
        elif _PREFIX+"GM_FINAL_STATUS_READER" in environ:raise ValueError("unexpected GM final status connection")
        play_status=environ.get("SMARTON_PLAY_COUNTRY_STATUS_ENABLE","0")
        if (play_status not in ("0","1") or
            (play_status=="1" and (enabled!="1" or environ.get("SMARTON_PLAY_COUNTRY_STATUS_READ_AUTHORIZED")!="1")) or
            (play_status=="0" and environ.get("SMARTON_PLAY_COUNTRY_STATUS_READ_AUTHORIZED","0")!="0") or
            any(_PREFIX+role in environ for role in ("PLAY_COUNTRY_APPROVER","PLAY_COUNTRY_WRITER"))):raise ValueError("Play country status configuration")
        if play_status=="1":roles=(*roles,"play_country_status_reader")
        elif _PREFIX+"PLAY_COUNTRY_STATUS_READER" in environ:raise ValueError("unexpected Play status connection")
        apple_customer=environ.get("SMARTON_APPLE_CUSTOMER_ENABLE","0")
        if (apple_customer not in ("0","1") or
            (apple_customer=="1" and (enabled!="1" or environ.get("SMARTON_APPLE_CUSTOMER_READ_AUTHORIZED")!="1")) or
            (apple_customer=="0" and environ.get("SMARTON_APPLE_CUSTOMER_READ_AUTHORIZED","0")!="0") or
            any(_PREFIX+role in environ for role in ("APPLE_BINDING_APPROVER","APPLE_OBSERVATION_WRITER"))):raise ValueError("Apple customer configuration")
        if apple_customer=="1":roles=(*roles,"apple_customer_reader")
        elif _PREFIX+"APPLE_CUSTOMER_READER" in environ:raise ValueError("unexpected Apple customer connection")
        budget_read=environ.get("SMARTON_CUSTOMER_BUDGET_READ_ENABLE","0")
        if (budget_read not in ("0","1") or environ.get("SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED","0")!=budget_read
            or (budget_read=="1" and enabled!="1")):raise ValueError("customer budget read configuration")
        if budget_read=="1":roles=(*roles,"customer_budget_reader")
        elif _PREFIX+"CUSTOMER_BUDGET_READER" in environ:raise ValueError("unexpected budget reader")
        configs = {}
        for role in roles:
            dsn = environ[_PREFIX + role.upper()]
            if type(dsn) is not str or not 1 <= len(dsn) <= 4096:
                raise ValueError("configuration")
            values = parse_conninfo(dsn)
            if type(values) is not dict or set(values) - _EXPECTED:
                raise ValueError("configuration")
            host, password = values.get("host"), values.get("password")
            port, timeout = values.get("port", "5432"), values.get("connect_timeout", "5")
            if (type(host) is not str or not _HOST.fullmatch(host) or ".." in host or
                type(password) is not str or not 1 <= len(password) <= 1024 or "\0" in password or
                type(port) is not str or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535 or
                type(timeout) is not str or timeout not in ("2","3","4","5") or
                values.get("dbname") != dbname or values.get("user") != role or
                values.get("sslmode") != "verify-full" or
                values.get("sslrootcert") not in ("/etc/ssl/certs/ca-certificates.crt", "/run/secrets/smarton-db-ca.pem")):
                raise ValueError("configuration")
            configs[role] = MappingProxyType({**values, "port":port, "connect_timeout":timeout})
        if len({conf["password"] for conf in configs.values()}) != len(roles):
            raise ValueError("configuration")  # credential reuse across roles disallowed
        if len({(conf["host"],conf["port"]) for conf in configs.values()}) != 1:
            raise ValueError("configuration")
        return RuntimeConfiguration(origin,dbname,MappingProxyType(configs),enabled=="1",vault_config,profile=="1",ga4_customer=="1",a13_customer=="1",gm_readiness=="1",ga4_extended=="1",gm_final_status=="1",play_status=="1",apple_customer=="1",gm_customer_draft=="1",strategy_request=="1",accepted_display_enabled=accepted_display=="1",customer_budget_enabled=budget_read=="1")
    except Exception:
        raise LaunchConfigurationError("customer runtime configuration unavailable") from None



class UnconfiguredIdentityRuntime:
    """Deny customer API operations until the real identity integration exists."""
    def __init__(self, runtime):
        self._runtime = runtime

    def __call__(self, environ, start_response):
        try:
            path = _path(environ)
        except BadInput:
            return self._runtime(environ,start_response)
        if path in ("/v1/jobs","/v1/jobs/status","/v1/customer/connections/status") or path.startswith(("/v1/snapshots/","/v1/budgets/","/v1/admin/provider-key/","/v1/profiles/","/v1/observations/")):
            start_response("503 Service Unavailable", [("Content-Type","application/json"),
                           ("Cache-Control","no-store"), ("X-Content-Type-Options","nosniff"),
                           ("Content-Length","2"), *_SECURITY])
            return [b"{}"]
        return self._runtime(environ,start_response)

def create_application():
    try:
        import psycopg
        from psycopg.conninfo import conninfo_to_dict
        config = load_configuration(os.environ, conninfo_to_dict)
        ga4_factory = load_live_ga4_factory(os.environ, conninfo_to_dict, psycopg.connect, expected_database=config.database,existing_connections=config.connections)
        # Each request gets its own exclusive, explicitly configured role
        # connection; the lower runtime independently verifies db/role/ACLs.
        def factory(role):
            def connect():
                return psycopg.connect(**config.connections[role], autocommit=False,
                                       application_name="smarton-customer-"+role)
            return connect
        return compose_application(config, factory, ga4_factory)

    except Exception:
        raise LaunchConfigurationError("customer runtime startup rejected") from None


def compose_application(config, factory, ga4_factory=None):
    """Compose existing runtime using an operator-verified role connection factory.

    Kept separate from connection setup so Railway's mTLS adapter can prove
    every exact role before constructing this same identity runtime.
    Never enable identity from a request or a fallback connection.
    """
    factories=ConnectionFactories(**{role:factory(role) for role in _ROLES})
    if not config.identity_enabled:
        return UnconfiguredIdentityRuntime(CustomerRuntime(factories,expected_database=config.database,
             allowed_origin=config.origin,identity_provider_ready=None,ga4_broker_factory=ga4_factory))
    policy,cookie_key,view_key,exchange=load_provider_files()
    verifier=OIDCIdentityVerifier(issuer=policy.issuer,audience=policy.client_id,keys=policy.keys,
        bindings=policy.bindings,mfa_acr=policy.mfa_acr,redeem_nonce=lambda _:False)
    challenges=PostgresAuthorizationChallenges(factory("oidc_challenge_runtime"),expected_database=config.database)
    generations=BrowserGenerations(factory("browser_session_runtime"),expected_database=config.database)
    vault_admin=None
    if config.vault_configuration.customer_key_enabled:
        vc=config.vault_configuration
        # Explicit delivery-only server key; validate mount before readiness.
        load_master_key(vc.encryption_key_version)
        vault_admin=VaultAdminRepository(factory("vault_writer"),VaultCipher(load_master_key,vc.encryption_key_version),
            expected_database=config.database,mode=vc.mode,delivery_authorized=vc.delivery_authorized)
    ga4_customer_repository=CustomerGA4Repository(factory("ga4_customer_reader"),expected_database=config.database) if config.ga4_customer_enabled else None
    ga4_extended_repository=CustomerGA4ExtendedRepository(factory("ga4_report_reader"),expected_database=config.database) if config.ga4_extended_enabled else None
    apple_customer_repository=CustomerAppleRepository(factory("apple_customer_reader"),expected_database=config.database) if config.apple_customer_enabled else None
    play_country_status_repository=PlayCountryStatusRepository(factory("play_country_status_reader"),expected_database=config.database) if config.play_country_status_enabled else None
    gm_customer_draft_repository=GMCustomerDraftRepository(factory("gm_customer_draft_reader"),expected_database=config.database,accepted_display=config.accepted_display_enabled) if config.gm_customer_draft_enabled else None
    strategy_request=CustomerStrategyRequest(factory("customer_strategy_requester"),expected_database=config.database) if config.strategy_request_enabled else None
    gm_final_status_repository=GMFinalStatusRepository(factory("gm_final_status_reader"),expected_database=config.database) if config.gm_final_status_enabled else None
    gm_readiness_repository=GMReadinessRepository(factory("gm_readiness_reader"),expected_database=config.database) if config.gm_readiness_enabled else None
    a13_customer_repository=CustomerA13ProjectionReader(factory("a13_customer_reader"),expected_database=config.database) if config.a13_customer_enabled else None
    profile_repository=ProfileRepository(factory("profile_reader"),expected_database=config.database) if config.profile_enabled else None
    budget_reader=None
    if config.customer_budget_enabled:
        from .customer_budget_reader import CustomerBudgetReader
        budget_reader=CustomerBudgetReader(factory('customer_budget_reader'),expected_database=config.database,enabled=True)
    runtime=CustomerRuntime(factories,expected_database=config.database,allowed_origin=config.origin,
              identity_provider_ready=lambda:challenges.ready() and generations.ready(),oidc_verifier=verifier,ga4_broker_factory=ga4_factory,vault_admin=vault_admin,profile_repository=profile_repository,ga4_customer_repository=ga4_customer_repository,a13_customer_repository=a13_customer_repository,gm_readiness_repository=gm_readiness_repository,ga4_extended_repository=ga4_extended_repository,gm_final_status_repository=gm_final_status_repository,play_country_status_repository=play_country_status_repository,apple_customer_repository=apple_customer_repository,gm_customer_draft_repository=gm_customer_draft_repository,strategy_request=strategy_request,budget_reader=budget_reader)
    return GenerationOIDC(runtime,policy=policy,challenges=challenges,generations=generations,
        cookie_key=cookie_key,view_key=view_key,exchange=exchange,enabled=lambda:True)

