"""Isolated customer-only Railway mTLS application composition (review candidate).

This does not activate the public customer route, create an identity, authorize
a provider, or replace the existing owner-only service. The approved ingress
must forward only to this runtime, with HTTPS and real peer mTLS evidence.
"""
from types import MappingProxyType
from contextlib import closing

# Customer service has its own public identity. The owner Railway origin is
# deliberately not an alternate customer configuration, even in fixtures.
ORIGINS=frozenset(("https://smarton.4you-tech.com",))
GATE="SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE"
# This read-only customer runtime receives only dedicated reader/session roles.
FLAGS=frozenset(("SMARTON_ORIGIN","SMARTON_DATABASE","SMARTON_OIDC_ENABLE",
    "SMARTON_PROVIDER_MODE","SMARTON_DELIVERY_AUTHORIZED","SMARTON_GA4_ENABLE",
    "SMARTON_PROFILE_ENABLE","SMARTON_GA4_CUSTOMER_ENABLE","SMARTON_GA4_CUSTOMER_READ_AUTHORIZED",
    "SMARTON_A13_CUSTOMER_ENABLE","SMARTON_A13_CUSTOMER_READ_AUTHORIZED",
    "SMARTON_GM_READINESS_ENABLE","SMARTON_GM_READINESS_READ_AUTHORIZED",
    "SMARTON_GA4_EXTENDED_ENABLE","SMARTON_GA4_EXTENDED_READ_AUTHORIZED",
    "SMARTON_GM_FINAL_STATUS_ENABLE","SMARTON_GM_FINAL_STATUS_READ_AUTHORIZED",
    "SMARTON_GM_CUSTOMER_DRAFT_ENABLE","SMARTON_GM_CUSTOMER_DRAFT_READ_AUTHORIZED",
    "SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1",
    "SMARTON_CUSTOMER_STRATEGY_REQUEST_ENABLE","SMARTON_CUSTOMER_STRATEGY_REQUEST_AUTHORIZED",
    "SMARTON_PLAY_COUNTRY_STATUS_ENABLE","SMARTON_PLAY_COUNTRY_STATUS_READ_AUTHORIZED",
    "SMARTON_APPLE_CUSTOMER_ENABLE","SMARTON_APPLE_CUSTOMER_READ_AUTHORIZED","SMARTON_CUSTOMER_BUDGET_READ_ENABLE","SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED",GATE))
IDENTITY_ROLES=frozenset(("oidc_challenge_runtime","browser_session_runtime"))
PROOF_SQL="""SELECT current_database(),current_user,session_user,s.ssl,s.client_dn,s.client_serial,
 NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
 NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 FROM pg_roles r,pg_stat_ssl s WHERE rolname=current_user AND s.pid=pg_backend_pid()"""

def validate_environment(env, load_configuration, parse_conninfo):
    if env.get(GATE)!="1" or env.get("SMARTON_OIDC_ENABLE")!="1" or env.get("SMARTON_ORIGIN") not in ORIGINS:
        raise ValueError("customer identity gate")
    if (env.get("SMARTON_DATABASE")!="smarton" or env.get("SMARTON_PROVIDER_MODE")!="local_chatgpt"
        or env.get("SMARTON_DELIVERY_AUTHORIZED")!="0" or env.get("SMARTON_GA4_ENABLE")!="0"
        or any(k.startswith(("PG","POSTGRES_","DATABASE_","OPENAI_","DEEPSEEK_","HIGGSFIELD_")) for k in env)):
        raise ValueError("read-only customer runtime")
    config=load_configuration(env,parse_conninfo)
    if (not config.identity_enabled or config.vault_configuration.customer_key_enabled
        or not IDENTITY_ROLES.issubset(config.connections) or "vault_writer" in config.connections):
        raise ValueError("separate customer identity required")
    allowed=FLAGS|{"SMARTON_DB_"+r.upper() for r in config.connections}
    if set(k for k in env if k.startswith("SMARTON_"))-allowed:
        raise ValueError("unexpected customer configuration")
    return config

def verified_mtls_factory(config, params_for, connect):
    """Prove every actual role now and on each new connection, never fallback."""
    pinned={}
    for role in sorted(config.connections):
        p,serial=params_for(config,role)
        if p.get("user")!=role or p.get("dbname")!=config.database:
            raise ValueError("role mismatch")
        pinned[role]=(MappingProxyType(dict(p)),serial)
    def factory(role):
        if role not in pinned:
            raise ValueError("unconfigured role")
        params,serial=pinned[role]
        def open_role():
            db=connect(**params,autocommit=True,application_name="smarton-customer-mtls-"+role)
            try:
                row=db.execute(PROOF_SQL).fetchone()
                if (row is None or len(row)!=8 or row[:4]!=(config.database,role,role,True)
                    or row[4] not in ("CN="+role,"/CN="+role) or row[5:]!=(serial,True,True)):
                    raise ValueError("customer role proof")
                db.autocommit=False
                return db
            except BaseException:
                db.close()
                raise
        return open_role
    for role in sorted(pinned):
        with closing(factory(role)()):
            pass
    return factory

# The page is told that this address only reads, so it offers nothing that is closed here.
_ROOT=b'<div id="customer-root"></div>';_READ_ONLY=b'<div id="customer-root" data-read-only="1"></div>'
_MAY_ASK=b'<div id="customer-root" data-read-only="1" data-strategy-request="1"></div>'

class CustomerReadOnlyBoundary:
    """Only the verified gateway can enter a configured customer origin.

    No owner, general queue submission, vault write, provider or advertising
    endpoint is routed here; customer logout remains an explicit supported write.
    Asking for one strategy draft is a second one, closed unless may_ask is True.
    """
    def __init__(self,runtime,origin,assets,*,may_ask=False,may_budget=False):
        if origin not in ORIGINS or not callable(runtime):
            raise ValueError("customer ingress origin")
        self.runtime=runtime;self.host=origin.removeprefix("https://")
        self.assets=frozenset(assets);self.may_ask=may_ask is True;self.may_budget=may_budget is True
    def __call__(self,env,start):
        from .railway_owner_ingress_081 import route_ok,STRATEGY_REQUEST,STRATEGY_STATE
        def deny(status):
            start(status,[("Content-Length","0"),("Cache-Control","no-store")])
            return [b""]
        if (env.get("smarton.gateway.peer_verified") is not True or env.get("wsgi.url_scheme")!="https"
            or env.get("HTTP_HOST")!=self.host or any(k.startswith("HTTP_X_FORWARDED_") for k in env)
            or any(k in env for k in ("HTTP_FORWARDED","HTTP_AUTHORIZATION","HTTP_X_SMARTON_GATEWAY"))):
            return deny("403 Forbidden")
        path=env.get("PATH_INFO","");query=env.get("QUERY_STRING","");method=env.get("REQUEST_METHOD")
        if not isinstance(path,str) or not isinstance(query,str) or not route_ok(path+("?" +query if query else ""),method,self.assets,False,self.may_budget):
            return deny("404 Not Found")
        if path in (STRATEGY_REQUEST,STRATEGY_STATE) and not self.may_ask:return deny("404 Not Found")
        if path not in ("/customer/","/customer/index.html"):return self.runtime(env,start)
        said=[];page=b"".join(self.runtime(env,lambda status,headers,exc_info=None:said.append((status,headers))))
        status,headers=said[-1];marked=_MAY_ASK if self.may_ask else _READ_ONLY
        if self.may_budget:marked=marked.replace(b'></div>',b' data-budget-read="1"></div>')
        if status.startswith("200"):
            if method=="GET":
                if page.count(_ROOT)!=1:return deny("503 Service Unavailable")
                page=page.replace(_ROOT,marked)
            longer=len(marked)-len(_ROOT);headers=[(k,str(int(v)+longer) if k.lower()=="content-length" else v) for k,v in headers]
        start(status,headers);return [page]

def create_application():
    try:
        import os,psycopg
        from psycopg.conninfo import conninfo_to_dict
        from .launch import load_configuration,compose_application
        from .railway_customer_db_params import params_for
        from .public_oidc import GenerationOIDC
        from .customer import _ASSETS
        config=validate_environment(dict(os.environ),load_configuration,conninfo_to_dict)
        factory=verified_mtls_factory(config,params_for,psycopg.connect)
        runtime=compose_application(config,factory,None)
        if type(runtime) is not GenerationOIDC:
            raise ValueError("customer identity composition")
        # Reuse the actual login readiness predicate before opening the public
        # listener. A valid certificate alone does not establish that this
        # database has the vetted functions and ACLs needed for login. This
        # verifies local capabilities, not real IdP/provider availability.
        if runtime._ready() is not True:
            raise ValueError("customer login readiness")
        return CustomerReadOnlyBoundary(runtime,config.origin,_ASSETS,may_ask=config.strategy_request_enabled,may_budget=config.customer_budget_enabled)
    except Exception:
        raise RuntimeError("SMARTon customer mTLS runtime rejected") from None
