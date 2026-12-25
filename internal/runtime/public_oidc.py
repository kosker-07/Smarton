"""Explicit customer OIDC composition. No live provider configured by default."""
from internal.runtime.source_status import status as source_status_read
from dataclasses import dataclass
from urllib.parse import urlsplit,urlencode,parse_qsl
from urllib.request import build_opener,HTTPSHandler,HTTPRedirectHandler,ProxyHandler,Request
from pathlib import Path
import json,re,secrets,ssl,time
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from internal.auth.oidc_callback import AuthorizationCoordinator,ExchangeResult,CallbackResult,_COOKIE
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding,_unique
from internal.contracts.http_boundary import _SPOOF,BadInput
from internal.contracts.provider_response import json_body_length, verified_body
from .session_http import SessionCookieBridge,SESSION_COOKIE,_fixed,_cookie_map,_TOKEN
from .private_oidc_token import (OwnerPrivateTokenRoute,load_owner_private_route,ISSUER as PRIVATE_ISSUER,
    AUTH_ENDPOINT as PRIVATE_AUTH,TOKEN_ENDPOINT as PRIVATE_TOKEN,JWKS_ENDPOINT as PRIVATE_JWKS)

_PRIVATE_ENDPOINTS=(PRIVATE_ISSUER,PRIVATE_AUTH,PRIVATE_TOKEN,PRIVATE_JWKS)

_BIND="__Host-smarton-login-binding"
_CALLBACK="/oidc/callback"
_START="/login"
_AVAIL="/login/status"
_CLEAR_BIND=_BIND+"=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"

def _endpoint(value):
    if type(value) is not str or not value.isascii() or not 9<=len(value)<=1024 or any(ord(c)<33 for c in value):return False
    try:
        u=urlsplit(value)
        if u.hostname=="smarton-owner-idp.localhost":return value in _PRIVATE_ENDPOINTS
        return u.scheme=="https" and bool(u.hostname) and u.username is None and u.password is None and not u.query and not u.fragment and u.port in (None,443) and "\\" not in value
    except ValueError:return False

@dataclass(frozen=True,repr=False)
class ProviderPolicy:
    issuer:str
    authorization_endpoint:str
    token_endpoint:str
    jwks_endpoint:str
    client_id:str
    provider_ref:str
    keys:dict
    bindings:dict
    mfa_acr:frozenset

    def __post_init__(self):
        endpoints=(self.issuer,self.authorization_endpoint,self.token_endpoint,self.jwks_endpoint)
        if not all(map(_endpoint,endpoints)) or (any(x in _PRIVATE_ENDPOINTS for x in endpoints) and endpoints!=_PRIVATE_ENDPOINTS):
            raise ValueError("provider endpoint")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,96}",self.provider_ref) or type(self.client_id) is not str or not 1<=len(self.client_id)<=256:
            raise ValueError("provider policy")
        # Explicit vetted RSA public keys; no discovery or key substitution.
        OIDCIdentityVerifier(issuer=self.issuer,audience=self.client_id,keys=self.keys,bindings=self.bindings,
                             mfa_acr=self.mfa_acr,redeem_nonce=lambda _:False)

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

class PinnedTokenExchange:
    """Fixed exact endpoint, TLS trust store, no proxies/redirects/retries.

    Client secret is injected through a mounted secret, never logged. The
    provider must explicitly support client_secret_post; no implicit fallback.
    """
    def __init__(self,policy,*,client_secret,private_route=None):
        if type(policy) is not ProviderPolicy or type(client_secret) is not str or not 1<=len(client_secret)<=1024 or any(ord(c)<33 for c in client_secret):
            raise ValueError("token exchange configuration")
        self._endpoint=policy.token_endpoint;self._client_id=policy.client_id
        self._provider=policy.provider_ref;self._secret=client_secret
        if private_route is not None and (type(private_route) is not OwnerPrivateTokenRoute or private_route.endpoint!=policy.token_endpoint):raise ValueError('private identity route')
        if policy.token_endpoint==PRIVATE_TOKEN and private_route is None:raise ValueError('private identity route required')
        self._private_route=private_route
        self._opener=None if private_route is not None else build_opener(ProxyHandler({}),_NoRedirect(),HTTPSHandler(context=ssl.create_default_context()))
    def __call__(self,request):
        if request.provider_ref!=self._provider:raise ValueError("provider mismatch")
        payload=urlencode({"grant_type":"authorization_code","code":request.code,"redirect_uri":request.redirect_uri,
          "client_id":self._client_id,"client_secret":self._secret,"code_verifier":request.pkce_verifier}).encode("ascii")
        if self._private_route is not None:
            try:return self._parse_response(self._private_route.post(self._endpoint,payload))
            except Exception:raise ValueError('token exchange unavailable') from None
        req=Request(self._endpoint,data=payload,headers={"Accept":"application/json","Accept-Encoding":"identity","Content-Type":"application/x-www-form-urlencoded"},method="POST")
        deadline=time.monotonic()+10
        try:
            with self._opener.open(req,timeout=5) as response:
                if response.status!=200 or response.geturl()!=self._endpoint:raise ValueError("provider response")
                declared=json_body_length(response,65536)
                raw=bytearray()
                while True:
                    if time.monotonic()>=deadline:raise ValueError("provider timeout")
                    chunk=response.read1(4096)
                    if time.monotonic()>=deadline:raise ValueError("provider timeout")
                    if not chunk:break
                    raw.extend(chunk)
                    if len(raw)>65536:raise ValueError("provider response")
                return self._parse_response(verified_body(raw,declared,65536))
        except Exception:raise ValueError("token exchange unavailable") from None
    @staticmethod
    def _parse_response(raw):
        data=json.loads(raw.decode("utf-8"),object_pairs_hook=_unique,
            parse_constant=lambda _:(_ for _ in ()).throw(ValueError("provider response")))
        token=data.get("id_token") if type(data) is dict else None
        if type(token) is not str or not 1<=len(token)<=16384:raise ValueError("provider response")
        return ExchangeResult(token)

def load_provider_files(root=Path("/run/secrets")):
    """Fixed operator-mounted references, no request or environment URLs."""
    def read(name,limit):
        with (root/name).open("rb") as f:
            raw=f.read(limit+1)
        if not raw or len(raw)>limit:raise ValueError("identity configuration")
        return raw
    try:
        data=json.loads(read("smarton-oidc-policy.json",131072),object_pairs_hook=_unique)
        if type(data) is not dict or set(data)!={"issuer","authorization_endpoint","token_endpoint","jwks_endpoint","client_id","provider_ref","keys","bindings","mfa_acr"}:raise ValueError()
        policy=ProviderPolicy(**{k:v for k,v in data.items() if k not in ("keys","bindings","mfa_acr")},
            keys={k:load_pem_public_key(v.encode("ascii")) for k,v in data["keys"].items()},
            bindings={k:SubjectBinding(**v) for k,v in data["bindings"].items()},mfa_acr=frozenset(data["mfa_acr"]))
        client_secret=read("smarton-oidc-client-secret",1024).decode("utf-8").strip()
        cookie_key=read("smarton-oidc-cookie-key",32);view_key=read("smarton-session-view-key",32)
        if len(cookie_key)!=32 or len(view_key)!=32 or cookie_key==view_key:raise ValueError()
        private_route=load_owner_private_route(policy,root=root)
        return policy,cookie_key,view_key,PinnedTokenExchange(policy,client_secret=client_secret,private_route=private_route)
    except Exception:raise ValueError("identity configuration unavailable") from None

class _OIDCComposition:
    def __init__(self,runtime,*,policy,challenges,cookie_key,view_key,exchange,enabled):
        if type(policy) is not ProviderPolicy or not callable(enabled) or cookie_key==view_key:raise ValueError("identity configuration")
        self._policy=policy;self._runtime=runtime;self._challenges=challenges
        self._bridge=SessionCookieBridge(runtime,origin=runtime._origin,enabled=enabled,view_key=view_key)
        self._coordinator=AuthorizationCoordinator(challenges,cookie_key=cookie_key,origin=runtime._origin,callback_path=_CALLBACK,
            provider_ref=policy.provider_ref,issuer=policy.issuer,audience=policy.client_id,keys=policy.keys,bindings=policy.bindings,
            mfa_acr=policy.mfa_acr,exchange=exchange,issue_session=runtime._authority.issue)
    def _ready(self):
        try:return self._bridge._active() and self._challenges.ready() is True and self._runtime._boundary.service.queue_ready() is True
        except Exception:return False
# The production path below deliberately never sets a session cookie in the
# callback response. The pre-login credential remains stable; the atomic
# DB pointer alone selects the authenticated generation.
from hashlib import sha256
import hmac
import base64
from internal.auth.session import _digest
from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
from internal.contracts.http_boundary import HttpBoundary,_path,_decode_body
from internal.contracts.service import Context
from .customer import _SECURITY
from .session_http import VIEW_HEADER
from .gm_final_status_repository import with_display
from internal.vault.customer_keys import VaultSessionBinding

_GENERATION="__Host-smarton-login-generation"
_BROWSER="__Host-smarton-browser-session"

class GenerationOIDC(_OIDCComposition):
    """Stable server-assigned browser credential, atomic session pointer."""
    def __init__(self,runtime,*,generations,policy,challenges,cookie_key,view_key,exchange,enabled):
        if not isinstance(generations,BrowserGenerations):raise ValueError("generation authority")
        super().__init__(runtime,policy=policy,challenges=challenges,cookie_key=cookie_key,view_key=view_key,exchange=exchange,enabled=enabled)
        self._generations=generations;self._binding_key=cookie_key;self._view_key=view_key

    def _ready(self):
        return self._generations.ready() is True and super()._ready()

    def _bound(self,binding,generation):
        return base64.urlsafe_b64encode(hmac.digest(self._binding_key,
             b"smarton-browser-generation-v1\0"+binding.encode("ascii")+b"\0"+str(generation).encode("ascii"),"sha256")).decode("ascii").rstrip("=")

    def _tag(self,binding,pointer):
        return hmac.digest(self._view_key,b"smarton-browser-view-v1\0"+binding.encode("ascii")+b"\0"+
             str(pointer.generation).encode("ascii"),"sha256").hex()

    def _current(self,binding,pointer):
        if pointer is None or pointer.session_digest is None:return None
        result=self._runtime._authority.verify_digest(pointer.session_digest)
        return result if self._generations.read(binding)==pointer else None

    def _session(self,env,start):
        try:path=_path(env)
        except BadInput:return _fixed(start,400)
        vault=path in ("/v1/admin/provider-key/rotate","/v1/admin/provider-key/cap","/v1/admin/provider-key/revoke","/v1/admin/provider-key/status")
        profile=path.startswith("/v1/profiles/")
        ga4_customer=path=="/v1/observations/ga4/latest"
        ga4_extended=re.fullmatch(r"/v1/observations/ga4/reports/(overview|channels|daily)",path,re.ASCII)
        a13_customer=path=="/v1/observations/a13/latest"
        budget_path=re.fullmatch(r'/v1/budgets/operating/([0-9]{4}-(?:0[1-9]|1[0-2])-01)/USD',path,re.ASCII)
        gm_readiness=path=="/v1/observations/gm/readiness"
        gm_final_status=path=="/v1/customer/strategy/final-status"
        gm_customer_draft=path=="/v1/customer/strategy/approved-draft"
        source_status=path=="/v1/customer/connections/status"
        strategy_request=path=="/v1/customer/strategy/request";strategy_state=path=="/v1/customer/strategy/request-status"
        protected=strategy_request or strategy_state or gm_customer_draft or source_status or vault or profile or ga4_customer or ga4_extended or a13_customer or gm_readiness or gm_final_status or path in ("/v1/jobs","/v1/jobs/status") or path.startswith(("/v1/snapshots/","/v1/budgets/"))
        status=path=="/v1/session/status";logout=path=="/v1/session/logout"
        if not (protected or status or logout):return self._runtime(env,start)
        if not self._bridge._transport_ok(env):return _fixed(start,403)
        method=env.get("REQUEST_METHOD")
        if method not in ("GET","POST") or ((status or path=="/v1/jobs/status" or path.startswith("/v1/budgets/")) and method!="GET") or ((logout or (vault and not path.endswith("/status"))) and method!="POST") or (vault and path.endswith("/status") and method!="GET"):
            return _fixed(start,405)
        if (gm_customer_draft or source_status or profile or ga4_customer or ga4_extended or a13_customer or gm_readiness or gm_final_status) and method!="GET":return _fixed(start,405)
        if (strategy_request and method!="POST") or (strategy_state and method!="GET"):return _fixed(start,405)
        if not self._bridge._origin_ok(env,method):return _fixed(start,403)
        if "HTTP_AUTHORIZATION" in env or any(name in env for name in _SPOOF):return _fixed(start,400)
        if (status or logout) and (env.get("HTTP_TRANSFER_ENCODING") or env.get("CONTENT_LENGTH") not in (None,"","0")):return _fixed(start,400)
        if not logout and not self._bridge._active():return _fixed(start,503)
        try:
            binding=_cookie_map(env.get("HTTP_COOKIE")).get(_BROWSER)
            if binding is not None and not _TOKEN.fullmatch(binding):return _fixed(start,400)
            pointer=self._generations.read(binding) if binding else None
            if pointer is None or pointer.session_digest is None:
                return _fixed(start,200 if logout else 401,b'{"authenticated":false}' if status or logout else b"{}")
            tag=self._tag(binding,pointer)
            if protected or logout:
                supplied=env.get("HTTP_X_SMARTON_SESSION_VIEW")
                if type(supplied) is not str or not hmac.compare_digest(supplied,tag):return _fixed(start,409)
            if logout:
                if not self._runtime._authority.revoke_digest(pointer.session_digest):return _fixed(start,503)
                if self._generations.clear(binding,pointer.generation,pointer.session_digest) is None:
                    # Never claim completion for a replacement generation;
                    # check while client retains its original tag.
                    return _fixed(start,503)
                return _fixed(start,200,b'{"authenticated":false}')
            if status:
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401,b'{"authenticated":false}')
                return _fixed(start,200,json.dumps({"authenticated":True,"viewTag":tag},separators=(",",":")).encode("ascii"))
            if source_status:
                if any(k in env for k in ("HTTP_X_ACCOUNT","HTTP_X_GA4_ACCOUNT","HTTP_X_PROPERTY_ID","HTTP_X_STREAM_ID","HTTP_X_SUBJECT","HTTP_X_SOURCE","HTTP_X_RECEIPT","HTTP_X_RECEIPT_ID","HTTP_X_PACKAGE","HTTP_X_COUNTRY")):return _fixed(start,400)
                if env.get("QUERY_STRING","") or _decode_body(env,method) is not None:return _fixed(start,400)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                result=source_status_read(self._runtime._ga4_customer,self._runtime._play_country_status,pointer.session_digest,self._runtime._apple_customer)
                if self._current(binding,pointer)!=context:return _fixed(start,401)
                body=json.dumps(result.body,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode("utf-8")
                def source_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                return _fixed(source_start,result.status,body)
            if strategy_request:
                # The browser gives one fresh key and nothing else: no body, no names, no limits.
                if env.get("QUERY_STRING","") or _decode_body(env,method) is not None:return _fixed(start,400)
                if self._runtime._strategy_request is None:return _fixed(start,503)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                result=self._runtime._strategy_request.ask(pointer.session_digest,env.get("HTTP_X_SMARTON_REQUEST_KEY"))
                # Queued for a session that has just been replaced: say unknown, never "not signed in".
                if self._current(binding,pointer)!=context:return _fixed(start,503)
                def request_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                return _fixed(request_start,result.status,json.dumps(result.body,separators=(",",":")).encode("ascii"))
            if strategy_state:
                if env.get("QUERY_STRING","") or _decode_body(env,method) is not None or "HTTP_X_SMARTON_REQUEST_KEY" in env:return _fixed(start,400)
                if self._runtime._strategy_request is None:return _fixed(start,503)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                result=self._runtime._strategy_request.status(pointer.session_digest)
                if self._current(binding,pointer)!=context:return _fixed(start,401)
                def state_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                return _fixed(state_start,result.status,json.dumps(result.body,separators=(",",":")).encode("ascii"))
            if gm_customer_draft:
                if any(k in env for k in ("HTTP_X_JOB","HTTP_X_JOB_ID","HTTP_X_REQUEST_KEY","HTTP_X_ARTIFACT","HTTP_X_ARTIFACT_ID","HTTP_X_RECEIPT","HTTP_X_RECEIPT_ID","HTTP_X_ACCOUNT","HTTP_X_SUBJECT","HTTP_X_WORKER","HTTP_X_INPUT","HTTP_X_EVIDENCE","HTTP_X_SCOPE_GRANT","HTTP_X_PROVIDER","HTTP_X_SOURCE")):return _fixed(start,400)
                if env.get("QUERY_STRING","") or _decode_body(env,method) is not None:return _fixed(start,400)
                if self._runtime._gm_customer_draft is None:return _fixed(start,503)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                result=self._runtime._gm_customer_draft.latest(pointer.session_digest)
                if self._current(binding,pointer)!=context:return _fixed(start,401)
                body=json.dumps(result.body,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode("utf-8")
                def gm_draft_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                return _fixed(gm_draft_start,result.status,body)
            if gm_final_status:
                if any(k in env for k in ("HTTP_X_JOB","HTTP_X_JOB_ID","HTTP_X_REQUEST_KEY","HTTP_X_ARTIFACT","HTTP_X_ARTIFACT_ID","HTTP_X_RECEIPT","HTTP_X_RECEIPT_ID","HTTP_X_ACCOUNT","HTTP_X_SUBJECT","HTTP_X_WORKER","HTTP_X_INPUT","HTTP_X_EVIDENCE","HTTP_X_SCOPE_GRANT")):return _fixed(start,400)
                if env.get("QUERY_STRING","") or _decode_body(env,method) is not None:return _fixed(start,400)
                if self._runtime._gm_final_status is None:return _fixed(start,503)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                result=with_display(self._runtime._gm_final_status.latest(pointer.session_digest),self._runtime._gm_customer_draft,pointer.session_digest)
                if self._current(binding,pointer)!=context:return _fixed(start,401)
                body=json.dumps(result.body,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode("utf-8")
                def gm_final_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                return _fixed(gm_final_start,result.status,body)
            if gm_readiness:
                if any(k in env for k in ("HTTP_X_JOB","HTTP_X_JOB_ID","HTTP_X_REQUEST_KEY","HTTP_X_ARTIFACT","HTTP_X_ARTIFACT_ID","HTTP_X_RECEIPT","HTTP_X_RECEIPT_ID","HTTP_X_ACCOUNT","HTTP_X_SUBJECT","HTTP_X_WORKER","HTTP_X_INPUT","HTTP_X_EVIDENCE","HTTP_X_SCOPE_GRANT")):return _fixed(start,400)
                if _decode_body(env,method) is not None:return _fixed(start,400)
                if self._runtime._gm_readiness is None:return _fixed(start,503)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                result=self._runtime._gm_readiness.latest(pointer.session_digest)
                if self._current(binding,pointer)!=context:return _fixed(start,401)
                body=json.dumps(result.body,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode("utf-8")
                def gm_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                return _fixed(gm_start,result.status,body)
            if budget_path and getattr(self._runtime,'_budget_reader',None) is not None:
                if any(k in env for k in ("HTTP_X_ACCOUNT","HTTP_X_SUBJECT","HTTP_X_TENANT","HTTP_X_BUDGET","HTTP_X_PERIOD","HTTP_X_CURRENCY","HTTP_X_SMARTON_REQUEST_KEY")):return _fixed(start,400)
                if env.get("QUERY_STRING","") or _decode_body(env,method) is not None:return _fixed(start,400)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                result=self._runtime._budget_reader.latest(pointer.session_digest)
                if self._current(binding,pointer)!=context:return _fixed(start,401)
                def budget_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                if result.status==200 and result.body.get("periodStart")!=budget_path.group(1):
                    return _fixed(budget_start,404)
                body=json.dumps(result.body,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode("utf-8")
                return _fixed(budget_start,result.status,body)
            if a13_customer:
                if any(k in env for k in ("HTTP_X_JOB","HTTP_X_JOB_ID","HTTP_X_REQUEST_KEY","HTTP_X_ARTIFACT","HTTP_X_ARTIFACT_ID","HTTP_X_RECEIPT","HTTP_X_RECEIPT_ID","HTTP_X_ACCOUNT","HTTP_X_SUBJECT","HTTP_X_WORKER")):return _fixed(start,400)
                if _decode_body(env,method) is not None:return _fixed(start,400)
                if self._runtime._a13_customer is None:return _fixed(start,503)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                result=self._runtime._a13_customer.latest(pointer.session_digest)
                if self._current(binding,pointer)!=context:return _fixed(start,401)
                body=json.dumps(result.body,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode("utf-8")
                def a13_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                return _fixed(a13_start,result.status,body)
            if ga4_extended:
                if any(k in env for k in ("HTTP_X_ACCOUNT","HTTP_X_GA4_ACCOUNT","HTTP_X_RECEIPT","HTTP_X_RECEIPT_ID","HTTP_X_PROPERTY_ID","HTTP_X_STREAM_ID","HTTP_X_SUBJECT","HTTP_X_DIMENSIONS","HTTP_X_METRICS")):return _fixed(start,400)
                if _decode_body(env,method) is not None:return _fixed(start,400)
                if self._runtime._ga4_extended is None:return _fixed(start,503)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                result=self._runtime._ga4_extended.latest(pointer.session_digest,ga4_extended.group(1))
                if self._current(binding,pointer)!=context:return _fixed(start,401)
                body=json.dumps(result.body,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode("utf-8")
                def ext_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                return _fixed(ext_start,result.status,body)
            if ga4_customer:
                if any(k in env for k in ("HTTP_X_ACCOUNT","HTTP_X_GA4_ACCOUNT","HTTP_X_RECEIPT","HTTP_X_RECEIPT_ID","HTTP_X_PROPERTY_ID","HTTP_X_STREAM_ID")):return _fixed(start,400)
                if _decode_body(env,method) is not None:return _fixed(start,400)
                if self._runtime._ga4_customer is None:return _fixed(start,503)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                result=self._runtime._ga4_customer.latest(pointer.session_digest)
                if self._current(binding,pointer)!=context:return _fixed(start,401)
                body=json.dumps(result.body,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode("utf-8")
                def ga4_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                return _fixed(ga4_start,result.status,body)
            if profile:
                if _decode_body(env,method) is not None:return _fixed(start,400)
                if self._runtime._profile is None:return _fixed(start,503)
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,401)
                latest=re.fullmatch(r'/v1/profiles/([a-z]+)/latest',path,re.ASCII)
                match=re.fullmatch(r'/v1/profiles/([a-z]+)/versions/([1-9][0-9]{0,15})',path,re.ASCII)
                if latest is not None:
                    result=self._runtime._profile.latest(pointer.session_digest,latest.group(1))
                elif match is not None:
                    result=self._runtime._profile.read(pointer.session_digest,match.group(1),int(match.group(2)))
                else:return _fixed(start,404)
                if result.status==200 and self._current(binding,pointer)!=context:return _fixed(start,401)
                body=json.dumps(result.body,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode('utf-8')
                def profile_start(code,headers):return start(code,[*headers,(VIEW_HEADER,tag)])
                return _fixed(profile_start,result.status,body)
            forwarded=dict(env);forwarded["HTTP_AUTHORIZATION"]="Bearer "+binding
            forwarded.pop("HTTP_COOKIE",None);forwarded.pop("HTTP_X_SMARTON_SESSION_VIEW",None)
            forwarded.pop("smarton.vault_binding",None)
            if vault:
                context=self._current(binding,pointer)
                if type(context) is not Context or context.mfa is not True:return _fixed(start,403)
                forwarded["smarton.vault_binding"]=VaultSessionBinding(_digest(binding),pointer.generation,pointer.session_digest)
            boundary=HttpBoundary(self._runtime._boundary.service,
                lambda candidate:self._current(binding,pointer) if candidate==binding else None,self._runtime._origin)
            def bound_start(code,headers,exc_info=None):
                headers=[*headers,(VIEW_HEADER,tag),*_SECURITY]
                return start(code,headers,exc_info) if exc_info is not None else start(code,headers)
            return boundary(forwarded,bound_start)
        except BadInput:return _fixed(start,400)
        except Exception:return _fixed(start,503)

    def __call__(self,env,start):
        path=env.get("PATH_INFO")
        if path not in (_START,_CALLBACK,_AVAIL):return self._session(env,start)
        if not self._bridge._transport_ok(env):return _fixed(start,403)
        if env.get("REQUEST_METHOD")!="GET":return _fixed(start,405)
        if "HTTP_AUTHORIZATION" in env or any(name in env for name in _SPOOF) or env.get("HTTP_TRANSFER_ENCODING") or env.get("CONTENT_LENGTH") not in (None,"","0"):
            return _fixed(start,400)
        if not self._ready():return _fixed(start,503)
        if env.get("HTTP_ORIGIN") not in (None,self._runtime._origin):return _fixed(start,403)
        if path!=_CALLBACK and (env.get("QUERY_STRING","") or env.get("HTTP_SEC_FETCH_SITE") not in (None,"same-origin","none")):
            return _fixed(start,403)
        if path==_AVAIL:return _fixed(start,200,b'{"available":true}')
        try:
            cookies=_cookie_map(env.get("HTTP_COOKIE"));binding=cookies.get(_BIND)
            if path==_START:
                if env.get("HTTP_SEC_FETCH_SITE") not in ("same-origin","none"):return _fixed(start,403)
                if binding is None and _BROWSER not in cookies:
                    # Bootstrap can establish only an empty browser credential,
                    # never authenticated state. No callback ever sets this.
                    binding=self._generations.bootstrap()
                    if binding is None:return _fixed(start,503)
                    value=f"{_BIND}={binding}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"
                    browser=f"{_BROWSER}={binding}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600"
                    return _fixed(start,303,b"",cookies=(value,browser),location=_START)
                if type(binding) is not str or not _TOKEN.fullmatch(binding) or cookies.get(_BROWSER)!=binding:return _fixed(start,400)
                pointer=self._generations.read(binding)
                if pointer is None:return _fixed(start,403)
                if pointer.session_digest and self._current(binding,pointer) is not None:return _fixed(start,409)
                new=self._generations.begin(binding,pointer.generation)
                if new is None:return _fixed(start,409)
                c=self._coordinator.begin(browser_binding=self._bound(binding,new.generation),request_origin=self._runtime._origin)
                if c is None:return _fixed(start,503)
                params=urlencode({"response_type":"code","scope":"openid","client_id":self._policy.client_id,
                    "redirect_uri":c.redirect_uri,"state":c.state,"nonce":c.nonce,"code_challenge":c.code_challenge,
                    "code_challenge_method":"S256","prompt":"login","max_age":300,"acr_values":" ".join(sorted(self._policy.mfa_acr))})
                generation_cookie=f"{_GENERATION}={new.generation}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=300"
                return _fixed(start,303,b"",cookies=(generation_cookie,c.set_cookie),location=self._policy.authorization_endpoint+"?"+params)
            query=env.get("QUERY_STRING","")
            if type(query) is not str or not 1<=len(query)<=4096 or re.search(r"%(?![0-9A-Fa-f]{2})",query):return _fixed(start,400)
            # The independently reviewed native customer issuer includes the
            # OIDC session_state parameter. It is NOT trusted as any session
            # credential: accept only its exact canonical UUID shape, and only
            # with the pinned issuer and correlated state/code. Other providers
            # retain the original three-field/fail-closed contract.
            native=(self._policy.issuer=="https://identity.smarton.4you-tech.com/realms/smarton-customers"
                    and self._policy.client_id=="smarton-customer-panel"
                    and self._policy.provider_ref=="smarton-customer")
            pairs=parse_qsl(query,strict_parsing=True,keep_blank_values=True,max_num_fields=4 if native else 3,encoding="utf-8",errors="strict")
            args=dict(pairs)
            if len(args)!=len(pairs):return _fixed(start,403)
            fields=set(args)
            if fields=={"state","code","iss","session_state"}:
                if not native or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",args["session_state"]):return _fixed(start,403)
            elif fields not in ({"state","code"},{"state","code","iss"}):return _fixed(start,403)
            if "iss" in args and args["iss"]!=self._policy.issuer:return _fixed(start,403)
            generation=cookies.get(_GENERATION);challenge=cookies.get(_COOKIE)
            if type(binding) is not str or not _TOKEN.fullmatch(binding) or type(generation) is not str or not re.fullmatch(r"[1-9][0-9]{0,15}",generation) or not isinstance(challenge,str):return _fixed(start,403)
            g=int(generation);pointer=self._generations.read(binding)
            if pointer!=BrowserPointer(g,None):return _fixed(start,409)
            result=self._coordinator.callback(browser_binding=self._bound(binding,g),request_origin=self._runtime._origin,
              cookie_value=challenge,state=args["state"],code=args["code"])
            if type(result) is not CallbackResult or result.session_token is None:return _fixed(start,403)
            digest=_digest(result.session_token)
            if digest is None:return _fixed(start,403)
            try:
                if type(self._runtime._authority.verify_digest(digest)) is not Context:
                    self._runtime._authority.revoke_digest(digest)
                    return _fixed(start,403)
                if self._generations.commit(binding,g,digest)!=BrowserPointer(g,digest):
                    self._runtime._authority.revoke_digest(digest)
                    return _fixed(start,409)
            except Exception:
                # Ambiguous commit: revoke this newly minted digest only. Even
                # if commit succeeded, it cannot become an active session.
                try:self._runtime._authority.revoke_digest(digest)
                except Exception:pass
                return _fixed(start,503)
            # No Set-Cookie AT ALL: late success cannot erase or replace B,
            # including a newer challenge. DB pointer is the authority.
            return _fixed(start,303,b"",location="/customer/")
        except (ValueError,UnicodeError,BadInput):return _fixed(start,400)
        except Exception:return _fixed(start,503)

