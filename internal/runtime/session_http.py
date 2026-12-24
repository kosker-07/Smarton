"""Optional trusted HTTP cookie bridge; not enabled by the launch factory.

The real IdP callback, TLS edge and browser integration are separate. No
public callback/login endpoint is mounted by this module. A trusted callback
may pass a server-only verified CallbackResult to complete_callback().
"""
import re
import hmac
import json
from urllib.parse import urlsplit
from http import HTTPStatus

from internal.auth.oidc_callback import CallbackResult,_CLEAR as CLEAR_CHALLENGE
from internal.contracts.service import Context
from internal.contracts.http_boundary import _path,_SPOOF,BadInput
from .customer import CustomerRuntime,_SECURITY

SESSION_COOKIE="__Host-smarton-session"
_VIEW_TAG=re.compile(r"[a-f0-9]{64}",re.ASCII)
VIEW_HEADER="X-SMARTON-Session-View"
_TOKEN=re.compile(r"[A-Za-z0-9_-]{43}",re.ASCII)
_NAME=re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}",re.ASCII)
_VALUE=re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]{0,2048}",re.ASCII)


def _cookie_map(raw):
    """Strict single header parser; reject any repeated or malformed name."""
    if raw is None:return {}
    if type(raw) is not str or not 1<=len(raw)<=4096:raise BadInput()
    seen={}
    for part in raw.split(";"):
        segment=part.strip(" ")
        name,sep,value=segment.partition("=")
        if (not sep or not _NAME.fullmatch(name) or not _VALUE.fullmatch(value)
                or name in seen):raise BadInput()
        seen[name]=value
    return seen

def _cookie(raw):
    token=_cookie_map(raw).get(SESSION_COOKIE)
    if token is not None and not _TOKEN.fullmatch(token):raise BadInput()
    return token


def _fixed(start,status,payload=b"{}",*,cookies=(),location=None):
    headers=[("Content-Type","application/json; charset=utf-8"),("Cache-Control","no-store"),
             ("X-Content-Type-Options","nosniff"),("Content-Length",str(len(payload))),*_SECURITY]
    headers.extend(("Set-Cookie",cookie) for cookie in cookies)
    if location is not None:headers.append(("Location",location))
    start(f"{status} {HTTPStatus(status).phrase}",headers)
    return [payload]


class SessionCookieBridge:
    """Trusted composition only. No request can enable it or mint a session."""
    def __init__(self,runtime,*,origin,enabled,view_key):
        if (type(runtime) is not CustomerRuntime or type(origin) is not str
                or origin!=runtime._origin or not origin.isascii() or not callable(enabled)
                or type(view_key) is not bytes or len(view_key)!=32):
            raise ValueError("session bridge configuration")
        self._runtime=runtime
        self._origin=origin
        self._host=urlsplit(origin).netloc
        self._enabled=enabled
        self._view_key=view_key

    def _view(self,token):
        return hmac.digest(self._view_key,b"smarton-session-view-v1\0"+self._origin.encode("ascii")+b"\0"+token.encode("ascii"),"sha256").hex()

    def _active(self):
        try:return self._enabled() is True and self._runtime._identity_ready()
        except Exception:return False

    def _transport_ok(self,env):
        # WSGI scheme is supplied by the trusted TLS server/reverse proxy, never
        # by arbitrarily accepted forwarding headers. Exact configured host.
        return env.get("wsgi.url_scheme")=="https" and env.get("HTTP_HOST")==self._host

    def _origin_ok(self,env,method):
        origin=env.get("HTTP_ORIGIN")
        site=env.get("HTTP_SEC_FETCH_SITE")
        if method=="POST":
            return (origin==self._origin and site in (None,"same-origin")
                    and env.get("HTTP_X_SMARTON_CSRF")=="1")
        return origin in (None,self._origin) and site in (None,"same-origin","none")

    def complete_callback(self,result,environ,start_response):
        """Trusted server callback completion, not a route or user-input DTO.

        The caller has already validated exact provider callback/query,
        server-owned binding, exchange and signed identity using coordinator.
        Return only the host cookie and fixed redirect; never token JSON.
        """
        if not self._transport_ok(environ) or not self._active():
            return _fixed(start_response,503,cookies=(CLEAR_CHALLENGE,))
        if type(result) is not CallbackResult or type(result.session_token) is not str or not _TOKEN.fullmatch(result.session_token):
            return _fixed(start_response,403,cookies=(CLEAR_CHALLENGE,))
        try:context=self._runtime._authority.verify(result.session_token)
        except Exception:return _fixed(start_response,503,cookies=(CLEAR_CHALLENGE,))
        if type(context) is not Context or context.mfa is not True:
            return _fixed(start_response,403,cookies=(CLEAR_CHALLENGE,))
        value=f"{SESSION_COOKIE}={result.session_token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300"
        return _fixed(start_response,303,b"",cookies=(CLEAR_CHALLENGE,value),location="/customer/")

    def __call__(self,env,start):
        try:path=_path(env)
        except BadInput:
            return _fixed(start,400)
        queue_status=path=="/v1/jobs/status"
        budget_status=path.startswith("/v1/budgets/")
        protected=path=="/v1/jobs" or queue_status or budget_status or path.startswith("/v1/snapshots/")
        status=path=="/v1/session/status"
        logout=path=="/v1/session/logout"
        if not (protected or status or logout):
            return self._runtime(env,start)
        if not self._transport_ok(env):return _fixed(start,403)
        method=env.get("REQUEST_METHOD")
        if method not in ("GET","POST") or ((status or queue_status or budget_status) and method!="GET") or (logout and method!="POST"):
            return _fixed(start,405)
        if not self._origin_ok(env,method):return _fixed(start,403)
        if "HTTP_AUTHORIZATION" in env or any(name in env for name in _SPOOF):
            return _fixed(start,400)
        try:token=_cookie(env.get("HTTP_COOKIE"))
        except BadInput:return _fixed(start,400)
        if status or logout:
            # No body/query parameters or identity claims on these exact routes.
            if env.get("HTTP_TRANSFER_ENCODING") or env.get("CONTENT_LENGTH") not in (None,"","0"):
                return _fixed(start,400)
        if not logout and not self._active():
            return _fixed(start,503)
        if not token:
            # Missing cookie is an explicit absence; never clear a newly issued
            # cookie via a stale status response from another tab.
            return _fixed(start,200 if logout else 401,b'{"authenticated":false}' if not (queue_status or budget_status) else b"{}")
        tag=self._view(token)
        if protected or logout:
            supplied=env.get("HTTP_X_SMARTON_SESSION_VIEW")
            if type(supplied) is not str or not _VIEW_TAG.fullmatch(supplied) or not hmac.compare_digest(supplied,tag):
                return _fixed(start,409)
        if protected:
            # The existing boundary independently verifies token and fresh
            # authorization in the normal service. No browser bearer accepted.
            forwarded=dict(env)
            forwarded["HTTP_AUTHORIZATION"]="Bearer "+token
            forwarded.pop("HTTP_COOKIE",None)
            forwarded.pop("HTTP_X_SMARTON_SESSION_VIEW",None)
            def bound_start(code,headers,exc_info=None):
                headers=[*headers,(VIEW_HEADER,tag)]
                return start(code,headers,exc_info) if exc_info is not None else start(code,headers)
            return self._runtime(forwarded,bound_start)
        if logout:
            # Possession is sufficient to revoke this exact opaque digest. No
            # membership lookup: inactive members must be able to log out too.
            try:
                if self._runtime._authority.revoke_token(token) is not True:
                    return _fixed(start,503)
            except Exception:return _fixed(start,503)
            # Revocation is authoritative. Never clear the cookie here:
            # an older response could otherwise erase a replacement session.
            return _fixed(start,200,b'{"authenticated":false}')
        try:context=self._runtime._authority.verify(token)
        except Exception:return _fixed(start,503)
        if type(context) is not Context or context.mfa is not True:
            return _fixed(start,401,b'{"authenticated":false}')
        return _fixed(start,200,json.dumps({"authenticated":True,"viewTag":tag},separators=(",",":")).encode("ascii"))
