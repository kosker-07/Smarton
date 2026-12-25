"""Review-only browser ceremony around the existing separate consent operator.

No deployment entrypoint. This requires a synthetic consent-specific issuer
fixture; the actual IdP must independently display the exact action and attest
it in the signed claim. Generic login and collection permissions never suffice.
"""
from dataclasses import dataclass
from html import escape
from http.cookies import SimpleCookie
import hmac
import json
import os
import re
import secrets
from threading import Lock
import time
from urllib.parse import parse_qsl
from internal.auth.oidc_challenge import _token
from internal.runtime.ga4_native_consent_profile import compile_action
from internal.runtime.ga4_core_consent import GA4ConsentOperator, PendingConsent, VerifiedConsentMetadata, ISSUER, CLIENT, REDIRECT, PURPOSE, STATUS

ORIGIN="https://consent.smarton.4you-tech.com"
HOST="consent.smarton.4you-tech.com"
COOKIE="__Host-smarton-ga4-consent-review"
MAX_AGE=240
UUID=re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
HEADERS=(("Cache-Control","no-store"),("Referrer-Policy","no-referrer"),
 ("Content-Security-Policy","default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
 ("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"))
@dataclass(repr=False,slots=True)
class Browser:
    token:str
    csrf:str
    expires:float
    pending:PendingConsent|None=None
    phase:str="DISPLAYED"

def _reply(start,status,body=b"",headers=()):
    start(status,[*HEADERS,("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(body))),*headers])
    return [body]

def _fields(raw,maximum):
    if type(raw) is not str or not 0<len(raw)<=4096 or re.search(r"%(?![0-9a-fA-F]{2})",raw):
        raise ValueError()
    pairs=parse_qsl(raw,strict_parsing=True,keep_blank_values=True,max_num_fields=maximum,errors="strict")
    result=dict(pairs)
    if len(result)!=len(pairs):raise ValueError()
    return result

def _cookie(env):
    raw=env.get("HTTP_COOKIE","")
    if type(raw) is not str or len(raw)>4096:return None
    # Dedicated origin: reject duplicates, foreign cookies and ambiguous parsing.
    if not raw:return None
    if ";" in raw:return None
    jar=SimpleCookie();jar.load(raw)
    if set(jar)!={COOKIE}:return None
    token=jar[COOKIE].value
    return token if _token(token) else None

class GA4ConsentSurfaceReview:
    """Single in-memory fixture ceremony, never a general HTTP/public service.

    No raw code, verifier, access token or consent metadata in HTTP output.
    The one typed metadata receipt is only available to the trusted test caller.
    Restart or ambiguous completion fails closed; durable SQL consumes action.
    """
    def __init__(self,operator,*,clock=time.monotonic,native_scope=None):
        # Require the exact existing fixture identity and dedicated client.
        if (os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("CORE_CONSENT_SURFACE_REVIEW")!="yes"
            or type(operator) is not GA4ConsentOperator or operator._tenant!="Lale" or operator._subject!="Okur"
            or operator._policy.issuer!=ISSUER or operator._policy.client_id!=CLIENT
            or type(operator.action) is not bytes or len(operator.action)!=32):
            raise ValueError("consent surface review unavailable")
        self._presentation=None
        if native_scope is None:
            if set(operator._policy.bindings)!={"fixture-presence"}:
                raise ValueError("consent fixture identity unavailable")
        else:
            if os.environ.get("CORE_CONSENT_NATIVE_REVIEW")!="yes" or type(native_scope) is not tuple or len(native_scope)!=3:
                raise ValueError("native consent review unavailable")
            fields,scope,generation=native_scope
            action,presentation,_=compile_action(fields,scope,operator._policy,operator._db.peer,generation)
            if action!=operator.action:
                raise ValueError("native consent scope mismatch")
            self._presentation=presentation
        self._op=operator;self._clock=clock;self._lock=Lock();self._browser=None;self.receipt=None
    def _live(self,env):
        b=self._browser;token=_cookie(env)
        return b if b is not None and self._clock()<b.expires and token is not None and hmac.compare_digest(token,b.token) else None
    def _page(self,b):
        # Fixed action label and exact operator action commitment, no customer
        # identifiers, no claim of Google consent or model authorization.
        html=("<!doctype html><html lang='en'><meta charset='utf-8'><title>GA4 read-only consent review</title>"
              "<h1>GA4 read-only sessions consent</h1><p>Approve the independently reviewed exact GA4 property scope "
              "for read-only aggregate session reporting. No settings or campaign changes, publication, advertising spend, "
              "or Google request is authorized by this page. The separate consent identity provider must authenticate "
              "and explicitly attest your approval before this review can record verified delegation.</p>"+
              ("<p>"+escape(self._presentation)+"</p>" if self._presentation is not None else "")+
              "<p>Action SHA-256: <code>"+self._op.action.hex()+"</code></p>"
              "<form method='post' action='/ga4/approve'>"
              "<input type='hidden' name='action' value='"+self._op.action.hex()+"'>"
              "<input type='hidden' name='csrf' value='"+escape(b.csrf,quote=True)+"'>"
              "<button type='submit' name='decision' value='approve'>Continue to consent identity provider</button>"
              "</form></html>")
        return html.encode()
    def __call__(self,env,start):
        try:
            if (env.get("wsgi.url_scheme")!="https" or env.get("HTTP_HOST")!=HOST
                or any(k in env for k in ("HTTP_AUTHORIZATION","HTTP_FORWARDED","HTTP_X_FORWARDED_HOST","HTTP_X_FORWARDED_PROTO","HTTP_TRANSFER_ENCODING"))
                or env.get("HTTP_ORIGIN") not in (None,ORIGIN)):
                return _reply(start,"403 Forbidden")
            path=env.get("PATH_INFO");method=env.get("REQUEST_METHOD");query=env.get("QUERY_STRING","")
            if path=="/ga4" and method=="GET" and not query:
                if env.get("HTTP_SEC_FETCH_SITE") not in ("same-origin","none"):return _reply(start,"403 Forbidden")
                with self._lock:
                    b=self._live(env)
                    if b is None:
                        if self._browser is not None or env.get("HTTP_COOKIE"):return _reply(start,"409 Conflict")
                        b=Browser(secrets.token_urlsafe(32),secrets.token_urlsafe(32),self._clock()+MAX_AGE)
                        self._browser=b
                    if b.phase!="DISPLAYED":return _reply(start,"409 Conflict")
                    cookie=f"{COOKIE}={b.token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={MAX_AGE}"
                    return _reply(start,"200 OK",self._page(b),(("Set-Cookie",cookie),))
            if path=="/ga4/approve" and method=="POST" and not query:
                if (env.get("HTTP_ORIGIN")!=ORIGIN or env.get("HTTP_SEC_FETCH_SITE")!="same-origin"
                    or env.get("CONTENT_TYPE")!="application/x-www-form-urlencoded"):return _reply(start,"403 Forbidden")
                n=env.get("CONTENT_LENGTH","")
                if type(n) is not str or not re.fullmatch(r"[1-9][0-9]{0,3}",n) or int(n)>1024:return _reply(start,"400 Bad Request")
                raw=env["wsgi.input"].read(int(n))
                if type(raw) is not bytes or len(raw)!=int(n):return _reply(start,"400 Bad Request")
                form=_fields(raw.decode("ascii"),3)
                with self._lock:
                    b=self._live(env)
                    if b is None or b.phase!="DISPLAYED" or set(form)!={"action","csrf","decision"} or form["decision"]!="approve" or not hmac.compare_digest(form["csrf"],b.csrf) or form["action"]!=self._op.action.hex():
                        return _reply(start,"403 Forbidden")
                    b.phase="BURNED"  # Any uncertain transition must not retry.
                    result=self._op.begin()
                    if result is None:return _reply(start,"503 Service Unavailable")
                    pending,url=result
                    if type(pending) is not PendingConsent or pending.action!=self._op.action or not url.startswith(ISSUER+"/protocol/openid-connect/auth?"):
                        return _reply(start,"503 Service Unavailable")
                    b.pending=pending;b.phase="PENDING"
                    return _reply(start,"303 See Other",headers=(("Location",url),))
            if path=="/ga4/callback" and method=="GET":
                args=_fields(query,4);fields=set(args)
                if fields not in ({"state","code","iss"},{"state","code","iss","session_state"}) or args["iss"]!=ISSUER or ("session_state" in args and (UUID.fullmatch(args["session_state"]) is None if self._presentation is None else re.fullmatch(r"[!-~]{1,256}",args["session_state"]) is None)):
                    return _reply(start,"403 Forbidden")
                if not _token(args["state"]) or not re.fullmatch(r"[!-~]{1,2048}",args["code"]):return _reply(start,"403 Forbidden")
                with self._lock:
                    b=self._live(env)
                    if b is None or b.phase!="PENDING" or type(b.pending) is not PendingConsent or not hmac.compare_digest(args["state"],b.pending.state):
                        return _reply(start,"403 Forbidden")
                    pending=b.pending;b.pending=None;b.phase="BURNED"
                result=self._op.complete(pending,state=args["state"],code=args["code"])
                if (type(result) is not VerifiedConsentMetadata or result.action_sha256!=self._op.action
                    or result.status!=STATUS or result.execution_authorized is not False):
                    return _reply(start,"403 Forbidden")
                with self._lock:self.receipt=result
                return _reply(start,"200 OK",b"<p>Verified fixture delegation. Collection remains disabled.</p>",
                    (("Set-Cookie",COOKIE+"=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"),))
            return _reply(start,"404 Not Found")
        except (ValueError,UnicodeError,KeyError,TypeError):return _reply(start,"400 Bad Request")
        except Exception:return _reply(start,"503 Service Unavailable")
