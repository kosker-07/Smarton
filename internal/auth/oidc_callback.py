"""Server-owned authorization-code coordinator; no routes or network adapter.

Raw state/nonce/PKCE is only ephemeral process memory or an authenticated
encrypted short-lived HttpOnly cookie. Durable challenge storage remains
digest-only. External token exchange must be separately trusted and bounded.
"""
from dataclasses import dataclass
from hashlib import sha256
from urllib.parse import urlsplit
import base64
import hmac
import json
import re
import secrets
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from .oidc_challenge import AuthorizationChallenge, ClaimedChallenge, PostgresAuthorizationChallenges
from .oidc_identity import OIDCIdentityVerifier
from .session import VerifiedIdentity

_COOKIE="__Host-smarton-oidc"
_TOKEN=re.compile(r"[A-Za-z0-9_-]{43}",re.ASCII)
_REF=re.compile(r"[A-Za-z0-9_-]{1,96}",re.ASCII)
_B64=re.compile(r"[A-Za-z0-9_-]{1,1024}",re.ASCII)
_CODE=re.compile(r"[!-~]{1,2048}",re.ASCII)
_PATH=re.compile(r"/[A-Za-z0-9_/-]{1,160}",re.ASCII)
_CLEAR=_COOKIE+"=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"

def _token(value): return type(value) is str and _TOKEN.fullmatch(value) is not None

def _json(value): return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def _encode(value): return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")

def _decode(value):
    if type(value) is not str or not _B64.fullmatch(value): raise ValueError("cookie")
    blob=base64.b64decode(value+"="*(-len(value)%4),altchars=b"-_",validate=True)
    if _encode(blob)!=value: raise ValueError("cookie")
    return blob

def _origin(value):
    # Conservative canonical ASCII HTTPS host[:port], no userinfo/path/query.
    if (type(value) is not str or not 1<=len(value)<=255
        or not re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]{1,5})?",value,re.ASCII)):
        return False
    try:
        p=urlsplit(value)
        labels=p.hostname.split(".")
        return (all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label,re.ASCII) for label in labels)
                and (p.port is None or 1<=p.port<=65535)
                and (p.port is None or str(p.port)==p.netloc.rsplit(":",1)[1]))
    except (AttributeError,ValueError):
        return False

@dataclass(frozen=True,slots=True,repr=False)
class AuthorizationStart:
    state: str
    nonce: str
    code_challenge: str
    code_challenge_method: str
    redirect_uri: str
    set_cookie: str

@dataclass(frozen=True,slots=True,repr=False)
class ExchangeRequest:
    """Trusted adapter input; never log these values, including code/verifier."""
    provider_ref: str
    code: str
    pkce_verifier: str
    redirect_uri: str

@dataclass(frozen=True,slots=True,repr=False)
class ExchangeResult:
    id_token: str

@dataclass(frozen=True,slots=True,repr=False)
class CallbackResult:
    """Trusted server result only. No public HTTP response serialization."""
    session_token: str | None
    clear_cookie: str = _CLEAR

class AuthorizationCoordinator:
    """Fixed provider, policy, origin and cookie key from trusted composition.

    Browser binding is obtained from a previously verified, server-owned
    pre-login session, never an arbitrary request field or query parameter.
    Request origin is derived from the verified server route, not an
    unvalidated client Host/Forwarded header. Cookie value is already parsed
    once by a future trusted HTTP boundary.
    """
    def __init__(self, challenges, *, cookie_key, origin, callback_path, provider_ref,
                 issuer, audience, keys, bindings, mfa_acr, exchange, issue_session,
                 clock=time.time, challenge_ttl=300, session_ttl=300,
                 max_auth_age=300, max_token_age=600):
        if (not isinstance(challenges,PostgresAuthorizationChallenges)
            or type(cookie_key) is not bytes or len(cookie_key)!=32
            or not _origin(origin) or type(callback_path) is not str or not _PATH.fullmatch(callback_path)
            or "//" in callback_path
            or type(provider_ref) is not str or not _REF.fullmatch(provider_ref)
            or any(not callable(x) for x in (exchange,issue_session,clock))
            or type(challenge_ttl) is not int or not 1<=challenge_ttl<=600
            or type(session_ttl) is not int or not 1<=session_ttl<=900):
            raise ValueError("callback configuration")
        # Validate and snapshot the exact reviewed verifier's fixed policy.
        OIDCIdentityVerifier(issuer=issuer,audience=audience,keys=keys,bindings=bindings,
            mfa_acr=mfa_acr,redeem_nonce=lambda _:False,clock=clock,
            max_auth_age=max_auth_age,max_token_age=max_token_age)
        self._policy=dict(issuer=issuer,audience=audience,keys=dict(keys),bindings=dict(bindings),
                          mfa_acr=frozenset(mfa_acr),clock=clock,max_auth_age=max_auth_age,max_token_age=max_token_age)
        # Bind cookies to actual verifier policy as well as its operator's
        # opaque revision reference, so rotation/remapping invalidates old state.
        key_pins={kid:sha256(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).hexdigest()
                  for kid,key in keys.items()}
        binding_pins={sub:[v.tenant,v.subject] for sub,v in bindings.items()}
        self._policy_pin=sha256(_json([issuer,audience,key_pins,binding_pins,sorted(mfa_acr),max_auth_age,max_token_age,challenge_ttl,session_ttl])).hexdigest()
        self._challenges=challenges;self._cipher=AESGCM(cookie_key)
        self._origin=origin;self._redirect=origin+callback_path;self._provider=provider_ref
        self._exchange=exchange;self._issue=issue_session;self._clock=clock
        self._challenge_ttl=challenge_ttl;self._session_ttl=session_ttl

    def _now(self):
        value=self._clock()
        if type(value) not in (int,float) or not 0<value<2**53: raise ValueError("clock")
        return int(value)

    def _aad(self,binding):
        return _json(["smarton-oidc-cookie-v1",self._origin,self._redirect,self._provider,self._policy_pin,binding])

    def begin(self,*,browser_binding,request_origin):
        try:
            if type(request_origin) is not str or request_origin!=self._origin or not _token(browser_binding): return None
            c=self._challenges.begin(self._provider,browser_binding,ttl=self._challenge_ttl)
            if type(c) is not AuthorizationChallenge or not all(map(_token,(c.state,c.nonce,c.pkce_verifier))):
                return None
            if len({c.state,c.nonce,c.pkce_verifier})!=3: return None
            now=self._now()
            payload=_json({"v":1,"issued":now,"expires":now+self._challenge_ttl,
                           "state":c.state,"nonce":c.nonce,"verifier":c.pkce_verifier})
            nonce=secrets.token_bytes(12)
            value=_encode(nonce+self._cipher.encrypt(nonce,payload,self._aad(browser_binding)))
            cookie=f"{_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={self._challenge_ttl}"
            return AuthorizationStart(c.state,c.nonce,c.code_challenge,"S256",self._redirect,cookie)
        except Exception:
            return None

    def callback(self,*,browser_binding,request_origin,cookie_value,state,code):
        """Fail closed on every error; never retry exchange or token issuance."""
        denied=CallbackResult(None)
        try:
            if (type(request_origin) is not str or request_origin!=self._origin or not _token(browser_binding) or not _token(state)
                or type(code) is not str or not _CODE.fullmatch(code)):
                return denied
            envelope=_decode(cookie_value)
            if not 29<=len(envelope)<=768:return denied
            nonce,encryption=envelope[:12],envelope[12:]
            payload=json.loads(self._cipher.decrypt(nonce,encryption,self._aad(browser_binding)))
            if (type(payload) is not dict or payload.keys()!={"v","issued","expires","state","nonce","verifier"}
                or type(payload["v"]) is not int or payload["v"]!=1
                or type(payload["issued"]) is not int or type(payload["expires"]) is not int
                or not 1<=payload["expires"]-payload["issued"]<=self._challenge_ttl
                or not payload["issued"]<=self._now()<payload["expires"]
                or not all(_token(payload[k]) for k in ("state","nonce","verifier"))
                or not hmac.compare_digest(payload["state"],state)):
                return denied
            # Atomic durable claim before any external adapter or verifier call.
            claim=self._challenges.claim(self._provider,browser_binding,state=state,
                              expected_nonce=payload["nonce"],pkce_verifier=payload["verifier"])
            if (type(claim) is not ClaimedChallenge or not _token(claim.expected_nonce)
                or not hmac.compare_digest(claim.expected_nonce,payload["nonce"])
                or not callable(claim.redeem_nonce)):
                return denied
            result=self._exchange(ExchangeRequest(self._provider,code,payload["verifier"],self._redirect))
            if type(result) is not ExchangeResult or type(result.id_token) is not str:return denied
            identity=OIDCIdentityVerifier(**self._policy,redeem_nonce=claim.redeem_nonce).verify(
                result.id_token,expected_nonce=claim.expected_nonce)
            if type(identity) is not VerifiedIdentity or identity.mfa is not True:return denied
            # This is the trusted existing session issuer, not a model/user
            # supplied callback. Do not return ID token, verifier or identity.
            session=self._issue(identity,self._session_ttl)
            return CallbackResult(session) if _token(session) else denied
        except Exception:
            return denied
