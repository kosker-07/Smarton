"""WSGI boundary for the W07 API; no customer identity provider is bundled.

A trusted, server-side session verifier supplies Context only after checking
identity, membership, MFA, expiry and revocation. Never deserialize Context
from request data. The composition must terminate TLS at its approved edge.
"""
from dataclasses import dataclass
from http import HTTPStatus
import json
import re
from typing import Callable

from .service import Context, Response, Service

_MAX_BODY = 16 * 1024
_BEARER = re.compile(r"Bearer ([A-Za-z0-9._~+/=-]{16,512})", re.I | re.ASCII)
_DECIMAL = re.compile(r"0|[1-9][0-9]{0,4}", re.ASCII)
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SPOOF = (
    "HTTP_X_TENANT", "HTTP_X_TENANT_ID", "HTTP_X_SUBJECT",
    "HTTP_X_USER", "HTTP_X_USER_ID", "HTTP_X_MFA", "HTTP_X_CAN_SUBMIT",
    "HTTP_X_FORWARDED_USER", "HTTP_X_FORWARDED_EMAIL",
    "HTTP_X_GRANT", "HTTP_X_GRANT_ID", "HTTP_X_GRANT_GENERATION", "HTTP_X_BUDGET_GRANT", "HTTP_X_BUDGET_SCOPE",
)
_VAULT_ROUTES = frozenset(("/v1/admin/provider-key/rotate","/v1/admin/provider-key/cap","/v1/admin/provider-key/revoke","/v1/admin/provider-key/status"))
_SERVICE_ROUTES = ("/health", "/ready", "/v1/jobs", "/v1/jobs/status")
_ALLOWED_STATUS = frozenset({200, 202, 400, 401, 403, 404, 405, 409, 503})


class BadInput(Exception):
    pass


def _unique(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise BadInput()
    return result


def _bad_constant(_value):
    raise BadInput()


def _decode_body(environ, method):
    if environ.get("HTTP_TRANSFER_ENCODING"):
        raise BadInput()  # reject ambiguous framing at the trusted edge
    raw = environ.get("CONTENT_LENGTH") or "0"
    if type(raw) is not str or not _DECIMAL.fullmatch(raw):
        raise BadInput()
    length = int(raw)
    if length > _MAX_BODY or (length and method != "POST"):
        raise BadInput()
    if not length:
        return None
    media = environ.get("CONTENT_TYPE", "")
    if type(media) is not str or media.lower() not in (
            "application/json", "application/json; charset=utf-8"):
        raise BadInput()
    try:
        body = environ["wsgi.input"].read(length)
        if type(body) is not bytes or len(body) != length:
            raise BadInput()
        return json.loads(body.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=_bad_constant)
    except (UnicodeError, ValueError, KeyError, OSError, RecursionError):
        raise BadInput() from None


def _path(environ):
    # PEP 3333 transports raw URI bytes in ISO-8859-1 strings.
    raw = environ.get("PATH_INFO")
    query = environ.get("QUERY_STRING", "")
    if (type(raw) is not str or type(query) is not str or query or
            not raw.startswith("/") or len(raw) > 2048):
        raise BadInput()
    try:
        path = raw.encode("latin-1").decode("utf-8")
    except UnicodeError:
        raise BadInput() from None
    if any(c in path for c in ("?", "#", "%", "\\")) or _CONTROL.search(path):
        raise BadInput()
    return path


@dataclass(frozen=True, slots=True)
class HttpBoundary:
    service: Service
    verify_session: Callable[[str], Context | None]
    allowed_origin: str

    def __post_init__(self):
        if (type(self.service) is not Service or not callable(self.verify_session)
                or type(self.allowed_origin) is not str
                or not self.allowed_origin.startswith("https://")
                or "/" in self.allowed_origin[8:]
                or "@" in self.allowed_origin or _CONTROL.search(self.allowed_origin)):
            raise ValueError("invalid server composition")

    def _dispatch(self, environ):
        method = environ.get("REQUEST_METHOD")
        if not isinstance(method, str) or not re.fullmatch("[A-Z]{1,16}", method):
            return Response(400)
        try:
            path = _path(environ)
            body = _decode_body(environ, method)
        except BadInput:
            return Response(400)
        origin = environ.get("HTTP_ORIGIN")
        if origin is not None and origin != self.allowed_origin:
            return Response(403)
        if any(name in environ for name in _SPOOF):
            return Response(400)
        if path in ("/health", "/ready"):
            return self.service.handle(None, method, path, body=body)
        if path in _VAULT_ROUTES:
            from internal.vault.customer_keys import valid_binding
            if not valid_binding(environ.get("smarton.vault_binding")):return Response(403)
        if path not in _SERVICE_ROUTES and path not in _VAULT_ROUTES and not path.startswith(("/v1/snapshots/","/v1/budgets/")):
            return Response(404)
        header = environ.get("HTTP_AUTHORIZATION")
        match = _BEARER.fullmatch(header) if type(header) is str else None
        if not match:
            return Response(401)
        try:
            # Opaque token only; all tenant/subject/permission fields are
            # returned by independently trusted session storage, never headers.
            context = self.verify_session(match.group(1))
        except Exception:
            return Response(503)
        if type(context) is not Context:
            return Response(401)
        result=self.service.handle(context,method,path,body=body,vault_binding=environ.get("smarton.vault_binding")) if path in _VAULT_ROUTES else self.service.handle(context,method,path,body=body)
        if path.startswith("/v1/budgets/") and result.status==200:
            # No response if the same session was revoked or its trusted
            # context changed during the budget transaction.
            try:current=self.verify_session(match.group(1))
            except Exception:return Response(503)
            if type(current) is not Context:return Response(401)
            if current!=context or current.mfa is not True:return Response(403)
        return result

    def __call__(self, environ, start_response):
        try:
            response = self._dispatch(environ)
            if type(response) is not Response or response.status not in _ALLOWED_STATUS:
                raise ValueError("invalid service response")
            payload = json.dumps(response.body, ensure_ascii=False,
                                 allow_nan=False, separators=(",", ":")).encode("utf-8")
        except Exception:
            response = Response(503)
            payload = b"{}"
        # Do not forward arbitrary headers or diagnostics from adapters.
        status = f"{response.status} {HTTPStatus(response.status).phrase}"
        start_response(status, [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Length", str(len(payload))),
        ])
        return [payload]
