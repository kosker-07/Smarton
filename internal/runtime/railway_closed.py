"""Railway closed customer screen; not production identity or provider readiness.

The genuine customer WSGI runtime is used. No request can reach its customer
APIs, callbacks, identity, provider, queue or spend routes. The only admitted
configuration is the exact no-database closed mode. This is not a ready service.
"""
import os
import re
from urllib.parse import urlsplit

_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", re.ASCII)
_HEALTH_HOST = "healthcheck.railway.app"
_SECURITY = (("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
             ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
             ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY"))


def _fixed(start, status, *, location=None):
    headers = [*_SECURITY, ("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", "0")]
    if location is not None:
        headers.append(("Location", location))
    start(status, headers)
    return [b""]


class ClosedRailwayBoundary:
    def __init__(self, runtime, *, origin, assets):
        parsed = urlsplit(origin)
        host = parsed.hostname
        if (not host or not _HOST.fullmatch(host) or ".." in host or origin != "https://" + host
                or host == _HEALTH_HOST):
            raise ValueError("closed origin")
        if not callable(runtime) or not all(type(a) is str and a.startswith("/customer/") for a in assets):
            raise ValueError("closed runtime")
        self._host = host
        self._runtime = runtime
        self._assets = frozenset(assets)

    def __call__(self, env, start):
        path = env.get("PATH_INFO")
        method = env.get("REQUEST_METHOD")
        host = env.get("HTTP_HOST")
        # No proxy assertion is used to select a principal or enable HTTPS
        # semantics. Healthcheck host is only admitted for liveness.
        if host != self._host and not (host == _HEALTH_HOST and path == "/health"):
            return _fixed(start, "421 Misdirected Request")
        if method not in ("GET", "HEAD"):
            return _fixed(start, "405 Method Not Allowed")
        if env.get("QUERY_STRING") or env.get("CONTENT_LENGTH") not in (None, "", "0") or env.get("HTTP_TRANSFER_ENCODING") or env.get("CONTENT_TYPE"):
            return _fixed(start, "400 Bad Request")
        # Runtime auth is deliberately unreachable even for supplied cookies
        # or spoofed authorization headers. Do not forward any identity.
        if any(env.get(k) for k in ("HTTP_COOKIE", "HTTP_AUTHORIZATION", "HTTP_X_SMARTON_SESSION_VIEW")):
            return _fixed(start, "503 Service Unavailable")
        if path == "/":
            return _fixed(start, "308 Permanent Redirect", location="/customer/")
        if path not in self._assets and path not in ("/customer", "/health", "/ready"):
            return _fixed(start, "503 Service Unavailable")
        forwarded = {k:v for k,v in env.items() if k not in ("HTTP_FORWARDED", "HTTP_X_REAL_IP") and not k.startswith("HTTP_X_FORWARDED_")}
        # Use the real closed runtime's readiness response, but never let a
        # future accidental readiness success publish a false ready state.
        def closed_start(status, headers, exc_info=None):
            if path == "/ready" and status != "503 Service Unavailable":
                raise RuntimeError("unexpected closed readiness")
            headers = [*headers, ("Strict-Transport-Security", "max-age=31536000")]
            return start(status, headers, exc_info) if exc_info is not None else start(status, headers)
        return self._runtime(forwarded, closed_start)


def validate_closed_env(env):
    allowed = {"SMARTON_RAILWAY_CLOSED", "SMARTON_ORIGIN"}
    if (set(k for k in env if k.startswith("SMARTON_")) != allowed or
            any(k.startswith(("PG", "DATABASE_", "OPENAI_", "HIGGSFIELD_")) for k in env) or
            env.get("SMARTON_RAILWAY_CLOSED") != "1" or env.get("PORT", "8080") != "8080"):
        raise ValueError("closed Railway configuration")


def create_application():
    try:
        from internal.runtime.customer import _ASSETS, ConnectionFactories, CustomerRuntime
        from internal.runtime.launch import UnconfiguredIdentityRuntime
        validate_closed_env(os.environ)
        def unavailable():
            # This is no database, not a fake database. No fallback or data.
            raise RuntimeError("closed database unavailable")
        runtime = UnconfiguredIdentityRuntime(CustomerRuntime(
            ConnectionFactories(**{r:unavailable for r in ConnectionFactories.__dataclass_fields__}),
            expected_database="smarton", allowed_origin=os.environ["SMARTON_ORIGIN"],
            identity_provider_ready=None))
        return ClosedRailwayBoundary(runtime, origin=os.environ["SMARTON_ORIGIN"], assets=_ASSETS)
    except Exception:
        raise RuntimeError("SMARTon Railway closed runtime rejected") from None
