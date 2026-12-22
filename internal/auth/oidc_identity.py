"""Narrow OIDC ID-token verifier for a server-owned MFA callback.

No HTTP endpoints, discovery, key downloads, client session or real provider
configuration. Call only after the trusted authorization-code callback has
validated state, PKCE and token exchange; nonce redemption is injected and
must be atomic/durable in production. Provider policy and membership mapping
are server-owned and never sourced from the incoming HTTP request.
"""
from dataclasses import dataclass
from types import MappingProxyType
from urllib.parse import urlsplit
import base64
import hmac
import json
import re
import time

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from .session import VerifiedIdentity

_SAFE = re.compile(r"[A-Za-z0-9_-]{1,128}", re.ASCII)
_COMPACT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", re.ASCII)
_REQUIRED = ("iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr")


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate token member")
    return obj


def _segment(segment):
    data = base64.b64decode(segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(data).decode("ascii").rstrip("=") != segment:
        raise ValueError("non-canonical token segment")
    return data


def _object(segment):
    obj = json.loads(_segment(segment).decode("utf-8"), object_pairs_hook=_unique,
                     parse_constant=lambda _: (_ for _ in ()).throw(ValueError("token constant")))
    if type(obj) is not dict:
        raise ValueError("invalid token object")
    return obj


def _label(value, maximum=256):
    return type(value) is str and 0 < len(value) <= maximum and bool(value.strip()) and all(ord(c) >= 32 and not 127 <= ord(c) <= 159 for c in value)


@dataclass(frozen=True, slots=True, repr=False)
class SubjectBinding:
    tenant: str
    subject: str

    def __post_init__(self):
        if not (_label(self.tenant) and _label(self.subject)):
            raise ValueError("invalid binding")


class OIDCIdentityVerifier:
    """Verify an RS256 ID token and map the provider's sub to a local identity.

    Keys and MFA ACR values must be explicitly vetted and supplied by the
    trusted configuration owner. Reject header-supplied key material, foreign
    issuer/audience, multi-audience tokens, stale MFA, replayed nonce, and
    unmapped accounts. All failure outputs are indistinguishable None.
    """
    def __init__(self, *, issuer, audience, keys, bindings, mfa_acr, redeem_nonce,
                 clock=time.time, max_auth_age=300, max_token_age=600):
        if not _label(issuer, 1024) or not _label(audience, 512):
            raise ValueError("invalid provider policy")
        parsed = urlsplit(issuer)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("invalid issuer")
        if (type(keys) is not dict or not 1 <= len(keys) <= 32 or
            any(type(k) is not str or not _SAFE.fullmatch(k) or not isinstance(v, RSAPublicKey) or v.key_size < 2048
                for k, v in keys.items()) or type(bindings) is not dict or not bindings or
            any(not _label(k) or type(v) is not SubjectBinding for k, v in bindings.items()) or
            type(mfa_acr) not in (set, frozenset) or not mfa_acr or any(not _label(v) for v in mfa_acr) or
            not callable(redeem_nonce) or not callable(clock) or
            type(max_auth_age) is not int or not 1 <= max_auth_age <= 900 or
            type(max_token_age) is not int or not 1 <= max_token_age <= 900):
            raise ValueError("invalid provider policy")
        self._issuer, self._audience = issuer, audience
        self._keys, self._bindings = MappingProxyType(dict(keys)), MappingProxyType(dict(bindings))
        self._mfa_acr, self._redeem, self._clock = frozenset(mfa_acr), redeem_nonce, clock
        self._max_auth_age, self._max_token_age = max_auth_age, max_token_age

    def verify(self, token, *, expected_nonce):
        try:
            if (type(token) is not str or len(token) > 16384 or not _COMPACT.fullmatch(token) or
                type(expected_nonce) is not str or not 32 <= len(expected_nonce) <= 128 or not _SAFE.fullmatch(expected_nonce)):
                return None
            header64, payload64, signature64 = token.split(".")
            _segment(signature64)
            header, raw = _object(header64), _object(payload64)
            if (set(header) - {"alg", "kid", "typ"} or header.get("alg") != "RS256" or
                ("typ" in header and header["typ"] != "JWT") or type(header.get("kid")) is not str):
                return None
            key = self._keys.get(header["kid"])
            if key is None or any(k not in raw for k in _REQUIRED):
                return None
            # The library verifies the signature and registered claims. Exact
            # type/freshness/nonce/MFA tests below enforce the tighter project policy.
            claims = jwt.decode(token, key, algorithms=["RS256"], issuer=self._issuer,
                                audience=self._audience, options={"require": list(_REQUIRED)})
            if claims != raw or claims["iss"] != self._issuer:
                return None
            aud = claims["aud"]
            if not (aud == self._audience or (type(aud) is list and aud == [self._audience])):
                return None
            if "azp" in claims and claims["azp"] != self._audience:
                return None
            if not _label(claims["sub"]) or type(claims["nonce"]) is not str or not hmac.compare_digest(claims["nonce"], expected_nonce):
                return None
            now = self._clock()
            if type(now) not in (int, float) or not 0 < now < 2**53:
                return None
            exp, iat, auth = (claims[k] for k in ("exp", "iat", "auth_time"))
            if (not all(type(t) is int and 0 < t < 2**53 for t in (exp, iat, auth)) or
                not auth <= iat <= now < exp or now-auth > self._max_auth_age or
                exp-iat > self._max_token_age or now-iat > self._max_token_age):
                return None
            if "nbf" in claims and (type(claims["nbf"]) is not int or not 0 < claims["nbf"] <= now):
                return None
            acr, amr = claims["acr"], claims["amr"]
            if (type(acr) is not str or acr not in self._mfa_acr or type(amr) is not list or
                not 1 <= len(amr) <= 16 or any(not _label(x, 64) for x in amr) or
                len(set(amr)) != len(amr) or "mfa" not in amr):
                return None
            binding = self._bindings.get(claims["sub"])
            if binding is None:
                return None
            # This callback must atomically consume the previously persisted
            # server authorization transaction's nonce. False/error = reject.
            if self._redeem(expected_nonce) is not True:
                return None
            return VerifiedIdentity(binding.tenant, binding.subject, True)
        except Exception:
            return None
