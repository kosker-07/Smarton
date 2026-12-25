"""Verify the exact configured Firebase-linked GA4 app stream via Admin GET.

Isolated, default-disabled setup evidence. Never proves metrics or enables an
unapproved binding. Production integration must additionally require the live
receipt/grant checks and use the same binding/credential generation. No list,
mutation, redirects, browser credentials or data supplied by a customer/model.
"""
from dataclasses import dataclass
from hashlib import sha256
import http.client
import os
import re
import socket
import ssl
import time
from threading import Timer

from internal.contracts.service import Context
from internal.contracts.provider_response import json_body_length, verified_body
from internal.connectors.ga4_live import Binding, ScopedToken, SCOPE, GoogleServiceAccountTokens
from internal.connectors.marketing_reports import GOOGLE, _binding_ok, _body
from internal.connectors.read_broker import Grant

HOST = "analyticsadmin.googleapis.com"
MAX_RESPONSE = 32768
_PATH = re.compile(r"/v1beta/properties/[0-9]{1,20}/dataStreams/[0-9]{1,20}", re.ASCII)
_TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]{20,4096}", re.ASCII)
_REF = re.compile(r"[A-Za-z0-9_-]{1,96}", re.ASCII)
_STREAMS = {
    "Android": ("ANDROID_APP_DATA_STREAM", "androidAppStreamData", "packageName"),
    "iOS": ("IOS_APP_DATA_STREAM", "iosAppStreamData", "bundleId"),
}
_TOP = {"name", "type", "displayName", "createTime", "updateTime"}
_UNIONS = {"androidAppStreamData", "iosAppStreamData", "webStreamData"}


def _deny():
    raise ValueError("GA4 stream setup unavailable")


@dataclass(frozen=True, repr=False)
class StreamSetupProof:
    binding_sha256: bytes
    grant_generation: int
    credential_sha256: bytes
    credential_generation: int
    request_sha256: bytes
    response_sha256: bytes
    observed_at: int
    fixed_transport: bool  # fixture transport cannot attest a real provider


def _fixed_get(path, token, *, before_send=None):
    """Fixed TLS host, no body, no redirects, bounded response and read time."""
    if type(path) is not str or not _PATH.fullmatch(path) or type(token) is not str or not _TOKEN.fullmatch(token):
        _deny()
    conn = http.client.HTTPSConnection(HOST, 443, timeout=10, context=ssl.create_default_context())
    timer = monitor = response = None
    try:
        conn.connect()
        if conn.sock is None:
            _deny()
        monitor = socket.socket(fileno=os.dup(conn.sock.fileno()))
        deadline = time.monotonic()+10
        def interrupt():
            try:
                monitor.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        timer = Timer(10, interrupt)
        timer.daemon = True
        timer.start()
        if before_send is not None and (not callable(before_send) or before_send() is not True):
            _deny()
        if time.monotonic() >= deadline:
            _deny()
        conn.request("GET", path, headers={
            "Authorization": "Bearer "+token,
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        })
        response = conn.getresponse()
        if response.status != 200:
            _deny()
        size = json_body_length(response, MAX_RESPONSE)
        raw = response.read(MAX_RESPONSE+1)
        if time.monotonic() >= deadline:
            _deny()
        return verified_body(raw, size, MAX_RESPONSE)
    finally:
        if timer is not None:
            timer.cancel()
        if monitor is not None:
            monitor.close()
        try:
            if response is not None:
                response.close()
        finally:
            conn.close()


def _validate_response(raw, inventory, resource):
    """Google's DataStream resource identifies property/stream/type/app exactly."""
    body = _body(raw)  # strict JSON, size and duplicate-key checks shared with Data API
    kind, field, app_key = _STREAMS[inventory.platform]
    if (set(body)-(_TOP|{field}) or body.get("name") != resource
            or body.get("type") != kind or set(body)&_UNIONS != {field}
            or any(k in body and type(body[k]) is not str for k in ("displayName","createTime","updateTime"))):
        _deny()
    value = body.get(field)
    if (type(value) is not dict or set(value) != {"firebaseAppId", app_key}
            or value.get("firebaseAppId") != inventory.firebase_app_id
            or value.get(app_key) != inventory.app_id):
        _deny()


class GA4AdminStreamVerifier:
    """Trusted startup-only verifier, never a public request router.

    source_authorizer must be the same current DB authority used by the GA4
    report broker. It is checked before resolving a credential, before sending
    the GET, and before returning the proof. The receiver must still recheck
    current authorization when consuming the proof; it is not a durable grant.
    """
    def __init__(self, token_resolver, source_authorizer, *, enabled=False, transport=None, clock=time.time):
        if not callable(token_resolver) or not callable(source_authorizer) or not callable(clock) or (transport is not None and not callable(transport)):
            _deny()
        self._resolver = token_resolver
        self._authorize = source_authorizer
        self._transport = transport or _fixed_get
        self._clock = clock
        self.enabled = enabled is True
        self.actual_transport = transport is None

    def verify(self, context, binding, grant):
        try:
            if (not self.enabled or type(context) is not Context or context.mfa is not True
                    or type(binding) is not Binding or type(grant) is not Grant
                    or type(binding.credential_ref) is not str or not _REF.fullmatch(binding.credential_ref)
                    or type(binding.credential_generation) is not int or not 1<=binding.credential_generation<=2**53-1):
                _deny()
            b = binding.inventory
            start = int(self._clock())
            if (not _binding_ok(b,context.tenant,GOOGLE,b.account,grant)
                    or (context.tenant,context.subject)!=(b.tenant,binding.subject)
                    or (grant.tenant,grant.subject,grant.source,grant.account)!=(b.tenant,binding.subject,GOOGLE,b.account)
                    or grant.active is not True or grant.membership_active is not True
                    or grant.scopes != frozenset({"property:read:sessions"})
                    or not 0<start<grant.expires_at):
                _deny()
            resource = "properties/"+b.property_id+"/dataStreams/"+b.stream_id
            path = "/v1beta/"+resource
            if not _PATH.fullmatch(path) or b.platform not in _STREAMS:
                _deny()
            if self._authorize(context,binding,grant) is not True:
                _deny()
            def token_authorized():
                instant=int(self._clock())
                if instant<start or instant+15>=grant.expires_at:return False
                if self._authorize(context,binding,grant) is not True:return False
                checked=int(self._clock())
                return instant<=checked and checked+15<grant.expires_at
            if type(self._resolver) is GoogleServiceAccountTokens:
                token=self._resolver(binding.credential_ref,before_send=token_authorized)
            else:
                token=self._resolver(binding.credential_ref)
            now = int(self._clock())
            if (type(token) is not ScopedToken or token.scope != SCOPE
                    or token.credential_ref != binding.credential_ref or type(token.expires_at) is not int
                    or type(token.value) is not str or not _TOKEN.fullmatch(token.value)
                    or now < start or now+15 >= min(grant.expires_at,token.expires_at)):
                _deny()
            if self._authorize(context,binding,grant) is not True:
                _deny()
            pre_send = int(self._clock())
            if pre_send < now or pre_send+15 >= min(grant.expires_at,token.expires_at):
                _deny()
            def after_tls():
                instant = int(self._clock())
                if instant < pre_send or instant+15 >= min(grant.expires_at,token.expires_at):
                    return False
                if self._authorize(context,binding,grant) is not True:
                    return False
                checked = int(self._clock())
                return instant <= checked and checked+15 < min(grant.expires_at,token.expires_at)
            if self.actual_transport:
                raw = self._transport(path,token.value,before_send=after_tls)
            else:
                raw = self._transport(path,token.value)
            if type(raw) is not bytes or not 0<len(raw)<=MAX_RESPONSE:
                _deny()
            _validate_response(raw,b,resource)
            after = int(self._clock())
            if after < pre_send or after >= min(grant.expires_at,token.expires_at):
                _deny()
            if self._authorize(context,binding,grant) is not True:
                _deny()
            observed = int(self._clock())
            if observed < after or observed >= min(grant.expires_at,token.expires_at):
                _deny()
            return StreamSetupProof(b.fingerprint,grant.generation,binding.credential_sha256,
                binding.credential_generation,sha256(("GET https://"+HOST+path).encode("ascii")).digest(),
                sha256(raw).digest(),observed,self.actual_transport)
        except Exception:
            # Do not propagate raw provider error text, credentials, or customer identifiers.
            raise ValueError("GA4 stream setup unavailable") from None

