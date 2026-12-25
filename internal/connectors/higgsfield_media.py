"""Private server-side media provider adapter; never a customer/worker route.

A04/A05 use the existing role evidence rules. A separately provisioned
trusted gateway must authenticate the peer, bind current original role inputs
and rights, media-specific grant, credential, independently approved budget,
funding, exact quote and durable one-shot presend. No default gateway or send.
The adapter performs no asset download, upload, publication or billing mutation.
"""
from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
import http.client
import json
import re
import ssl
import socket
import threading
import time
from typing import Protocol
from types import MappingProxyType
from internal.contracts.provider_response import json_body_length, verified_body
from internal.skills.role_rules import ROLE_RULES

ORIGIN = "https://api.higgsfield.ai"
HOST = "api.higgsfield.ai"
MODELS = MappingProxyType({"A04": "/meta/muse-image-2.0/text-to-image",
          "A05": "/bytedance/seedance-2.0/text-to-video"})
REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{1,96}")
HEX = re.compile(r"[0-9a-f]{64}")
MAX_BODY = 262144
STATES = {"queued", "in_progress", "completed", "failed", "nsfw", "canceled"}

def _sha(b):
    return sha256(b).hexdigest()

def _json(v):
    return json.dumps(v, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")

def _object(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate")
    return d

def _parse(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BODY:
        raise ValueError("body")
    def reject(_):
        raise ValueError("constant")
    return json.loads(raw, object_pairs_hook=_object, parse_constant=reject)

def _valid_token(v, regex=TOKEN):
    return type(v) is str and regex.fullmatch(v) is not None

def _positive(v):
    return type(v) is int and 0 < v <= 10**12

@dataclass(frozen=True, slots=True, repr=False)
class MediaRequest:
    """Private producer request; no caller-selected provider URL or credential."""
    tenant: str
    subject: str
    job_id: str
    role: str
    prompt: str
    idempotency_key: str
    evidence_sha256: tuple
    deadline: int

def _body(req):
    if (type(req) is not MediaRequest or req.role not in MODELS
        or not all(_valid_token(v) for v in (req.tenant, req.subject, req.job_id,
                                              req.idempotency_key))
        or type(req.prompt) is not str or not 0 < len(req.prompt.encode()) <= 4096
        or not req.prompt.strip() or re.search(r"https?://|data:|file:|\x00",
                                                req.prompt, re.I)
        or type(req.evidence_sha256) is not tuple
        or len(req.evidence_sha256) != len(ROLE_RULES[req.role][0])
        or not all(_valid_token(v, HEX) for v in req.evidence_sha256)
        or type(req.deadline) is not int):
        raise ValueError("request")
    if req.role == "A04":
        return _json({"prompt": req.prompt, "resolution": "1k", "aspect_ratio": "16:9"})
    return _json({"prompt": req.prompt, "resolution": "720p", "aspect_ratio": "16:9",
                  "duration": 5, "generate_audio": False})

def request_digest(req):
    """Exact provider payload plus role/evidence/job/deadline binding."""
    body = _body(req)
    return _sha(_json({"provider": "higgsfield", "path": MODELS[req.role],
        "tenant": req.tenant, "subject": req.subject, "job": req.job_id,
        "role": req.role, "payload": _sha(body), "idempotency": req.idempotency_key,
        "evidence": req.evidence_sha256, "deadline": req.deadline}))

@dataclass(frozen=True, slots=True, repr=False)
class MediaPermit:
    """Trusted gateway snapshot only; never deserialize from request JSON."""
    operation: str
    request_sha256: str
    credential_scope: object
    grant_id: str
    grant_expires_at: int
    input_rights_verified: bool
    policy_current: bool
    configured: bool
    separate_media_budget_microusd: int
    funded_microusd: int
    reserved_microusd: int
    quote_microusd: int
    quote_sha256: str
    quote_expires_at: int
    handle_id: str | None = None

class MediaGateway(Protocol):
    def current(self, req, digest, operation, handle_id): ...
    def consume_presend(self, req, digest, permit): ...
    def record(self, req, digest, permit, result): ...

@dataclass(frozen=True, slots=True)
class MediaReadiness:
    configured: bool
    funded: bool
    ready: bool

@dataclass(frozen=True, slots=True, repr=False)
class MediaResult:
    state: str
    request_id: str | None = None
    quote_microusd: int | None = None
    receipt_sha256: str | None = None
    output_count: int = 0

def _path_ok(method, path):
    if method == "POST" and path in (*MODELS.values(), *("/estimate"+p for p in MODELS.values())):
        return True
    m = re.fullmatch(r"/requests/([^/]+)/(status|cancel)", path)
    return bool(m and _valid_token(m[1], REQUEST_ID) and
                (method, m[2]) in (("GET", "status"), ("POST", "cancel")))

def _https_once(method, path, body, headers, timeout, presend):
    """Fixed official origin, no redirects/proxies, checked TLS, bounded response.
    No send after deadline; watchdog aborts an established slow socket.
    """
    if not _path_ok(method, path):
        raise ValueError("media path")
    end = time.monotonic() + timeout
    conn = http.client.HTTPSConnection(HOST, 443, timeout=timeout,
                                       context=ssl.create_default_context())
    timer = response = None
    def remaining():
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError("media deadline")
        return left
    def abort(sock):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        conn.connect()
        sock = conn.sock
        if not isinstance(sock, ssl.SSLSocket):
            raise ValueError("media TLS")
        sock.settimeout(remaining())
        timer = threading.Timer(remaining(), abort, args=(sock,))
        timer.daemon = True
        timer.start()
        presend()
        remaining()
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        remaining()
        if response.status == 202 and path.endswith("/cancel"):
            if response.read(1):
                raise ValueError("cancel framing")
            return 202, b""
        # All redirects and errors are opaque. No Location is followed.
        if response.status not in (200, 201, 202):
            raise ValueError("media unavailable")
        size = json_body_length(response, MAX_BODY)
        raw = verified_body(response.read(MAX_BODY+1), size, MAX_BODY)
        remaining()
        return response.status, raw
    finally:
        if timer is not None:
            timer.cancel()
        if response is not None:
            response.close()
        conn.close()

def _quote(raw):
    obj = _parse(raw)
    if type(obj) is not dict or set(obj) != {"usd"} or type(obj["usd"]) is not str:
        raise ValueError("estimate")
    v = obj["usd"]
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,6})?", v):
        raise ValueError("estimate")
    amount = int(Decimal(v)*1_000_000)
    if not _positive(amount):
        raise ValueError("estimate")
    return amount

def _handle(raw, operation, role, expected):
    d = _parse(raw)
    if type(d) is not dict or d.get("status") not in STATES:
        raise ValueError("state")
    rid = d.get("request_id")
    if not _valid_token(rid, REQUEST_ID) or (expected is not None and rid != expected):
        raise ValueError("id")
    for k in ("status", "cancel"):
        u = ORIGIN + "/requests/" + rid + "/" + k
        # Initial response requires both; completed poll may omit them.
        if (operation == "submit" or k+"_url" in d) and d.get(k+"_url") != u:
            raise ValueError("request URL")
    state = d["status"]
    if operation == "submit" and state != "queued":
        raise ValueError("initial state")
    count = 0
    if state == "completed":
        outputs = d.get("images") if role == "A04" else [d.get("video")]
        if type(outputs) is not list or not 1 <= len(outputs) <= 8:
            raise ValueError("outputs")
        for item in outputs:
            # Provider output URL stays opaque; no retrieval or raw URL return.
            if type(item) is not dict or type(item.get("url")) is not str or not item["url"].startswith("https://") or len(item["url"]) > 4096:
                raise ValueError("outputs")
        count = len(outputs)
    return MediaResult(state.upper(), rid, receipt_sha256=_sha(raw), output_count=count)

class HiggsfieldMediaAdapter:
    """Private composition only. All dependencies are trusted server-side.

    current() must validate role evidence and exact tenant/job/lease/grant,
    credential scope/generation, stop, budget reservation, provider funding
    and quote binding. consume_presend() atomically rechecks and consumes one
    exact durable operation after TLS; an unknown/replayed submission must
    never emit a second request, including after restart. record() persists
    the exact redacted result (provider id private only). No local cap may
    authorize a call; settlement requires independent actual billing evidence.
    """
    def __init__(self, *, gateway=None, load_credential=None, send_once=None,
                 quote_enabled=False, generation_enabled=False, status_enabled=False, cancel_enabled=False,
                 clock=time.time):
        self._gateway = gateway
        self._credential = load_credential
        self._send = send_once if send_once is not None else _https_once
        self._flags = {"estimate": quote_enabled is True, "submit": generation_enabled is True,
                       "status": status_enabled is True, "cancel": cancel_enabled is True}
        self._clock = clock

    def _permit(self, req, digest, operation, handle_id):
        if self._gateway is None or not callable(self._credential):
            return None
        p = self._gateway.current(req, digest, operation, handle_id)
        if (type(p) is not MediaPermit or p.operation != operation
            or p.request_sha256 != digest or p.configured is not True
            or p.policy_current is not True or p.input_rights_verified is not True
            or not _valid_token(p.grant_id) or p.handle_id != handle_id
            or type(p.grant_expires_at) is not int
            or not self._clock() < min(req.deadline, p.grant_expires_at)
            or not self._scope(p.credential_scope, req)):
            return None
        return p

    @staticmethod
    def _scope(scope, req):
        # Scope is issued by the private Higgsfield vault, not a caller DTO.
        return (getattr(scope, "tenant", None) == req.tenant
            and getattr(scope, "subject", None) == req.subject
            and getattr(scope, "environment", None) in ("development", "production")
            and _positive(getattr(scope, "generation", None)))

    def readiness(self, req):
        """Metadata only. Does not resolve secrets or touch the provider."""
        try:
            digest = request_digest(req)
            p = self._gateway.current(req, digest, "submit", None)
            configured = (type(p) is MediaPermit and p.request_sha256 == digest
                and p.configured is True and self._scope(p.credential_scope, req))
            funded = configured and _positive(p.funded_microusd)
            ready = (funded and self._flags["submit"] and callable(self._credential)
                and self._permit(req, digest, "submit", None) == p and self._submit_budget(p))
            return MediaReadiness(bool(configured), bool(funded), bool(ready))
        except Exception:
            return MediaReadiness(False, False, False)

    def _submit_budget(self, p):
        return (all(_positive(v) for v in (p.separate_media_budget_microusd,
                p.funded_microusd, p.reserved_microusd, p.quote_microusd))
            and p.quote_microusd <= p.reserved_microusd <= min(
                p.separate_media_budget_microusd, p.funded_microusd)
            and _valid_token(p.quote_sha256, HEX) and type(p.quote_expires_at) is int
            and p.quote_expires_at > self._clock())

    def execute(self, req, operation, handle_id=None):
        if type(operation) is not str or self._flags.get(operation) is not True:
            return MediaResult("NOT_SENT")
        sent = uncertain = False
        try:
            if operation in ("status", "cancel"):
                if not _valid_token(handle_id, REQUEST_ID):
                    return MediaResult("NOT_SENT")
            elif handle_id is not None:
                return MediaResult("NOT_SENT")
            body = _body(req)
            digest = request_digest(req)
            p = self._permit(req, digest, operation, handle_id)
            if p is None or (operation == "submit" and not self._submit_budget(p)):
                return MediaResult("NOT_SENT")
            credential = self._credential(p.credential_scope)
            auth = credential.authorization_header()
            if type(auth) is not str or not re.fullmatch(r"Key [A-Za-z0-9_-]{1,512}:[A-Za-z0-9_-]{1,512}", auth):
                return MediaResult("NOT_SENT")
            headers = {"Authorization": auth, "Accept": "application/json",
                       "Accept-Encoding": "identity"}
            if operation in ("estimate", "submit"):
                method = "POST"
                path = ("/estimate" if operation == "estimate" else "")+MODELS[req.role]
                headers["Content-Type"] = "application/json"
                if operation == "submit":
                    headers["Idempotency-Key"] = req.idempotency_key
            else:
                method = "GET" if operation == "status" else "POST"
                path = "/requests/"+handle_id+"/"+operation
                body = None
            def presend():
                nonlocal sent, uncertain
                if sent or self._permit(req, digest, operation, handle_id) != p or (
                    operation == "submit" and not self._submit_budget(p)):
                    raise ValueError("media authority")
                try:
                    ok = self._gateway.consume_presend(req, digest, p)
                except Exception:
                    uncertain = True
                    raise
                if ok is not True:
                    raise ValueError("media authority")
                sent = True
                if self._clock() >= min(req.deadline, p.grant_expires_at):
                    raise ValueError("media deadline")
            timeout = min(30, req.deadline-self._clock(), p.grant_expires_at-self._clock())
            if timeout <= 0:
                return MediaResult("NOT_SENT")
            status, raw = self._send(method, path, body, headers, timeout, presend)
            # Credential echoes in provider data cannot cross private projection.
            if not sent or type(raw) is not bytes or len(raw) > MAX_BODY:
                raise ValueError("media response")
            key, secret = auth[4:].split(":")
            if any(part.encode("ascii") in raw for part in (key, secret, auth)):
                raise ValueError("media echo")
            if operation == "cancel":
                if status != 202 or raw != b"":
                    raise ValueError("cancel response")
                result = MediaResult("CANCEL_ACCEPTED", handle_id)
            elif status not in (200, 201, 202):
                raise ValueError("media response")
            elif operation == "estimate":
                result = MediaResult("QUOTED", quote_microusd=_quote(raw),
                                     receipt_sha256=_sha(raw))
            else:
                result = _handle(raw, operation, req.role, handle_id)
            if self._clock() >= min(req.deadline, p.grant_expires_at):
                raise ValueError("media deadline")
            if self._gateway.record(req, digest, p, result) is not True:
                raise ValueError("uncommitted media result")
            return result
        except Exception:
            state = "UNKNOWN_EXTERNAL" if sent or uncertain else "NOT_SENT"
            result = MediaResult(state)
            if sent or uncertain:
                try:
                    self._gateway.record(req, digest, p, result)
                except Exception:
                    pass
            return result
