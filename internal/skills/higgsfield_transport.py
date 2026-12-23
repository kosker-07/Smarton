"""CR-18 server-only provider protocol; no default network transport or credential I/O.

Trusted persistence/authority/transport implementations are required to enable
anything. This module does not change the existing GPT operating/ads budget.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import time
from hashlib import sha256
import json
import re
from typing import Protocol
from urllib.parse import urlencode, urlsplit
from uuid import UUID

HOST = "https://api.higgsfield.ai"
MODEL_IMAGE = "higgsfield-ai/soul/v2/standard"
MODEL_VIDEO = "kling-video/v3.0/std/text-to-video"
TERMINAL = frozenset({"completed", "failed", "nsfw", "canceled"})
REMOTE = TERMINAL | {"queued", "in_progress"}
VALID_LOCAL = REMOTE | {"prepared", "unknown"}
ID = re.compile(r"[A-Za-z0-9_-]{1,96}")
HASH = re.compile(r"[0-9a-f]{64}")
MAX_RESPONSE = 262144


@dataclass(frozen=True, slots=True, repr=False)
class MediaScope:
    # These are server-authoritative tenant/job/intent references, not model input.
    tenant: str
    subject: str
    job: str
    intent: str
    account_ref: str
    role: str


@dataclass(frozen=True, slots=True, repr=False)
class Brief:
    model: str
    prompt: str
    duration: int | None = None
    aspect_ratio: str | None = None


@dataclass(frozen=True, slots=True, repr=False)
class Binding:
    scope: MediaScope
    endpoint: str
    body: bytes
    webhook: str | None
    retention: int | None
    fingerprint: str


@dataclass(frozen=True, slots=True, repr=False)
class Record:
    # The trusted repository allocates a UUID only on first durable insert.
    scope: MediaScope
    fingerprint: str
    idempotency_key: str
    request_id: str | None
    state: str
    revision: int
    output_error: bool = False


@dataclass(frozen=True, slots=True, repr=False)
class DispatchPermit:
    record: Record
    operation: str
    expiry_ms: int
    retention_seconds: int
    replay_until_ms: int


@dataclass(frozen=True, slots=True, repr=False)
class ObservationSummary:
    request_id: str
    state: str
    output_error: bool
    output_count: int


@dataclass(frozen=True, slots=True, repr=False)
class WireReply:
    status: int
    body: bytes


@dataclass(frozen=True, slots=True, repr=False)
class Observation:
    request_id: str
    state: str
    output_urls: tuple[str, ...] = ()
    expires_at: str | None = None
    body_sha256: str | None = None
    output_error: bool = False


@dataclass(frozen=True, slots=True, repr=False)
class Result:
    outcome: str
    request_id: str | None = None
    state: str | None = None
    status_code: int | None = None
    observation: ObservationSummary | None = None
    cost_settled: bool = False


class MediaRepository(Protocol):
    """Separate CR18 durable authority; implement against reviewed media schema.

    prepare atomically finds existing logical intent by (tenant, subject, job,
    intent), comparing account, role and fingerprint even on changed input.
    For a new intent allocate one globally unique UUID, persist fingerprint and
    reservation BEFORE returning; deny if stopped, rights/retention/model grants
    or separate media hold unavailable. Never allocate a second UUID on mismatch.
    Lookup requires current authorized worker/session scope, not arbitrary ID.
    authorize_io atomically claims exact revision and account, enforcing current
    worker lease, key binding, rate/attempt caps and operation-specific policy;
    submit requires current rights, verified rate/reservation and no stop.
    Status/cancel for existing work may continue under stop using scoped account;
    never accept a changed account. Serialize writes or verify CAS in record.
    record commits only matching immutable identity; no state regression;
    record_reason commits uncertainty without overwriting authoritative terminal
    state or clearing hold. Provider 422 blocks retry pending independent review.
    Terminal receipts and outputs remain private; record output_error separately.
    settle_verified obtains independent verified cost/receipt in existing budget
    authority pattern, atomically idempotent; no guessed refund or settlement.
    No raw prompts, media URLs, or access tokens in logs/audit metadata.
    """
    def prepare(self, binding: Binding) -> Record | None: ...
    def load(self, scope: MediaScope) -> Record | None: ...
    def authorize_io(self, record: Record, operation: str) -> bool: ...
    def dispatch_permit(self, record: Record, operation: str) -> DispatchPermit | None: ...
    def presend(self, permit: DispatchPermit) -> bool: ...
    def record(self, record: Record, observation: Observation) -> Record: ...
    def record_reason(self, record: Record, reason: str) -> None: ...
    def settle_verified(self, record: Record) -> bool: ...


class WireTransport(Protocol):
    """Trusted bounded transport; resolve scoped auth from vault, never redirect.

    The adapter provides only fixed API URLs and allowlisted headers. This
    callback must enforce TLS, fixed host/no redirects, no retries, strict
    response-size/deadline limits, no logging, and current account binding.
    No real implementation is supplied in this packet.
    """
    def __call__(self, scope: MediaScope, method: str, url: str,
                 headers: dict[str, str], body: bytes | None, permit: DispatchPermit, presend) -> WireReply: ...


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _id(value):
    return type(value) is str and ID.fullmatch(value) is not None


def _uuid(value):
    try:
        return type(value) is str and str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def _scope_ok(scope):
    return (type(scope) is MediaScope and all(_id(x) for x in
            (scope.tenant, scope.subject, scope.job, scope.intent, scope.account_ref))
            and scope.role in ("A04", "A05"))


def _https_url(value):
    if type(value) is not str or not 0 < len(value) <= 4096 or any(ord(c) < 33 or ord(c)>126 for c in value):
        return False
    try:
        u = urlsplit(value)
        return (u.scheme == "https" and bool(u.hostname) and u.netloc == u.hostname
                and u.username is None and u.password is None and not u.fragment
                and u.port is None and u.hostname.isascii())
    except ValueError:
        return False


def _make_binding(scope, brief, allowed_models, webhook, retention):
    if not _scope_ok(scope) or type(brief) is not Brief or type(brief.model) is not str or brief.model not in allowed_models:
        raise ValueError("scope_or_model")
    p=brief.prompt
    if type(p) is not str or not p.strip() or len(p)>2500 or any(ord(c)<32 and c not in "\n\t" for c in p):
        raise ValueError("brief")
    if brief.model == MODEL_IMAGE:
        if scope.role != "A04" or brief.duration is not None or brief.aspect_ratio is not None:
            raise ValueError("image_contract")
        body = {"prompt": p}
    elif brief.model == MODEL_VIDEO:
        if scope.role != "A05" or type(brief.duration) is not int or not 3<=brief.duration<=15 or brief.aspect_ratio not in ("16:9","9:16","1:1"):
            raise ValueError("video_contract")
        body = {"prompt":p,"duration":brief.duration,"aspect_ratio":brief.aspect_ratio,
                "sound":"off","multi_shots":False}
    else:
        raise ValueError("model")
    raw = _json(body)
    # Preserve exact endpoint + canonical JSON object + webhook + retention.
    fingerprint = sha256(_json({"endpoint":"/"+brief.model, "body":body,
                              "webhook":webhook,"retention":retention})).hexdigest()
    return Binding(scope, "/"+brief.model, raw, webhook, retention, fingerprint)


def _record_ok(record, scope):
    return (type(record) is Record and record.scope == scope
            and type(record.fingerprint) is str and HASH.fullmatch(record.fingerprint)
            and _uuid(record.idempotency_key) and type(record.state) is str
            and record.state in VALID_LOCAL and type(record.output_error) is bool and (not record.output_error or record.state=='completed') and type(record.revision) is int and record.revision >= 1
            and ((record.request_id is None and record.state in ("prepared","unknown"))
                 or (_uuid(record.request_id) and record.state not in ("prepared","unknown"))))


def _parse(raw):
    def object_pairs(pairs):
        result=dict(pairs)
        if len(result)!=len(pairs): raise ValueError("duplicate")
        return result
    if type(raw) is not bytes or not 0<len(raw)<=MAX_RESPONSE: raise ValueError("body")
    out=json.loads(raw,object_pairs_hook=object_pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError("constant")))
    if type(out) is not dict:raise ValueError("object")
    return out


def _observe(raw,scope,output_hosts,expected_id=None,submission=False,retention_seconds=None,clock=time.time):
    o=_parse(raw); rid=o.get("request_id"); state=o.get("status")
    if not _uuid(rid) or type(state) is not str or state not in REMOTE or (expected_id is not None and expected_id!=rid):
        raise ValueError("receipt")
    for name,suffix in (("status_url","status"),("cancel_url","cancel")):
        if (submission or name in o) and o.get(name)!=f"{HOST}/requests/{rid}/{suffix}":
            raise ValueError("endpoint")
    if submission:
        # A replay is an acceptance receipt, not current processing status.
        if state!="queued":raise ValueError("acceptance")
        return Observation(rid,"queued",body_sha256=sha256(raw).hexdigest())
    urls=()
    expiry=o.get("expires_at")
    if state=="completed":
        try:
            if scope.role=="A04":
                items=o.get("images")
                if type(items) is not list or len(items)!=1 or type(items[0]) is not dict or "video" in o:
                    raise ValueError("image_result")
                urls=(items[0].get("url"),)
            else:
                video=o.get("video")
                if type(video) is not dict or "images" in o:raise ValueError("video_result")
                urls=(video.get("url"),)
            if not all(_https_url(v) and urlsplit(v).hostname in output_hosts for v in urls):
                raise ValueError("output_host")
            if type(expiry) is not str or len(expiry)>40:raise ValueError("expiry")
            dt=datetime.fromisoformat(expiry.replace("Z","+00:00"))
            if dt.tzinfo is None or type(retention_seconds) is not int or not 3600<=retention_seconds<=604800:raise ValueError("expiry")
            now=clock()
            if not now<dt.timestamp()<=now+retention_seconds:raise ValueError("expiry")
        except (ValueError, TypeError, OverflowError):
            # Independent cost reconciliation remains necessary even when an
            # otherwise identified completion contains an unusable locator.
            return Observation(rid,state,body_sha256=sha256(raw).hexdigest(),output_error=True)
    else:
        expiry=None
    return Observation(rid,state,urls,expiry,sha256(raw).hexdigest())


class HiggsfieldAdapter:
    """Disabled by default; no network imports or executable SDK dependency."""
    def __init__(self, *, repository: MediaRepository, send: WireTransport,
                 allowed_models: frozenset, output_hosts: frozenset,
                 webhook: str | None=None, retention_seconds: int | None=None,
                 enabled: bool=False,clock=time.time):
        from .higgsfield_bounded_transport import BoundedMediaTransport
        if (type(enabled) is not bool or type(send) is not BoundedMediaTransport or not callable(clock)
            or type(allowed_models) is not frozenset or not allowed_models<=frozenset({MODEL_IMAGE,MODEL_VIDEO})
            or type(output_hosts) is not frozenset or not all(type(h) is str and _https_url("https://"+h+"/") and urlsplit("https://"+h+"/").hostname==h for h in output_hosts)
            or (webhook is not None and (not _https_url(webhook) or urlsplit(webhook).query))
            or (retention_seconds is not None and (type(retention_seconds) is not int or not 3600<=retention_seconds<=604800))):
            raise ValueError("adapter_configuration")
        self._repo=repository; self._send=send; self._allowed=allowed_models
        self._hosts=output_hosts; self._webhook=webhook; self._retention=retention_seconds
        self._enabled=enabled; self._clock=clock

    def _unknown(self,r,reason):
        try:self._repo.record_reason(r,reason)
        except Exception:pass
        return Result("UNKNOWN_EXTERNAL",r.request_id,r.state)

    def _persist(self,r,obs):
        n=self._repo.record(r,obs)
        if (not _record_ok(n,r.scope) or n.fingerprint!=r.fingerprint or n.idempotency_key!=r.idempotency_key
            or n.request_id!=obs.request_id or n.state!=obs.state or n.revision<r.revision):
            raise ValueError("durable_receipt_unconfirmed")
        settled=False
        if n.state in TERMINAL:
            try:settled=self._repo.settle_verified(n) is True
            except Exception:pass
        bad=n.output_error or obs.output_error
        summary=ObservationSummary(n.request_id,n.state,bad,0 if bad else len(obs.output_urls))
        return Result("OBSERVED",n.request_id,n.state,observation=summary,cost_settled=settled)

    def _wire(self,r,op,method,url,headers,body):
        permit=self._repo.dispatch_permit(r,op)
        if type(permit) is not DispatchPermit or permit.record!=r or permit.operation!=op or type(permit.expiry_ms) is not int or permit.expiry_ms<=self._clock()*1000:
            raise ValueError("dispatch_permit")
        reply=self._send(r.scope,method,url,headers,body,permit,self._repo.presend)
        if self._clock()*1000>=permit.expiry_ms:raise TimeoutError("claim_expired")
        return reply,permit

    def submit(self,scope,brief):
        if not self._enabled:return Result("NOT_SENT")
        try:b=_make_binding(scope,brief,self._allowed,self._webhook,self._retention)
        except (ValueError,TypeError):return Result("INVALID",status_code=422)
        try:r=self._repo.prepare(b)
        except Exception:return Result("NOT_SENT")
        if type(r) is Record and _record_ok(r,r.scope):
            logical=lambda v:(v.tenant,v.subject,v.job,v.intent)
            if logical(r.scope)==logical(scope) and (r.scope!=scope or r.fingerprint!=b.fingerprint):
                return Result("CONFLICT",status_code=422)
        if not _record_ok(r,scope):return Result("NOT_SENT")
        if r.request_id is not None:return Result("REPLAY",r.request_id,r.state)
        try:
            if self._repo.authorize_io(r,"submit") is not True:return Result("NOT_SENT")
        except Exception:return Result("NOT_SENT")
        url=HOST+b.endpoint
        if b.webhook is not None:url+="?"+urlencode({"hf_webhook":b.webhook})
        headers={"Content-Type":"application/json","Idempotency-Key":r.idempotency_key}
        if b.retention is not None:headers["Hf-Expires-After"]=str(b.retention)
        try:
            reply,permit=self._wire(r,"submit","POST",url,headers,b.body)
            if type(reply) is not WireReply:return self._unknown(r,"invalid_transport")
            if reply.status==422:
                self._repo.record_reason(r,"provider_422")
                return Result("CONFLICT",status_code=422)
            if reply.status not in (200,201,202):return self._unknown(r,"submission_unconfirmed")
            obs=_observe(reply.body,scope,self._hosts,submission=True)
            return self._persist(r,obs)
        except Exception:return self._unknown(r,"submission_unconfirmed")

    def poll(self,scope):
        if not self._enabled or not _scope_ok(scope):return Result("NOT_SENT")
        try:r=self._repo.load(scope)
        except Exception:return Result("NOT_SENT")
        if not _record_ok(r,scope) or r.request_id is None:return Result("NOT_SENT")
        # Re-query terminal state only through explicit separate ingestion path:
        # repeat settlement is idempotent, cannot produce another generation.
        if r.state in TERMINAL:
            try:settled=self._repo.settle_verified(r) is True
            except Exception:settled=False
            return Result("TERMINAL",r.request_id,r.state,cost_settled=settled)
        try:
            if self._repo.authorize_io(r,"poll") is not True:return Result("NOT_SENT")
        except Exception:return Result("NOT_SENT")
        try:
            reply,permit=self._wire(r,"poll","GET",f"{HOST}/requests/{r.request_id}/status",{},None)
            if type(reply) is not WireReply or reply.status!=200:return self._unknown(r,"poll_unconfirmed")
            obs=_observe(reply.body,scope,self._hosts,expected_id=r.request_id,retention_seconds=permit.retention_seconds,clock=self._clock)
            if r.state=="in_progress" and obs.state=="queued":return self._unknown(r,"status_regression")
            return self._persist(r,obs)
        except Exception:return self._unknown(r,"poll_unconfirmed")

    def cancel(self,scope):
        fresh=self.poll(scope)
        if fresh.outcome!="OBSERVED" or fresh.state!="queued":return fresh
        try:
            r=self._repo.load(scope)
            if (not _record_ok(r,scope) or r.state!="queued" or r.request_id!=fresh.request_id
                or self._repo.authorize_io(r,"cancel") is not True):return Result("NOT_SENT")
        except Exception:return Result("NOT_SENT")
        try:
            reply,permit=self._wire(r,"cancel","POST",f"{HOST}/requests/{r.request_id}/cancel",{},None)
            # 202 empty body is provider acknowledgment, not proof of refund.
            # 400 can be a race with start. Reconcile by current exact status.
            if type(reply) is not WireReply or not ((reply.status==202 and reply.body==b"") or reply.status==400):
                return self._unknown(r,"cancel_unconfirmed")
        except Exception:return self._unknown(r,"cancel_unconfirmed")
        # Release the durable cancel claim before the next status I/O. The
        # acknowledgment cannot establish canceled state or verified refund.
        try:self._repo.record_reason(r,"cancel_acknowledged")
        except Exception:return self._unknown(r,"cancel_unconfirmed")
        return self.poll(scope)
