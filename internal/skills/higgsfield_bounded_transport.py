"""Offline exchange boundary. No real socket, credential lookup or HTTP client.

A future reviewed client must implement the injected exchange exactly and
call before_send immediately before first byte. It may not retry or redirect.
"""
import threading,time
from dataclasses import dataclass
from hashlib import sha256
from urllib.parse import urlsplit,parse_qsl,urlencode
from .higgsfield_transport import (HOST,MODEL_IMAGE,MODEL_VIDEO,MAX_RESPONSE,DispatchPermit,WireReply,_json,_parse,_record_ok,_https_url,_scope_ok)
from internal.contracts.provider_response import json_body_length,verified_body,validated_headers

@dataclass(frozen=True,slots=True,repr=False)
class ExchangeDeadline:
    monotonic_until: float
    wall_until: float
    abandoned: threading.Event
    monotonic: object=time.monotonic
    clock: object=time.time

    def remaining(self):
        if self.abandoned.is_set():return 0.0
        return min(self.monotonic_until-self.monotonic(),self.wall_until-self.clock())

class BoundedMediaTransport:
    def __init__(self,*,exchange,clock=time.time,monotonic=time.monotonic,timeout_seconds=30):
        if not all(map(callable,(exchange,clock,monotonic))) or type(timeout_seconds) is not int or not 1<=timeout_seconds<=30:
            raise ValueError("transport_configuration")
        self._exchange=exchange;self._clock=clock;self._mono=monotonic;self._limit=timeout_seconds
        # One worker-attempt transport may not launch another exchange while a
        # previous callback (including response close) has not actually exited.
        self._active=threading.Lock()

    def __call__(self,scope,method,url,headers,body,permit,presend):
        if not _scope_ok(scope) or type(permit) is not DispatchPermit or not _record_ok(permit.record,scope) or not callable(presend) or type(headers) is not dict:
            raise ValueError("transport_permit")
        r=permit.record; op=permit.operation
        if type(permit.expiry_ms) is not int or type(permit.replay_until_ms) is not int or type(permit.retention_seconds) is not int or not 3600<=permit.retention_seconds<=604800:
            raise ValueError("transport_permit")
        if type(url) is not str or not url.startswith(HOST+"/"):raise ValueError("transport_endpoint")
        u=urlsplit(url)
        if u.scheme!="https" or u.netloc!="api.higgsfield.ai" or u.fragment:raise ValueError("transport_endpoint")
        if op=="submit":
            endpoint="/"+(MODEL_IMAGE if scope.role=="A04" else MODEL_VIDEO)
            if method!="POST" or u.path!=endpoint or set(headers)!={"Content-Type","Idempotency-Key","Hf-Expires-After"} or headers!={"Content-Type":"application/json","Idempotency-Key":r.idempotency_key,"Hf-Expires-After":str(permit.retention_seconds)} or r.request_id is not None:
                raise ValueError("transport_submit")
            q=parse_qsl(u.query,strict_parsing=True) if u.query else []
            if q and (len(q)!=1 or q[0][0]!="hf_webhook" or not _https_url(q[0][1]) or urlencode(q)!=u.query):raise ValueError("transport_webhook")
            value=_parse(body)
            if body!=_json(value) or sha256(_json({"endpoint":endpoint,"body":value,"webhook":q[0][1] if q else None,"retention":permit.retention_seconds})).hexdigest()!=r.fingerprint:raise ValueError("transport_binding")
        elif op in ("poll","cancel"):
            suffix="status" if op=="poll" else "cancel"
            if method!=("GET" if op=="poll" else "POST") or r.request_id is None or u.path!=f"/requests/{r.request_id}/{suffix}" or u.query or headers or body is not None:raise ValueError("transport_request")
        else:raise ValueError("transport_operation")
        expiry=min(permit.expiry_ms,permit.replay_until_ms) if op=="submit" else permit.expiry_ms
        remaining=min(self._limit,expiry/1000-self._clock())
        if remaining<=0:raise TimeoutError("claim_expired")
        deadline=self._mono()+remaining
        def left():
            return min(deadline-self._mono(),expiry/1000-self._clock())
        done=threading.Event(); abandoned=threading.Event(); result=[]; once=threading.Lock(); sent=False
        exchange_deadline=ExchangeDeadline(deadline,expiry/1000,abandoned,self._mono,self._clock)
        def before_send():
            nonlocal sent
            with once:
                if sent or abandoned.is_set() or left()<=0 or presend(permit) is not True or abandoned.is_set() or left()<=0:raise TimeoutError("presend_denied")
                sent=True
                return left()
        def task():
            response=None
            try:
                # Injected test exchange must perform no byte emission unless
                # before_send succeeds; deadline/limit include response reading.
                response=self._exchange(scope,method,url,dict(headers),body,exchange_deadline,MAX_RESPONSE,before_send)
                if not sent or abandoned.is_set() or left()<=0:raise TimeoutError("transport_deadline")
                status=response.status
                if type(status) is not int or not 200<=status<=599 or 300<=status<400:raise ValueError("transport_status")
                # Cancel success is documented empty 202, not JSON.
                if op=="cancel" and status==202:
                    hh=validated_headers(response)
                    if response.chunked is not False or type(response.length) is not int or response.length!=0:
                        raise ValueError("transport_empty")
                    if hh.get("content-length")!=["0"] or "transfer-encoding" in hh or "content-encoding" in hh or response.read(1)!=b"":
                        raise ValueError("transport_empty")
                    raw=b""
                else:
                    declared=json_body_length(response,MAX_RESPONSE);buf=bytearray()
                    while True:
                        if left()<=0:raise TimeoutError("transport_deadline")
                        chunk=response.read(min(8192,MAX_RESPONSE+1-len(buf)))
                        if type(chunk) is not bytes:raise ValueError("transport_body")
                        if not chunk:break
                        buf.extend(chunk)
                        if len(buf)>MAX_RESPONSE:raise ValueError("transport_body")
                    raw=verified_body(buf,declared,MAX_RESPONSE)
                if left()<=0:raise TimeoutError("transport_deadline")
                result.append(WireReply(status,raw))
            except Exception:
                result.append(None)
            finally:
                if response is not None:
                    try:response.close()
                    except Exception:pass
                self._active.release()
                done.set()
        if not self._active.acquire(blocking=False):raise TimeoutError("transport_busy")
        try:
            threading.Thread(target=task,daemon=True).start()
        except BaseException:
            self._active.release()
            raise
        if not done.wait(max(0,left())) or not result or result[0] is None or left()<=0:
            abandoned.set()
            raise TimeoutError("transport_unconfirmed")
        return result[0]
