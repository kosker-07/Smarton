"""A01 worker-side broker boundary. REVIEW ONLY, default OFF.

No credential resolver, endpoint or callback is handed to the worker. A real
deployment must replace the fixture-only peer with a reviewed authenticated
worker client and a separate release/authority composition. Existing ordinary
worker builder and ordinary transports are unchanged.
"""
from abc import ABC,abstractmethod
from dataclasses import dataclass
from hashlib import sha256
from threading import Lock
import time
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.skills.deepseek_strategy_transport import _payload,MODEL,INPUT_RATE,OUTPUT_RATE,CONTEXT_TOKENS
from internal.skills.role_execution import ExecutionKey,TransportRequest,TransportReply,Usage,_key_ok
from internal.skills.loader import _hex

@dataclass(frozen=True,slots=True,repr=False)
class A01CurrentReviewBinding:
    key:ExecutionKey
    product_receipt_sha256:str
    launch_sha256:str
    owner_decision_sha256:str
    request_sha256:str
    payload_sha256:str
    request_shape_sha256:str
    configuration_sha256:str
    credential_generation:int
    budget_cap_microusd:int
    expires_at:int
    fixture_only:bool=True

class A01IsolatedReviewExchange(ABC):
    """Disposable peer seam, **not** production identity or receipt authority.
    Future reviewed production peer must derive a genuine current product
    receipt, approved launch, owner decision, scope/current key and budget
    independently of the requester and authenticate the worker channel. The
    protected broker must perform its existing durable consume/post-TLS
    PRESEND and exact independent usage/terminal records, never ask the
    worker for a credential. No generic URI, URL, tool or caller authority.
    """
    @abstractmethod
    def current_a01_binding(self,key)->A01CurrentReviewBinding|None:
        """Read exact current fixture binding; no worker-supplied receipt."""
    @abstractmethod
    def exchange_a01(self,key,request)->TransportReply:
        """Broker-side independently authenticated exact review operation."""

def _valid(key,request,binding,now):
    if (not _key_ok(key) or type(request)is not TransportRequest or
        request.role!="A01" or request.provider!="deepseek" or request.model!=MODEL or
        request.route!="gpt-primary" or type(binding)is not A01CurrentReviewBinding or
        binding.fixture_only is not True or binding.key!=key or type(binding.credential_generation)is not int or binding.credential_generation<1
        or type(binding.budget_cap_microusd)is not int or not 1<=binding.budget_cap_microusd<=100_000_000
        or type(binding.expires_at)is not int or not now<binding.expires_at<=request.deadline):
        return False
    if not all(_hex(x) for x in (binding.product_receipt_sha256,binding.launch_sha256,binding.owner_decision_sha256,
        binding.request_sha256,binding.payload_sha256,binding.request_shape_sha256,binding.configuration_sha256)):
        return False
    body=_payload(request)
    maximum=(request.max_input_tokens*INPUT_RATE+request.max_output_tokens*OUTPUT_RATE+999999)//1000000
    return (binding.request_sha256==request.request_sha256 and binding.payload_sha256==sha256(body).hexdigest() and
        binding.request_shape_sha256==exact_request_shape_sha256(request) and maximum<=min(binding.budget_cap_microusd,request.max_cost_microusd))

class A01BrokerReviewClient:
    """Callable for a future explicit broker-aware coordinator composition.

    Only fixture peer mode exists. Does not bypass existing ordinary worker's
    exact transport type check and does not change any claim or startup path.
    Volatile worker replay guard is defense in depth only; the independent
    broker must enforce durable one-shot admission across process restarts.
    """
    def __init__(self,*,key=None,exchange=None,review_enabled=False,clock=time.time):
        self._key=key;self._exchange=exchange;self._review=review_enabled is True;self._clock=clock
        self._lock=Lock();self._attempted=False
    def __call__(self,request):
        if not self._review or not callable(self._clock) or not isinstance(self._exchange,A01IsolatedReviewExchange):
            return TransportReply("NOT_SENT")
        try:
            before=self._exchange.current_a01_binding(self._key)
            if not _valid(self._key,request,before,int(self._clock())):return TransportReply("NOT_SENT")
            # Resolve the current exact fixture scope again immediately before
            # handing request to the separate trusted peer.
            current=self._exchange.current_a01_binding(self._key)
            if current!=before or not _valid(self._key,request,current,int(self._clock())):return TransportReply("NOT_SENT")
            with self._lock:
                if self._attempted:return TransportReply("NOT_SENT")
                self._attempted=True
        except Exception:return TransportReply("NOT_SENT")
        try:
            r=self._exchange.exchange_a01(self._key,request)
            if type(r)is not TransportReply:return TransportReply("UNKNOWN")
            if r.outcome in ("NOT_SENT","UNKNOWN"):
                return r if r.raw_reply is None and r.usage is None else TransportReply("UNKNOWN")
            if r.outcome!="COMPLETE" or type(r.raw_reply)is not bytes or not 1<=len(r.raw_reply)<=65536 or type(r.usage)is not Usage:
                return TransportReply("UNKNOWN")
            i,o,c=r.usage.input_tokens,r.usage.output_tokens,r.usage.cost_microusd
            maximum=(i*INPUT_RATE+o*OUTPUT_RATE+999999)//1000000
            if (not all(type(x)is int for x in (i,o,c)) or not 1<=i<=request.max_input_tokens or
                not 1<=o<=request.max_output_tokens or i+o>CONTEXT_TOKENS or
                not 0<=c<=min(maximum,request.max_cost_microusd,before.budget_cap_microusd)):
                return TransportReply("UNKNOWN")
            # The canonical RoleExecutionCoordinator still independently
            # normalizes A01 artifacts and records its durable outcome. This
            # reply is not an accepted draft, a usage receipt or budget settlement.
            return r
        except Exception:return TransportReply("UNKNOWN")

def review_startup_status():
    return {"production":"HOLD","worker_composition_authorized":False,
            "source_access_authorized":False,"provider_send_authorized":False,
            "real_identity_provisioned":False,"independent_review_authorized":False}
