"""Review-only DeepSeek provider credential/TLS custody boundary.

NOT a deployed broker, not a new dispatch authority or credential issuer.
No route to a real provider exists in this proposal. A real gateway must be
independently authenticated and provisioned in a separate trusted process:
worker exposes requests only, never decrypt material, resolver, permit callback,
or a network path to a provider. Existing role_attempt_runtime and dispatch
grants/stops are deliberately unchanged. The literal loopback wire is a test
of the boundary, not a substitute for production identity/network isolation.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from hashlib import sha256
import http.client
import re
import socket
import ssl
import threading
import time
from internal.contracts.provider_response import json_body_length,verified_body
from internal.skills.deepseek_strategy_transport import (
    MODEL,PATH,RATE,INPUT_RATE,OUTPUT_RATE,CONTEXT_TOKENS,SEND_CONTEXT_TOKENS,MAX_RESPONSE,
    DeepSeekDispatchPermit,TokenCountEvidence,DeepSeekResponseEvidence,_payload,_int,
)
from internal.skills.openai_transport import _parse
from internal.skills.loader import _hex,_id
from internal.skills.role_execution import (
    ExecutionKey,ApprovedEvidence,TransportRequest,TransportReply,Usage,_json,_sha,_key_ok,
)


@dataclass(frozen=True,slots=True,repr=False)
class BrokerLaunch:
    """Immutable, independently approved authority, never a worker-provided DTO."""
    key:ExecutionKey
    launch_sha256:str
    epoch:int
    owner_decision_sha256:str
    scope_grant_id:str
    request_sha256:str
    payload_sha256:str
    request_shape_sha256:str
    provider:str
    model:str
    credential_ref:str
    credential_generation:int
    configuration_sha256:str
    expires_at:int


class TrustedProviderGateway(ABC):
    """Broker-local trusted authority. No concrete production adapter exists.

    All methods bind the out-of-band authenticated worker/channel and the
    immutable independent launch to the exact currently approved owner,
    tenant/subject/job/worker/epoch/lease/attempt, reviewed payload/evidence,
    current provider credential generation/config and reserved cap. A caller
    must not supply the launch, its authority, a credential, or verifier.
    Canonical locks, durable one-shot consumption, and revocation must be
    enforced by the production gateway, not by these abstract Python types.
    """
    @abstractmethod
    def authenticated_launch(self)->BrokerLaunch|None:
        """Derive exact authority from authenticated peer and independent approval."""

    @abstractmethod
    def consume_exact(self,launch,request,payload_sha256)->DeepSeekDispatchPermit|None:
        """Atomically revalidate live launch and current claim; commit one canonical
        consumption. Already consumed, terminal, or unknown must never return
        another permit, across restart/worker/process. None is definitive denial."""

    @abstractmethod
    def count(self,launch,permit,body)->TokenCountEvidence:
        """Independent exact pinned tokenizer (or existing bounded byte proof)."""

    @abstractmethod
    def resolve_credential_current(self,launch,permit)->str|None:
        """Inside broker only, after durable admission and a fresh exact authorization
        check under canonical scope/credential locks; decrypt exact current
        credential generation. No public resolver or key returned to caller."""

    @abstractmethod
    def reverify_after_tls(self,launch,request,payload_sha256,permit)->DeepSeekDispatchPermit|None:
        """Broker alone invokes after actual authenticated TLS; atomically revalidate
        every independent launch/current source/owner/grant/budget/key epoch and
        consume exact canonical one-shot PRESEND. No raw key is returned here."""

    @abstractmethod
    def verify_usage(self,launch,evidence)->Usage|None:
        """Existing independent usage verification/receipt contract."""

    @abstractmethod
    def record_terminal(self,launch,outcome,reply_sha256)->bool:
        """Durably record terminal outcome in same exact consumed lineage. Unknown
        or uncertain completion never reopens the consumed launch. This is not
        an approval, a settlement, or an authorization to retry."""


@dataclass(frozen=True,slots=True,repr=False)
class LiteralLoopbackTLSReviewWire:
    """Actual TLS wire for disposable proof only; no DNS, external address,
    URL, redirect, alternate provider or caller-selected request path."""
    port:int
    certificate_pem:bytes
    certificate_sha256:str

    def _send_once(self,body,key,timeout,presend):
        if not _int(self.port,1,65535) or not _hex(self.certificate_sha256) or type(self.certificate_pem) is not bytes or not 1<=len(self.certificate_pem)<=16384:
            raise ValueError()
        # Mandatory cert validation and literal IP SAN, plus exact leaf pin.
        ctx=ssl.create_default_context(cadata=self.certificate_pem.decode('ascii'))
        if not ctx.check_hostname or ctx.verify_mode!=ssl.CERT_REQUIRED:raise ValueError()
        deadline=time.monotonic()+timeout
        left=lambda:deadline-time.monotonic()
        conn=http.client.HTTPSConnection('127.0.0.1',self.port,timeout=timeout,context=ctx)
        timer=reply=None
        try:
            conn.connect()
            sock=conn.sock
            if left()<=0 or type(sock) is not ssl.SSLSocket or sock.getpeername()[0]!='127.0.0.1':
                raise ValueError()
            peer=sock.getpeercert(binary_form=True)
            if type(peer) is not bytes or sha256(peer).hexdigest()!=self.certificate_sha256:
                raise ValueError()
            def abort():
                try:sock.shutdown(socket.SHUT_RDWR)
                except OSError:pass
            timer=threading.Timer(left(),abort);timer.daemon=True;timer.start()
            # This closure cannot be invoked by the worker: it runs this
            # process's gateway only after an actual checked TLS handshake.
            presend()
            if left()<=0:raise TimeoutError()
            conn.request('POST',PATH,body=body,headers={'Authorization':'Bearer '+key,'Content-Type':'application/json','Accept':'application/json','Accept-Encoding':'identity'})
            reply=conn.getresponse()
            if reply.status!=200:raise ValueError()
            length=json_body_length(reply,MAX_RESPONSE);raw=reply.read(MAX_RESPONSE+1)
            if left()<=0:raise TimeoutError()
            return verified_body(raw,length,MAX_RESPONSE)
        finally:
            if timer is not None:timer.cancel()
            try:
                if reply is not None:reply.close()
            finally:conn.close()


def exact_request_shape_sha256(req):
    """Bind worker request metadata not all present in the provider body.
    This digest is committed by the trusted independent launch, not accepted
    as approval just because a worker knows or computes it."""
    if type(req) is not TransportRequest or type(req.evidence) is not tuple or type(req.schema_json) is not bytes:
        raise ValueError()
    if any(type(e) is not ApprovedEvidence for e in req.evidence):raise ValueError()
    return _sha(_json({
        'route':req.route,'model':req.model,'provider':req.provider,'role':req.role,
        'request_sha256':req.request_sha256,'idempotency_key':req.idempotency_key,
        'contract_sha256':req.contract_sha256,'envelope_sha256':req.envelope_sha256,
        'schema_sha256':_sha(req.schema_json),'steps':req.steps,
        'evidence':[(e.tenant,e.artifact_id,e.sha256,e.model_input_authorized,e.approved_provider,e.scope_grant_id)
                    for e in req.evidence],
        'max_input_tokens':req.max_input_tokens,'max_output_tokens':req.max_output_tokens,
        'max_cost_microusd':req.max_cost_microusd,'deadline':req.deadline,
    }))


def _exact_launch(launch,req,digest,now):
    return (type(launch) is BrokerLaunch and _key_ok(launch.key) and
            all(_hex(x) for x in (launch.launch_sha256,launch.owner_decision_sha256,
                 launch.request_sha256,launch.payload_sha256,launch.request_shape_sha256,launch.configuration_sha256))
            and _int(launch.epoch,1,2**63-1) and _int(launch.credential_generation,1,2**63-1)
            and _id(launch.scope_grant_id)
            and type(launch.credential_ref) is str
            and re.fullmatch(r'deepseek-ref-[A-Za-z0-9_-]{1,78}',launch.credential_ref) is not None
            and (launch.provider,launch.model)==('deepseek',MODEL)
            and (req.provider,req.model,req.request_sha256,digest,exact_request_shape_sha256(req))==
                (launch.provider,launch.model,launch.request_sha256,launch.payload_sha256,launch.request_shape_sha256)
            and _int(req.deadline,int(now)+1,2**63-1)
            and _int(launch.expires_at,int(now)+1,req.deadline)
            and all(e.tenant==launch.key.tenant and e.scope_grant_id==launch.scope_grant_id for e in req.evidence))


def _exact_permit(permit,launch,req,digest,now):
    # Same provider contract, context/cap/evidence checks as canonical
    # DeepSeekStrategyTransport, with extra exact independent launch binding.
    return (type(permit) is DeepSeekDispatchPermit and
            (permit.provider,permit.model,permit.request_sha256,permit.payload_sha256,
             permit.configuration_sha256,permit.credential_ref,permit.rate_version)==
            ('deepseek',MODEL,req.request_sha256,digest,launch.configuration_sha256,launch.credential_ref,RATE)
            and _int(permit.deadline,int(now)+1,min(req.deadline,launch.expires_at))
            and _int(permit.approved_input_tokens,1,req.max_input_tokens)
            and _int(permit.owner_cap_microusd,1,100_000_000)
            and _hex(permit.tokenizer_sha256) and _hex(permit.pricing_sha256)
            and permit.approved_evidence_sha256==tuple(e.sha256 for e in req.evidence))


@dataclass(frozen=True,slots=True,repr=False)
class TrustedProviderTransportBrokerProposal:
    """Only public operation accepts the request, never key/permit/launch IDs.
    Composition must be broker-side, not in the worker. This version is
    deliberately review-only and refuses every wire other than exact literal
    loopback TLS; production routing and provisioning remain unimplemented."""
    gateway:TrustedProviderGateway|None=None
    wire:LiteralLoopbackTLSReviewWire|None=None
    enabled:bool=False
    clock:object=time.time

    def execute(self,req):
        if self.enabled is not True or not isinstance(self.gateway,TrustedProviderGateway) or type(self.wire) is not LiteralLoopbackTLSReviewWire or not callable(self.clock):
            return TransportReply('NOT_SENT')
        try:
            launch=self.gateway.authenticated_launch()
            body=_payload(req);digest=_sha(body)
            if not _exact_launch(launch,req,digest,self.clock()):return TransportReply('NOT_SENT')
        except Exception:return TransportReply('NOT_SENT')
        try:permit=self.gateway.consume_exact(launch,req,digest)
        except Exception:
            # Unconfirmed durable admission cannot authorize another attempt.
            return TransportReply('UNKNOWN')
        if permit is None:return TransportReply('NOT_SENT')
        result=self._consumed(launch,req,body,digest,permit)
        try:
            if self.gateway.record_terminal(launch,result.outcome,_sha(result.raw_reply) if result.outcome=='COMPLETE' else None) is not True:
                return TransportReply('UNKNOWN')
        except Exception:return TransportReply('UNKNOWN')
        return result

    def _consumed(self,launch,req,body,digest,permit):
        sent=False
        uncertain=False
        try:
            if not _exact_permit(permit,launch,req,digest,self.clock()):return TransportReply('NOT_SENT')
            count=self.gateway.count(launch,permit,body)
            if type(count) is not TokenCountEvidence or (count.payload_sha256,count.configuration_sha256)!=(digest,permit.configuration_sha256) or not (
                count.basis=='TOKENIZER' and count.tokenizer_sha256==permit.tokenizer_sha256 or
                count.basis=='BYTE_BOUND' and count.tokenizer_sha256=='' and count.input_tokens==len(body) and permit.approved_input_tokens==CONTEXT_TOKENS) or not _int(count.input_tokens,1,permit.approved_input_tokens):
                return TransportReply('NOT_SENT')
            if count.input_tokens+req.max_output_tokens>SEND_CONTEXT_TOKENS:return TransportReply('NOT_SENT')
            maximum=(permit.approved_input_tokens*INPUT_RATE+req.max_output_tokens*OUTPUT_RATE+999999)//1000000
            if maximum>min(permit.owner_cap_microusd,req.max_cost_microusd):return TransportReply('NOT_SENT')
            if not _exact_launch(launch,req,digest,self.clock()):return TransportReply('NOT_SENT')
            key=self.gateway.resolve_credential_current(launch,permit)
            # Secret is broker-process-local. Never in response, repr, caller
            # DTO, fixture assert messages, or separate resolver exposed to worker.
            if type(key) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{20,512}',key):return TransportReply('NOT_SENT')
            def presend():
                nonlocal sent,uncertain
                if sent or self.clock()>=min(permit.deadline,launch.expires_at):raise ValueError()
                try:
                    current=self.gateway.reverify_after_tls(launch,req,digest,permit)
                except Exception:
                    uncertain=True
                    raise
                if current!=permit or self.clock()>=min(permit.deadline,launch.expires_at):raise ValueError()
                # One-shot durable reverify happened. Any subsequent ambiguity
                # is UNKNOWN, never a second attempt.
                sent=True
            timeout=min(30,permit.deadline-self.clock(),launch.expires_at-self.clock())
            if timeout<=0:return TransportReply('NOT_SENT')
            raw=self.wire._send_once(body,key,timeout,presend)
            if not sent or type(raw) is not bytes or not 1<=len(raw)<=MAX_RESPONSE or key.encode('ascii') in raw:raise ValueError()
            obj=_parse(raw);cs=obj['choices']
            if obj.get('model')!=MODEL or type(obj.get('id')) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,180}',obj['id']) or type(cs) is not list or len(cs)!=1 or cs[0].get('index')!=0 or cs[0].get('finish_reason')!='stop':raise ValueError()
            msg=cs[0]['message'];reply=msg.get('content')
            if msg.get('role')!='assistant' or any(msg.get(k) for k in ('tool_calls','server_tool_calls','reasoning_content','annotations','refusal')) or type(reply) is not str or not 1<=len(reply.encode('utf-8'))<=65536 or key in reply:raise ValueError()
            # Refuse any direct credential echo in the worker-visible content (including JSON decoding above).
            # This is not an attestation about a real provider or covert encodings.
            del key
            u=obj['usage'];inp,out=u['prompt_tokens'],u['completion_tokens']
            if not _int(inp,1,permit.approved_input_tokens) or not _int(out,1,req.max_output_tokens) or u['total_tokens']!=inp+out or inp+out>CONTEXT_TOKENS or self.clock()>=min(permit.deadline,launch.expires_at):raise ValueError()
            ceiling=(inp*INPUT_RATE+out*OUTPUT_RATE+999999)//1000000
            evidence=DeepSeekResponseEvidence(req.request_sha256,digest,_sha(('deepseek:'+obj['id']).encode('ascii')),_sha(raw),_sha(reply.encode('utf-8')),MODEL,inp,out,ceiling,permit.configuration_sha256,RATE,permit.tokenizer_sha256,permit.pricing_sha256)
            usage=self.gateway.verify_usage(launch,evidence)
            if type(usage) is not Usage or (usage.input_tokens,usage.output_tokens)!=(inp,out) or not _int(usage.cost_microusd,0,min(ceiling,maximum,req.max_cost_microusd)):raise ValueError()
            return TransportReply('COMPLETE',reply.encode('utf-8'),usage)
        except Exception:
            return TransportReply('UNKNOWN' if sent or uncertain else 'NOT_SENT')
