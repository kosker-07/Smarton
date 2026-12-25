"""Explicit fictional-loopback A01 transport component.

It does not consume canonical provider permits, read or decrypt credentials, or
accept configurable network hosts. No production entrypoint imports it. The
fixture permit issuer is a separate authority integration, not established by
this class or its component tests. Default OFF.
"""
from dataclasses import dataclass
import http.client,os,re,socket,ssl,threading,time
from hashlib import sha256
from internal.contracts.provider_response import json_body_length,verified_body
from .role_execution import TransportRequest,TransportReply,Usage
from .deepseek_strategy_transport import (_payload,_int,_sha,_hex,_parse,MODEL,RATE,PATH,INPUT_RATE,OUTPUT_RATE,MAX_RESPONSE,
    CONTEXT_TOKENS,SEND_CONTEXT_TOKENS,TokenCountEvidence,DeepSeekResponseEvidence)
FIXTURE_DB='smarton_w07_service'
FIXTURE_TENANT='Lale'
FIXTURE_SUBJECT='Okur'
FIXTURE_HOST='127.0.0.1'
FIXTURE_PORT=4443
FIXTURE_BEARER='smarton-fictional-loopback-only'
MODE='FICTIONAL_LOOPBACK_A01'
def _hex48(value):return type(value) is str and re.fullmatch('[a-f0-9]{48}',value) is not None

@dataclass(frozen=True,slots=True,repr=False)
class FixtureScope:
    database:str
    tenant:str
    subject:str
    request_key:str
    job_key:str
    owner_plan_sha256:str
    tls_peer_sha256:str
    mode:str=MODE
    def valid(self):
        return ((self.database,self.tenant,self.subject,self.mode)==(FIXTURE_DB,FIXTURE_TENANT,FIXTURE_SUBJECT,MODE)
            and _hex48(self.request_key) and _hex48(self.job_key) and _hex(self.owner_plan_sha256) and _hex(self.tls_peer_sha256))

@dataclass(frozen=True,slots=True,repr=False)
class FixtureLoopbackPermit:
    """Distinct from DeepSeekDispatchPermit: no credential reference or provider endpoint."""
    scope:FixtureScope
    request_sha256:str
    payload_sha256:str
    configuration_sha256:str
    deadline:int
    approved_input_tokens:int
    owner_cap_microusd:int
    evidence_sha256:tuple
    tokenizer_sha256:str
    pricing_sha256:str
    mode:str=MODE

def _exchange(body,timeout,context,peer_sha,before_write):
    deadline=time.monotonic()+timeout
    left=lambda:deadline-time.monotonic()
    # Literal IP and fixed port. No DNS lookup for a provider hostname and no proxy option.
    conn=http.client.HTTPSConnection(FIXTURE_HOST,FIXTURE_PORT,timeout=timeout,context=context)
    timer=reply=watchdog=None
    try:
        conn.connect()
        if left()<=0 or conn.sock is None:raise TimeoutError()
        sock=conn.sock
        if sock.getpeername()[0]!=FIXTURE_HOST or sha256(sock.getpeercert(binary_form=True)).hexdigest()!=peer_sha:raise ValueError('fixture peer')
        watchdog=socket.socket(fileno=os.dup(sock.fileno()))  # duplicate underlying TCP descriptor, not SSL wrapper
        def abort():
            try:watchdog.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        timer=threading.Timer(left(),abort);timer.daemon=True;timer.start()
        before_write()
        if left()<=0:raise TimeoutError()
        # Synthetic constant only; there is deliberately no credential argument/resolver.
        conn.request('POST',PATH,body=body,headers={'Authorization':'Bearer '+FIXTURE_BEARER,'Content-Type':'application/json','Accept':'application/json','Accept-Encoding':'identity'})
        reply=conn.getresponse()
        if reply.status!=200:raise ValueError('fixture response')
        length=json_body_length(reply,MAX_RESPONSE);raw=reply.read(MAX_RESPONSE+1)
        if left()<=0:raise TimeoutError()
        return verified_body(raw,length,MAX_RESPONSE)
    finally:
        if timer is not None:timer.cancel();timer.join()
        if watchdog is not None:watchdog.close()
        try:
            if reply is not None:reply.close()
        finally:conn.close()

@dataclass(frozen=True,slots=True,repr=False)
class ManifestA01FixtureTransport:
    scope:FixtureScope
    fixture_ca_pem:str
    consume_fixture_permit:object
    reverify_fixture_permit:object
    verify_fixture_usage:object
    token_count:object
    enabled:bool=False
    clock:object=time.time
    def __call__(self,req):
        sent=False
        try:
            if self.enabled is not True or type(self.scope) is not FixtureScope or not self.scope.valid() or not all(map(callable,(self.consume_fixture_permit,self.reverify_fixture_permit,self.verify_fixture_usage,self.token_count,self.clock))):return TransportReply('NOT_SENT')
            if type(req) is not TransportRequest or req.role!='A01' or not req.evidence or any(e.tenant!=FIXTURE_TENANT for e in req.evidence):return TransportReply('NOT_SENT')
            if type(self.fixture_ca_pem) is not str or len(self.fixture_ca_pem)>16384:return TransportReply('NOT_SENT')
            # Independent offline fixture permission pins the exact single peer certificate.
            if sha256(ssl.PEM_cert_to_DER_cert(self.fixture_ca_pem)).hexdigest()!=self.scope.tls_peer_sha256:return TransportReply('NOT_SENT')
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version=ssl.TLSVersion.TLSv1_2
            context.check_hostname=True;context.verify_mode=ssl.CERT_REQUIRED
            context.load_verify_locations(cadata=self.fixture_ca_pem)
            body=_payload(req);digest=_sha(body)
            permit=self.consume_fixture_permit(req,digest)
            if (type(permit) is not FixtureLoopbackPermit or permit.mode!=MODE or permit.scope!=self.scope or permit.request_sha256!=req.request_sha256 or permit.payload_sha256!=digest
                or not all(_hex(x) for x in (permit.configuration_sha256,permit.tokenizer_sha256,permit.pricing_sha256))
                or not _int(permit.deadline,int(self.clock())+1,req.deadline) or not _int(permit.approved_input_tokens,1,req.max_input_tokens)
                or not _int(permit.owner_cap_microusd,1,100_000_000) or permit.evidence_sha256!=tuple(e.sha256 for e in req.evidence)):return TransportReply('NOT_SENT')
            count=self.token_count(body,MODEL,permit.configuration_sha256)
            if type(count) is not TokenCountEvidence or (count.payload_sha256,count.configuration_sha256,count.tokenizer_sha256,count.basis)!=(digest,permit.configuration_sha256,permit.tokenizer_sha256,'TOKENIZER') or not _int(count.input_tokens,1,permit.approved_input_tokens):return TransportReply('NOT_SENT')
            if count.input_tokens+req.max_output_tokens>SEND_CONTEXT_TOKENS:return TransportReply('NOT_SENT')
            maximum=(permit.approved_input_tokens*INPUT_RATE+req.max_output_tokens*OUTPUT_RATE+999999)//1000000
            if maximum>min(permit.owner_cap_microusd,req.max_cost_microusd):return TransportReply('NOT_SENT')
            def before_write():
                nonlocal sent
                if sent or self.reverify_fixture_permit(req,digest)!=permit or self.clock()>=permit.deadline:raise ValueError('fixture permission changed')
                sent=True
            timeout=min(30,permit.deadline-self.clock())
            if timeout<=0:return TransportReply('NOT_SENT')
            raw=_exchange(body,timeout,context,self.scope.tls_peer_sha256,before_write)
            if not sent or type(raw) is not bytes or not 1<=len(raw)<=MAX_RESPONSE:raise ValueError()
            obj=_parse(raw);cs=obj['choices']
            if obj.get('model')!=MODEL or type(obj.get('id')) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,180}',obj['id']) or type(cs) is not list or len(cs)!=1 or cs[0].get('index')!=0 or cs[0].get('finish_reason')!='stop':raise ValueError()
            msg=cs[0]['message'];reply=msg.get('content')
            if msg.get('role')!='assistant' or any(msg.get(k) for k in ('tool_calls','server_tool_calls','reasoning_content','annotations','refusal')) or type(reply) is not str or not 1<=len(reply.encode('utf-8'))<=65536:raise ValueError()
            u=obj['usage'];inp,out=u['prompt_tokens'],u['completion_tokens']
            if not _int(inp,1,permit.approved_input_tokens) or not _int(out,1,req.max_output_tokens) or u['total_tokens']!=inp+out or inp+out>CONTEXT_TOKENS or self.clock()>=permit.deadline:raise ValueError()
            ceiling=(inp*INPUT_RATE+out*OUTPUT_RATE+999999)//1000000
            evidence=DeepSeekResponseEvidence(req.request_sha256,digest,_sha(('deepseek:'+obj['id']).encode('ascii')),_sha(raw),_sha(reply.encode('utf-8')),MODEL,inp,out,ceiling,permit.configuration_sha256,RATE,permit.tokenizer_sha256,permit.pricing_sha256)
            usage=self.verify_fixture_usage(evidence)
            if type(usage) is not Usage or (usage.input_tokens,usage.output_tokens)!=(inp,out) or not _int(usage.cost_microusd,0,min(ceiling,maximum,req.max_cost_microusd)):raise ValueError()
            return TransportReply('COMPLETE',reply.encode('utf-8'),usage)
        except Exception:return TransportReply('UNKNOWN' if sent else 'NOT_SENT')
