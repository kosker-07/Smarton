"""Disabled by default, synthetic-only DeepSeek probe. Not SMARTon provider readiness.

No caller prompts, tools, customer data or publish. No shared OpenAI key vault.
Trusted operator must provide separately committed one-use permit; no retry.
"""
from dataclasses import dataclass
from hashlib import sha256
import http.client,json,re,ssl,time,threading,socket
from internal.contracts.provider_response import json_body_length,verified_body

HOST='api.deepseek.com';PATH='/chat/completions';MODEL='deepseek-flash'
MAX_OUTPUT=128
# Conservative full documented 1M context at peak uncached price; no token estimate.
MAX_INPUT=1_000_000
INPUT_RATE=300_000;OUTPUT_RATE=1_200_000
CEILING=(MAX_INPUT*INPUT_RATE+MAX_OUTPUT*OUTPUT_RATE+999_999)//1_000_000
MAX_RESPONSE=65536
RATE_VERSION='deepseek-peak-2026-12-24'
BODY=json.dumps({'model':MODEL,'messages':[{'role':'system','content':'Return a JSON object with exactly one string field called draft. No real brand, person, or customer.'},{'role':'user','content':'Write one short, fictional marketing strategy draft for Imaginary Paperclips. Output JSON only.'}],'thinking':{'type':'disabled'},'response_format':{'type':'json_object'},'max_tokens':MAX_OUTPUT,'stream':False},sort_keys=True,separators=(',',':')).encode('ascii')
PAYLOAD_SHA=sha256(BODY).hexdigest()
_HEX=re.compile('[0-9a-f]{64}',re.ASCII)
_KEY=re.compile('[A-Za-z0-9_-]{20,512}',re.ASCII)
def _sha(v):return sha256(v).hexdigest()
def _pairs(p):
    d=dict(p)
    if len(d)!=len(p):raise ValueError('duplicate')
    return d
def _parse(data):return json.loads(data,object_pairs_hook=_pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('constant')))
def _int(v,lo,hi):return type(v) is int and lo<=v<=hi

@dataclass(frozen=True,slots=True,repr=False)
class Permit:
    operation_sha256:str
    payload_sha256:str
    provider:str
    model:str
    rate_version:str
    deadline:int
    reserved_microusd:int
    credential_ref:str

@dataclass(frozen=True,slots=True)
class Result:
    state:str
    draft_sha256:str|None=None
    input_tokens:int|None=None
    output_tokens:int|None=None
    upper_bound_microusd:int|None=None

def _valid(p,now):
    return (type(p) is Permit and type(p.operation_sha256) is str and bool(_HEX.fullmatch(p.operation_sha256)) and p.payload_sha256==PAYLOAD_SHA and p.provider=='deepseek' and p.model==MODEL and p.rate_version==RATE_VERSION and _int(p.deadline,now+1,now+120) and _int(p.reserved_microusd,CEILING,310_000) and type(p.credential_ref) is str and bool(re.fullmatch('owner-deepseek-[A-Za-z0-9_-]{1,64}',p.credential_ref)))

def _https_once(credential,deadline,presend):
    remaining=lambda:deadline-time.monotonic()
    if remaining()<=0:raise TimeoutError()
    conn=http.client.HTTPSConnection(HOST,443,timeout=remaining(),context=ssl.create_default_context());timer=reply=None
    try:
        conn.connect()
        if remaining()<=0 or conn.sock is None:raise TimeoutError()
        sock=conn.sock
        def abort():
            try:sock.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        timer=threading.Timer(remaining(),abort);timer.daemon=True;timer.start()
        presend()
        if remaining()<=0:raise TimeoutError()
        conn.request('POST',PATH,body=BODY,headers={'Authorization':'Bearer '+credential,'Content-Type':'application/json','Accept':'application/json','Accept-Encoding':'identity'})
        reply=conn.getresponse()
        if reply.status!=200:raise ValueError()
        length=json_body_length(reply,MAX_RESPONSE);raw=reply.read(MAX_RESPONSE+1)
        if remaining()<=0:raise TimeoutError()
        return verified_body(raw,length,MAX_RESPONSE)
    finally:
        if timer is not None:timer.cancel()
        try:
            if reply is not None:reply.close()
        finally:conn.close()

def probe(*,provider_mode,consume,reverify,resolve,finalize,clock=time.time):
    """Consume before key; revalidate before bytes; finalization is atomic trusted callback.
    No metadata, key, response or prompt logged. No retries. Synthetic only.
    """
    sent=False
    try:
        if provider_mode!='temporary_deepseek_smoke' or not all(map(callable,(consume,reverify,resolve,finalize,clock))):return Result('NOT_SENT')
        now=int(clock());p=consume(PAYLOAD_SHA,CEILING)
        if not _valid(p,now):return Result('NOT_SENT')
        key=resolve(p.credential_ref)
        if type(key) is not str or not _KEY.fullmatch(key):return Result('NOT_SENT')
        after=int(clock())
        if not _valid(p,after):return Result('NOT_SENT')
        def presend():
            nonlocal sent
            if sent or reverify(p)!=p or not _valid(p,int(clock())):raise ValueError()
            # From here external outcome may be chargeable; never replay.
            sent=True
        raw=_https_once(key,time.monotonic()+min(20,p.deadline-after),presend)
        if not sent:raise ValueError()
        o=_parse(raw)
        if type(o) is not dict or o.get('model')!=MODEL or type(o.get('id')) is not str or not 1<=len(o['id'])<=256:raise ValueError()
        cs=o['choices']
        if type(cs) is not list or len(cs)!=1 or cs[0].get('finish_reason')!='stop' or cs[0].get('index')!=0:raise ValueError()
        msg=cs[0]['message']
        if msg.get('role')!='assistant' or any(msg.get(k) for k in ('tool_calls','server_tool_calls','reasoning_content','annotations','refusal')):raise ValueError()
        content=msg['content'];d=_parse(content)
        if type(d) is not dict or set(d)!={'draft'} or type(d['draft']) is not str or not 1<=len(d['draft'])<=1000:raise ValueError()
        u=o['usage'];inp,out=u['prompt_tokens'],u['completion_tokens']
        if not _int(inp,1,MAX_INPUT) or not _int(out,1,MAX_OUTPUT) or u['total_tokens']!=inp+out or inp+out>MAX_INPUT:raise ValueError()
        cost=(inp*INPUT_RATE+out*OUTPUT_RATE+999999)//1000000
        if cost>p.reserved_microusd or int(clock())>=p.deadline:raise ValueError()
        digest=_sha(content.encode('utf-8'))
        if finalize(p,_sha(raw),digest,inp,out,cost) is not True:raise ValueError()
        return Result('SYNTHETIC_DRAFT_ONLY',digest,inp,out,cost)
    except Exception:return Result('UNKNOWN_EXTERNAL' if sent else 'NOT_SENT')
