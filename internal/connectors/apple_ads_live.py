"""Apple Ads Platform v1, scoped read-only campaign taps; never a write endpoint."""
from dataclasses import dataclass
from datetime import datetime,timedelta,timezone
from hashlib import sha256
import http.client,json,math,os,re,socket,ssl,time
from threading import Timer
from internal.contracts.provider_response import json_body_length,verified_body
from internal.connectors.marketing_reports import APPLE,MarketingBinding,_binding_ok,_json
from internal.connectors.read_broker import Aggregate,Decision,Grant,ReadBroker,ReviewedAdapter,Result
from internal.contracts.service import Context

HOST='api.ads.apple.com'
ACL='/v1/acls'
REPORT='/v1/reports/apps/campaigns/query'
READ_ROLES=frozenset({'API Account Read Only','Limited Access: API Read Only','API Read Only'})
MAX_RESPONSE=65536
_SCOPE=frozenset({'campaign_group:read:taps'})
_ID=re.compile(r'[1-9][0-9]{0,18}',re.ASCII)
_REF=re.compile(r'[A-Za-z0-9_-]{1,96}',re.ASCII)
_TOKEN=re.compile(r'[A-Za-z0-9._~+/=-]{20,4096}',re.ASCII)
def _reject():raise ValueError('Apple Ads observation unavailable')
def _id(v):return type(v) is str and _ID.fullmatch(v) is not None and int(v)<2**63
def _eqid(v,w):return type(v) is int and 0<v<2**63 and str(v)==w
def _clock(fn):
    n=fn()
    if type(n) not in (int,float) or not math.isfinite(n) or not 0<n<253402300799:_reject()
    return int(n)
def _document(raw):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_RESPONSE:_reject()
    def pairs(items):
        v=dict(items)
        if len(v)!=len(items):_reject()
        return v
    try:v=json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=lambda _:_reject())
    except (ValueError,UnicodeError,RecursionError):_reject()
    if type(v) is not dict or v.get('error') is not None:_reject()
    return v

@dataclass(frozen=True,repr=False)
class AppleBinding:
    inventory:MarketingBinding
    subject:str
    credential_ref:str
    org_id:str

@dataclass(frozen=True,repr=False)
class AppleAccessToken:
    value:str
    expires_at:int
    credential_ref:str
    tenant:str
    subject:str
    account:str

@dataclass(frozen=True,repr=False)
class AppleObservation:
    """Private receipt input only; no provider wire, auth token, or IDs."""
    binding_sha256:bytes
    grant_generation:int
    request_sha256:bytes
    acl_sha256:bytes
    report_sha256:bytes
    day:str
    as_of:int
    taps:int
    verified_transport:bool=False

def _request(binding,day):
    return _json({'pagination':{'offset':0,'pageSize':1},
        'filters':[{'field':'campaignId','operator':'EQUALS','value':binding.inventory.campaign_id}],
        'fields':['taps','localSpend'],'timeRange':{'start':day,'end':day,'timeZone':'UTC'}})

def _acl(raw,b):
    doc=_document(raw)
    if set(doc)-{'result','error'}:_reject()
    result=doc.get('result')
    if type(result) is not dict or set(result)!={'acls'} or type(result['acls']) is not list or len(result['acls'])!=1:_reject()
    row=result['acls'][0]
    if type(row) is not dict or set(row)!={'adAccount','roles'}:_reject()
    account=row['adAccount'];roles=row['roles']
    if type(account) is not dict or not _eqid(account.get('id'),b.inventory.provider_account) or not _eqid(account.get('orgId'),b.org_id):_reject()
    if type(roles) is not list or not roles or any(type(x) is not str or x not in READ_ROLES for x in roles) or len(set(roles))!=len(roles):_reject()

def _report(raw,b):
    doc=_document(raw)
    if set(doc)-{'result','pagination','error'}:_reject()
    page=doc.get('pagination')
    if type(page) is not dict or set(page)!={'offset','pageSize','totalCount'} or any(type(page[k]) is not int for k in page) or page!={'offset':0,'pageSize':1,'totalCount':1}:_reject()
    result=doc.get('result')
    if type(result) is not dict or set(result)-{'rows','summary'} or type(result.get('rows')) is not list or len(result['rows'])!=1:_reject()
    row=result['rows'][0]
    if type(row) is not dict or set(row)-{'metadata','totalMetrics','granularMetrics'} or row.get('granularMetrics',[])!=[]:_reject()
    meta=row.get('metadata')
    # Reject even unexpected dimensions: no demographic or geographic segmentation.
    known={'id','name','adAccountId','promotedObjectType','promotedObjectId','promotedObject','bidStrategy','status','deleted','displayStatus','modificationTime','creationTime','systemStatus','systemStatusReasons','billingEvent','systemStatusLimitingReasons','targeting','dailyBudget','startTime','endTime','lifetimeBudget'}
    if type(meta) is not dict or set(meta)-known or not _eqid(meta.get('id'),b.campaign_id) or not _eqid(meta.get('adAccountId'),b.provider_account) or meta.get('promotedObjectType')!='APPSTORE_APP' or meta.get('promotedObjectId')!=b.app_id or meta.get('deleted') is not False:_reject()
    metrics=row.get('totalMetrics')
    if type(metrics) is not dict or set(metrics)!={'taps','localSpend'}:_reject()
    taps=metrics['taps'];spend=metrics['localSpend']
    if type(taps) is not int or not 0<=taps<=2**53-1 or type(spend) is not dict or set(spend)!={'amount','currency'} or spend['currency']!=b.currency or type(spend['amount']) is not str or not re.fullmatch(r'(0|[1-9][0-9]{0,14})(\.[0-9]{1,8})?',spend['amount']):_reject()
    summary=result.get('summary')
    if summary is not None:
        if type(summary) is not dict or set(summary)!={'grandTotal'} or summary['grandTotal']!=metrics or type(summary['grandTotal'].get('taps')) is not int:_reject()
    return taps

def _https(method,path,body,token,account):
    """Only two fixed endpoints, no redirects, proxy, arbitrary URI or retry."""
    if (method,path)==('GET',ACL):
        if body is not None or account is not None:_reject()
    elif (method,path)==('POST',REPORT):
        if type(body) is not bytes or not _id(account):_reject()
    else:_reject()
    if type(token) is not str or not _TOKEN.fullmatch(token):_reject()
    headers={'Authorization':'Bearer '+token,'Accept':'application/json','Accept-Encoding':'identity'}
    if method=='POST':headers.update({'X-AP-Context':'adAccountId='+account,'Content-Type':'application/json'})
    return _bounded_json_https(HOST,method,path,body,headers,MAX_RESPONSE)

def _bounded_json_https(host,method,path,body,headers,limit):
    # Internal fixed-provider callers must validate paths before reaching this helper.
    conn=http.client.HTTPSConnection(host,443,timeout=10,context=ssl.create_default_context())
    timer=watch=reply=None
    try:
        conn.connect()
        if conn.sock is None:_reject()
        watch=socket.socket(fileno=os.dup(conn.sock.fileno()))
        deadline=time.monotonic()+10
        def stop():
            try:watch.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        timer=Timer(10,stop);timer.daemon=True;timer.start()
        conn.request(method,path,body,headers)
        reply=conn.getresponse()
        if reply.status!=200:_reject()
        declared=json_body_length(reply,limit);raw=reply.read(limit+1)
        if time.monotonic()>=deadline:_reject()
        return verified_body(raw,declared,limit)
    except Exception:raise ValueError('Apple Ads observation unavailable') from None
    finally:
        if timer is not None:timer.cancel()
        if watch is not None:watch.close()
        try:
            if reply is not None:reply.close()
        finally:conn.close()

class AppleAdsReportClient:
    """Real read transport is disabled unless enabled and explicitly authorized."""
    def __init__(self,token_resolver,*,enabled=False,transport=None,clock=time.time):
        if not callable(token_resolver) or (transport is not None and not callable(transport)) or not callable(clock):_reject()
        self.enabled=enabled is True;self.actual_transport=transport is None
        self._resolve=token_resolver;self._send=transport or _https;self._clock=clock
    def read(self,binding,grant,*,authorize):
        if not self.enabled or type(binding) is not AppleBinding or type(binding.inventory) is not MarketingBinding or type(grant) is not Grant or not callable(authorize):_reject()
        b=binding.inventory
        if not _binding_ok(b,b.tenant,APPLE,b.account,grant) or not _id(binding.org_id) or type(binding.credential_ref) is not str or not _REF.fullmatch(binding.credential_ref) or (grant.tenant,grant.subject,grant.source,grant.account)!=(b.tenant,binding.subject,APPLE,b.account) or grant.active is not True or grant.membership_active is not True or type(grant.scopes) is not frozenset or grant.scopes!=_SCOPE or type(grant.expires_at) is not int:_reject()
        begin=_clock(self._clock)
        if grant.expires_at<=begin or authorize() is not True:_reject()
        try:token=self._resolve(binding)
        except Exception:raise ValueError('Apple Ads observation unavailable') from None
        if type(token) is not AppleAccessToken or (token.tenant,token.subject,token.account,token.credential_ref)!=(b.tenant,binding.subject,b.account,binding.credential_ref) or type(token.value) is not str or not _TOKEN.fullmatch(token.value) or type(token.expires_at) is not int:_reject()
        def current():
            now=_clock(self._clock)
            if now<begin or now+15>=min(grant.expires_at,token.expires_at) or authorize() is not True:_reject()
            return now
        current()
        try:
            acl=self._send('GET',ACL,None,token.value,None);_acl(acl,binding)
            current()
            # Closed UTC day; provider observations may still be revised. No finality claim.
            day=(datetime.fromtimestamp(begin,timezone.utc).date()-timedelta(days=1)).isoformat()
            body=_request(binding,day)
            raw=self._send('POST',REPORT,body,token.value,b.provider_account)
            count=_report(raw,b)
            end=current()
        except Exception:raise ValueError('Apple Ads observation unavailable') from None
        if datetime.fromtimestamp(end,timezone.utc).date()!=datetime.fromtimestamp(begin,timezone.utc).date():_reject()
        return AppleObservation(b.fingerprint,grant.generation,sha256(body).digest(),sha256(acl).digest(),sha256(raw).digest(),day,end,count,self.actual_transport is True)

class AppleAdsLiveBroker:
    """No customer-controlled selectors; actual transport only; committed receipt before disclosure."""
    def __init__(self,postgres,binding_repository,client,receipt_writer,*,source_authorizer,clock=time.time):
        if type(client) is not AppleAdsReportClient or not all(map(callable,(binding_repository,receipt_writer,source_authorizer,clock))):_reject()
        self._db=postgres;self._bind=binding_repository;self._client=client;self._receipt=receipt_writer;self._author=source_authorizer;self._clock=clock
    def handle(self,context,request):
        if not self._client.enabled or not self._client.actual_transport:return Result(Decision.UNAVAILABLE)
        if type(context) is not Context or context.mfa is not True:return Result(Decision.UNAUTHORIZED)
        scopes=[];observations=[]
        def grant_repo(tenant,subject,source,account):
            if source!=APPLE:return None
            b=self._bind(tenant,subject,account);g=self._db._grant(context,tenant,subject,source,account)
            if type(b) is not AppleBinding or b.subject!=subject or not _binding_ok(b.inventory,tenant,source,account,g):return None
            if scopes and scopes[0]!=(b,g):return None
            if not scopes:scopes.append((b,g))
            return g
        def read(tenant,account,metric):
            if not scopes or metric!='taps':return None
            b,g=scopes[0]
            def current():return grant_repo(tenant,context.subject,APPLE,account)==g and self._author(context,b,g) is True
            o=self._client.read(b,g,authorize=current)
            if not current():return None
            receipt=self._receipt(context,b,g,o)
            if type(receipt) is not bytes or len(receipt)!=32 or not current():return None
            observations.append((o,receipt))
            return Aggregate(tenant,account,APPLE,metric,o.day,o.as_of,o.taps)
        result=ReadBroker(grant_repo,[ReviewedAdapter(APPLE,read)],clock=self._clock,audit=lambda d:self._db._audit(context,d)).handle(context,request)
        if result.decision is not Decision.OK:return result
        if len(scopes)!=1 or len(observations)!=1:return Result(Decision.UNAVAILABLE)
        b,g=scopes[0]
        try:
            if grant_repo(context.tenant,context.subject,APPLE,b.inventory.account)!=g or self._author(context,b,g) is not True:return Result(Decision.UNAVAILABLE)
            _,receipt=observations[0]
        except Exception:return Result(Decision.UNAVAILABLE)
        return Result(Decision.OK,{**result.data,'provider':'Apple Ads Platform API','quality':'observed_not_final','receiptSha':receipt.hex()})
