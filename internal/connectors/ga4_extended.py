"""046 fixed GA4 read-only report catalog; no customer arbitrary fields or requests."""
from dataclasses import dataclass
from datetime import datetime,timedelta,date
from hashlib import sha256
from decimal import Decimal,InvalidOperation
from types import MappingProxyType
from zoneinfo import ZoneInfo
import re,time
from internal.connectors.ga4_live import Binding,ScopedToken,SCOPE,_https
from internal.connectors.marketing_reports import GOOGLE,_binding_ok,_json,_body
from internal.connectors.read_broker import Grant
from internal.contracts.service import Context

from internal.connectors.ga4_extended_contract import CATALOG,METRICS,CHANNELS,MAX,MIN_GROUP
def fail():raise ValueError('extended GA4 aggregate unavailable')
def digest(x):return sha256(x).digest()
@dataclass(frozen=True,repr=False)
class AdultReportGrant:
    tenant:str
    subject:str
    account:str
    grant_generation:int
    binding_generation:int
    binding_sha:bytes
    report:str
    approval_generation:int
    adult_only_attestation_sha:bytes
    expires_at:int
@dataclass(frozen=True)
class Report:
    kind:str
    observed:int
    start:str
    end:str
    previous_start:str
    previous_end:str
    request_sha:tuple
    response_sha:tuple
    payload:bytes
    @property
    def payload_sha(self):return digest(self.payload)

def request(b,kind,start,end):
    if kind not in CATALOG:fail()
    dim=CATALOG[kind]
    req={'dateRanges':[{'startDate':start,'endDate':end}],'metrics':[{'name':m} for m in METRICS],
        'dimensionFilter':{'andGroup':{'expressions':[
        {'filter':{'fieldName':'streamId','stringFilter':{'matchType':'EXACT','value':b.stream_id,'caseSensitive':True}}},
        {'filter':{'fieldName':'platform','stringFilter':{'matchType':'EXACT','value':b.platform,'caseSensitive':True}}}]}},
        'limit':'32','offset':'0','keepEmptyRows':False}
    if dim:req['dimensions']=[{'name':dim}]
    return _json(req)

def parse(raw,b,kind,start,end):
    body=_body(raw);dim=CATALOG[kind]
    if body.get('kind')!='analyticsData#runReport' or set(body)-{'kind','dimensionHeaders','metricHeaders','rows','rowCount','metadata'}:fail()
    if body.get('dimensionHeaders',[])!=([{'name':dim}] if dim else []):fail()
    # GA4 keyEvents is fractional due to attribution; fixed micro-event units.
    if body.get('metricHeaders')!=[{'name':m,'type':('TYPE_FLOAT' if m=='keyEvents' else 'TYPE_INTEGER')} for m in METRICS]:fail()
    meta=body.get('metadata')
    if type(meta) is not dict or set(meta)-{'timeZone','currencyCode','subjectToThresholding','dataLossFromOtherRow','samplingMetadatas','schemaRestrictionResponse'}:fail()
    if meta.get('timeZone')!=b.time_zone or meta.get('currencyCode')!=b.currency or any(meta.get(k,False) is not False for k in ('subjectToThresholding','dataLossFromOtherRow')) or meta.get('samplingMetadatas',[])!=[] or meta.get('schemaRestrictionResponse',{}) not in ({},{'activeMetricRestrictions':[]}):fail()
    rows=body.get('rows');n=body.get('rowCount')
    if type(n) is not int or type(rows) is not list or len(rows)!=n or not 1<=n<=32 or (kind=='overview' and n!=1):fail()
    out={};a=date.fromisoformat(start);z=date.fromisoformat(end)
    for row in rows:
        if type(row) is not dict or set(row)-{'dimensionValues','metricValues'}:fail()
        dv=row.get('dimensionValues',[]);mv=row.get('metricValues')
        if not dim:
            if dv!=[]:fail()
            label='all'
        else:
            if type(dv) is not list or len(dv)!=1 or type(dv[0]) is not dict or set(dv[0])!={'value'} or type(dv[0]['value']) is not str:fail()
            label=dv[0]['value']
            if kind=='channels' and label not in CHANNELS:fail()
            if kind=='daily':
                if not re.fullmatch(r'[0-9]{8}',label):fail()
                try:day=datetime.strptime(label,'%Y%m%d').date()
                except ValueError:fail()
                if not a<=day<=z:fail()
                label=day.isoformat()
        if label in out or type(mv) is not list or len(mv)!=4:fail()
        nums=[]
        for i,obj in enumerate(mv):
            if type(obj) is not dict or set(obj)!={'value'} or type(obj['value']) is not str:fail()
            v=obj['value']
            if i<3:
                if not re.fullmatch(r'(0|[1-9][0-9]{0,15})',v) or int(v)>MAX:fail()
                nums.append(int(v))
            else:
                if not re.fullmatch(r'(0|[1-9][0-9]{0,9})(\.[0-9]{1,6})?',v):fail()
                scaled=Decimal(v)*1000000
                if scaled>MAX:fail()
                nums.append(int(scaled))
        # No small positive cohorts, no inconsistent zero or impossible engagement.
        sessions,engaged,users,keymicro=nums
        if engaged>sessions or (sessions==0 and any(nums)) or 0<sessions<MIN_GROUP or 0<users<MIN_GROUP:fail()
        out[label]={'sessions':sessions,'engagedSessions':engaged,'activeUsers':users,'keyEventsMicros':keymicro}
    # Missing daily rows are not guessed or synthesized. No partial comparisons.
    if kind=='daily' and set(out)!={(a+timedelta(days=i)).isoformat() for i in range((z-a).days+1)}:fail()
    return [{'group':k,**out[k]} for k in sorted(out)]

def authority_ok(ctx,binding,base,extended,kind,now):
    if type(ctx) is not Context or ctx.mfa is not True or type(binding) is not Binding or type(base) is not Grant or type(extended) is not AdultReportGrant or kind not in CATALOG:return False
    b=binding.inventory
    return (_binding_ok(b,ctx.tenant,GOOGLE,b.account,base) and binding.subject==ctx.subject and (base.tenant,base.subject,base.source,base.account)==(ctx.tenant,ctx.subject,GOOGLE,b.account)
       and base.active is True and base.membership_active is True and base.scopes==frozenset({'property:read:sessions'}) and type(base.expires_at) is int and base.expires_at>now
       and (extended.tenant,extended.subject,extended.account,extended.grant_generation,extended.binding_generation,extended.binding_sha,extended.report)==(ctx.tenant,ctx.subject,b.account,base.generation,b.generation,b.fingerprint,kind)
       and type(extended.approval_generation) is int and extended.approval_generation>=1 and type(extended.expires_at) is int and extended.expires_at>now
       and type(extended.adult_only_attestation_sha) is bytes and len(extended.adult_only_attestation_sha)==32)

class ReportClient:
    def __init__(self,resolve,*,enabled=False,transport=None,clock=time.time):
        if not callable(resolve) or not callable(clock) or (transport is not None and not callable(transport)):fail()
        self.enabled=enabled is True;self.actual_transport=transport is None
        self._resolve=resolve;self._transport=transport or _https;self._clock=clock
    def read(self,ctx,binding,base,extended,kind,recheck):
        now=int(self._clock())
        if self.enabled is not True or not callable(recheck) or not authority_ok(ctx,binding,base,extended,kind,now) or type(binding.credential_ref) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,96}',binding.credential_ref):fail()
        if recheck()!=extended:fail()
        token=self._resolve(binding.credential_ref)
        if type(token) is not ScopedToken or token.scope!=SCOPE or token.credential_ref!=binding.credential_ref or type(token.expires_at) is not int or token.expires_at<=now+30 or type(token.value) is not str or not re.fullmatch(r'[A-Za-z0-9._~+/=-]{20,4096}',token.value):fail()
        b=binding.inventory;end=datetime.fromtimestamp(now,ZoneInfo(b.time_zone)).date()-timedelta(days=1)
        periods=((end-timedelta(days=6),end),(end-timedelta(days=13),end-timedelta(days=7)))
        reqs=[];resps=[];normalized=[]
        for a,z in periods:
            instant=int(self._clock())
            if instant<now or instant>=min(base.expires_at,extended.expires_at,token.expires_at) or recheck()!=extended:fail()
            req=request(b,kind,a.isoformat(),z.isoformat());path='/v1beta/properties/'+b.property_id+':runReport'
            # The real transport checks once more after the authenticated TLS
            # handshake, immediately before emitting the HTTP request.
            def before_send():
                checked=int(self._clock())
                if checked<instant or checked>=min(base.expires_at,extended.expires_at,token.expires_at):return False
                if recheck()!=extended:return False
                final=int(self._clock())
                return checked<=final<min(base.expires_at,extended.expires_at,token.expires_at)
            if self.actual_transport:raw=self._transport(path,req,token.value,before_send=before_send)
            else:raw=self._transport(path,req,token.value)
            normalized.append(parse(raw,b,kind,a.isoformat(),z.isoformat()))
            reqs.append(digest(req));resps.append(digest(raw))
        finish=int(self._clock())
        if finish<now or finish>=min(base.expires_at,extended.expires_at,token.expires_at) or recheck()!=extended:fail()
        a,z=periods[0];pa,pz=periods[1]
        payload=_json({'schemaVersion':1,'report':kind,'current':normalized[0],'previous':normalized[1],'quality':'observed_not_final'})
        return Report(kind,finish,a.isoformat(),z.isoformat(),pa.isoformat(),pz.isoformat(),tuple(reqs),tuple(resps),payload)
