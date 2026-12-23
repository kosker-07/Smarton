"""Read-only App Store Connect ongoing-report readiness, never creates requests."""
from dataclasses import dataclass
from hashlib import sha256
import re,time,uuid
import jwt
from internal.connectors.apple_ads_live import _bounded_json_https,_clock,_document,_id,_REF
from internal.connectors.read_broker import Grant
HOST='api.appstoreconnect.apple.com'
SOURCE='app_store_connect'
SCOPE=frozenset({'app:read:firstTimeDownloads'})
_PATH=re.compile(r'/v1/apps/[1-9][0-9]{0,18}/analyticsReportRequests',re.ASCII)
def _deny():raise ValueError('App Store report readiness unavailable')
@dataclass(frozen=True,repr=False)
class ASCBinding:
    tenant:str
    subject:str
    account:str
    app_id:str
    grant_generation:int
    credential_ref:str
@dataclass(frozen=True,repr=False)
class ASCReadKey:
    tenant:str
    subject:str
    account:str
    credential_ref:str
    issuer:str
    key_id:str
    private_key:str
    provisioned_role:str
@dataclass(frozen=True,repr=False)
class ASCReadiness:
    state:str
    observed_at:int
    response_sha256:bytes
    grant_generation:int
def _uuid(s):
    try:return type(s) is str and len(s)==36 and str(uuid.UUID(s))==s.lower()
    except (ValueError,AttributeError):return False
def _https(path,token):
    if type(path) is not str or not _PATH.fullmatch(path) or type(token) is not str or not re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+',token):_deny()
    return _bounded_json_https(HOST,'GET',path,None,{'Authorization':'Bearer '+token,'Accept':'application/json','Accept-Encoding':'identity'},65536)
def _parse(raw,path):
    try:d=_document(raw)
    except ValueError:_deny()
    if set(d)!={'data','links','meta'} or type(d['data']) is not list or len(d['data'])>50:_deny()
    links=d['links'];meta=d['meta']
    if type(links) is not dict or set(links)-{'self','next'} or links.get('self')!='https://'+HOST+path or links.get('next') is not None or type(meta) is not dict or set(meta)!={'paging'}:_deny()
    page=meta['paging']
    if type(page) is not dict or set(page)!={'total','limit'} or any(type(v) is not int for v in page.values()) or page['total']!=len(d['data']) or not len(d['data'])<=page['limit']<=50:_deny()
    ids=set();active=False
    for row in d['data']:
        if type(row) is not dict or set(row)-{'type','id','attributes','relationships','links'} or row.get('type')!='analyticsReportRequests' or not _uuid(row.get('id')) or row['id'].lower() in ids:_deny()
        ids.add(row['id'].lower());a=row.get('attributes')
        if type(a) is not dict or set(a)!={'accessType','stoppedDueToInactivity'} or a['accessType'] not in ('ONGOING','ONE_TIME_SNAPSHOT') or type(a['stoppedDueToInactivity']) is not bool:_deny()
        active|=a['accessType']=='ONGOING' and a['stoppedDueToInactivity'] is False
        # Nested URLs are never dereferenced or returned.
    return 'ONGOING_REQUEST_EXISTS' if active else 'NO_ACTIVE_REQUEST'
class AppStoreReadinessClient:
    """Scoped team-key JWT. Existing report readiness only, no download totals."""
    def __init__(self,key_resolver,*,enabled=False,transport=None,clock=time.time):
        if not callable(key_resolver) or (transport is not None and not callable(transport)) or not callable(clock):_deny()
        self.enabled=enabled is True;self.actual_transport=transport is None
        self._keys=key_resolver;self._send=transport or _https;self._clock=clock
    def inspect(self,binding,grant,*,authorize):
        if not self.enabled or type(binding) is not ASCBinding or type(grant) is not Grant or not callable(authorize) or not _id(binding.app_id) or type(binding.credential_ref) is not str or not _REF.fullmatch(binding.credential_ref) or type(binding.grant_generation) is not int or binding.grant_generation!=grant.generation or (grant.tenant,grant.subject,grant.source,grant.account)!=(binding.tenant,binding.subject,SOURCE,binding.account) or grant.active is not True or grant.membership_active is not True or type(grant.scopes) is not frozenset or grant.scopes!=SCOPE or type(grant.expires_at) is not int:_deny()
        start=_clock(self._clock)
        if start+15>=grant.expires_at or authorize() is not True:_deny()
        path='/v1/apps/'+binding.app_id+'/analyticsReportRequests'
        try:
            k=self._keys(binding)
            if type(k) is not ASCReadKey or (k.tenant,k.subject,k.account,k.credential_ref)!=(binding.tenant,binding.subject,binding.account,binding.credential_ref) or k.provisioned_role!='SALES_AND_REPORTS' or not _uuid(k.issuer) or type(k.key_id) is not str or not re.fullmatch(r'[A-Z0-9]{10}',k.key_id) or type(k.private_key) is not str or not k.private_key.startswith('-----BEGIN PRIVATE KEY-----') or len(k.private_key)>2048:_deny()
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            private=serialization.load_pem_private_key(k.private_key.encode('ascii'),password=None)
            if not isinstance(private,ec.EllipticCurvePrivateKey) or not isinstance(private.curve,ec.SECP256R1):_deny()
            expiry=min(start+300,grant.expires_at)
            token=jwt.encode({'iss':k.issuer,'iat':start,'exp':expiry,'aud':'appstoreconnect-v1','scope':['GET '+path]},private,algorithm='ES256',headers={'kid':k.key_id,'typ':'JWT'})
            before=_clock(self._clock)
            if before<start or before+15>=expiry or authorize() is not True:_deny()
            raw=self._send(path,token)
            state=_parse(raw,path)
            end=_clock(self._clock)
            if end<before or end>=expiry or authorize() is not True:_deny()
        except Exception:raise ValueError('App Store report readiness unavailable') from None
        return ASCReadiness(state,end,sha256(raw).digest(),grant.generation)
