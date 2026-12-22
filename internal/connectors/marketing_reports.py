"""W17 private aggregate-only Apple Ads / GA4-Firebase report projections.

No provider client, HTTP requests, credentials, paid actions or raw provider
wire payloads. Trusted server repositories supply current combined authority
and a previously verified one-day aggregate projection from private ingestion.
"""
from dataclasses import dataclass
from datetime import date, datetime, timezone
from hashlib import sha256
import hmac
import json
import re
from time import time
from types import MappingProxyType
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from internal.contracts.service import Context
from internal.connectors.read_broker import Aggregate, Decision, Grant, ReadBroker, Result, ReviewedAdapter

APPLE="apple_ads"
GOOGLE="ga4_firebase"
APPLE_FORMAT="apple-ads-platform-campaign-daily-total-projection-v1"
GOOGLE_FORMAT="ga4-data-api-app-stream-daily-sessions-projection-v1"
APPLE_ORIGIN="apple-ads-platform-v1-app-campaign-report"
GOOGLE_ORIGIN="google-analytics-data-v1beta-run-report"
_POLICY=MappingProxyType({
    APPLE:("taps","campaign_group:read:taps",APPLE_FORMAT,APPLE_ORIGIN,"app_campaign","apple-ads-platform-v1-taps"),
    GOOGLE:("sessions","property:read:sessions",GOOGLE_FORMAT,GOOGLE_ORIGIN,"app_stream","ga4-data-api-sessions"),
})
_MAX_COUNT=2**53-1
_MAX_EPOCH=253402300799
_MAX_BYTES=16384
_CURRENCY=frozenset(("EUR","USD","GBP","AED","TRY")) # bounded candidate currencies, no FX or commercial approval
_ID=re.compile(r"[1-9][0-9]{0,18}",re.ASCII)
_APP=re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+",re.ASCII)
_DATE=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",re.ASCII)

class InvalidReport(ValueError):
    """Constant diagnostic; no raw records or identifiers."""

def _bad():raise InvalidReport("approved marketing aggregate rejected")

def _id(value):return type(value) is str and _ID.fullmatch(value) is not None and int(value)<2**63

def _gen(value):return type(value) is int and 1<=value<=_MAX_COUNT

def _identity(value):return type(value) is str and 0<len(value)<=256 and bool(value.strip()) and all(ord(c)>=32 and not 127<=ord(c)<=159 for c in value)

def _day(value):
    if type(value) is not str or _DATE.fullmatch(value) is None:_bad()
    try:return date.fromisoformat(value)
    except ValueError:_bad()

def _zone(value):
    if type(value) is not str or not 0<len(value)<=80 or not re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*",value,re.ASCII):_bad()
    if value in ("localtime","posixrules","Factory") or value.startswith(("posix/","right/")):_bad()
    try:return ZoneInfo(value)
    except (ZoneInfoNotFoundError,ValueError):_bad()

def _json(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

@dataclass(frozen=True,slots=True,repr=False)
class MarketingBinding:
    """Private approved inventory binding; one campaign or app data stream.

    Account is an internal W09 grant key. For Apple, provider_account/app/
    campaign IDs identify the exact APPSTORE_APP; for GA4, account/property/
    stream/app/platform identify one verified Firebase-linked app stream.
    New/replaced inventory mapping needs a matching current grant generation.
    """
    tenant:str
    source:str
    account:str
    provider_account:str
    app_id:str
    campaign_id:str|None
    property_id:str|None
    stream_id:str|None
    platform:str|None
    firebase_app_id:str|None
    time_zone:str
    currency:str
    generation:int
    grant_generation:int

    @property
    def fingerprint(self):
        return sha256(_json([self.tenant,self.source,self.account,self.provider_account,self.app_id,
                    self.campaign_id,self.property_id,self.stream_id,self.platform,self.firebase_app_id,self.time_zone,
                    self.currency,self.generation,self.grant_generation])).digest()

@dataclass(frozen=True,slots=True,repr=False)
class MarketingAuthority:
    """One atomic current authorization+private inventory snapshot."""
    grant:Grant
    binding:MarketingBinding

@dataclass(frozen=True,slots=True,repr=False)
class AuthorizedMarketingReport:
    """Trusted pre-ingested provenance; flags must not be model assertions.

    Payload is our closed aggregate projection, not provider wire JSON.
    Ingestion must verify the source, request scope, completion/quality metadata,
    account/property identity and exact payload digest; unresolved = unavailable.
    """
    tenant:str
    subject:str
    source:str
    account:str
    scope:str
    format:str
    origin:str
    binding_sha256:bytes
    binding_generation:int
    grant_generation:int
    day:str
    as_of:int
    daily_complete:bool
    unsegmented:bool
    source_verified:bool
    payload_sha256:bytes
    payload:bytes

def _binding_ok(binding,tenant,source,account,grant):
    if (type(binding) is not MarketingBinding or type(grant) is not Grant
        or (binding.tenant,binding.source,binding.account)!=(tenant,source,account)
        or not all(type(v) is str for v in (binding.tenant,binding.source,binding.account,binding.currency,binding.time_zone))
        or not _id(binding.provider_account) or binding.currency not in _CURRENCY
        or not _gen(binding.generation) or not _gen(binding.grant_generation)
        or binding.grant_generation!=grant.generation):return False
    if source==APPLE:
        return (_id(binding.app_id) and _id(binding.campaign_id) and binding.time_zone=="UTC"
                and binding.property_id is None and binding.stream_id is None and binding.platform is None and binding.firebase_app_id is None)
    if source==GOOGLE:
        return (_id(binding.property_id) and _id(binding.stream_id) and binding.campaign_id is None
                and type(binding.app_id) is str and len(binding.app_id)<=255 and _APP.fullmatch(binding.app_id) is not None
                and type(binding.platform) is str and binding.platform in ("iOS","Android")
                and type(binding.firebase_app_id) is str and 0<len(binding.firebase_app_id)<=128
                and re.fullmatch(r"1:[0-9]+:"+("ios" if binding.platform=="iOS" else "android")+r":[0-9a-f]+",binding.firebase_app_id,re.ASCII) is not None
                and bool(_zone(binding.time_zone)))
    return False

def _body(raw):
    if type(raw) is not bytes or not 0<len(raw)<=_MAX_BYTES:_bad()
    def pairs(items):
        obj=dict(items)
        if len(obj)!=len(items):_bad()
        return obj
    def reject(_):_bad()
    try:
        obj=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_constant=reject)
    except (ValueError,UnicodeError,RecursionError):_bad()
    if type(obj) is not dict:_bad()
    return obj

def _project(report,binding,context,grant):
    if type(report) is not AuthorizedMarketingReport:_bad()
    metric,scope,fmt,origin,aggregate_scope,definition=_POLICY[binding.source]
    if ((report.tenant,report.subject,report.source,report.account,report.scope,report.format,report.origin)!=
        (binding.tenant,context.subject,binding.source,binding.account,scope,fmt,origin)
        or not all(type(v) is str for v in (report.tenant,report.subject,report.source,report.account,report.scope,report.format,report.origin))
        or type(report.binding_sha256) is not bytes or not hmac.compare_digest(report.binding_sha256,binding.fingerprint)
        or not _gen(report.binding_generation) or report.binding_generation!=binding.generation
        or not _gen(report.grant_generation) or report.grant_generation!=grant.generation
        or report.daily_complete is not True or report.unsegmented is not True or report.source_verified is not True
        or type(report.as_of) is not int or not 0<report.as_of<=_MAX_EPOCH
        or type(report.payload) is not bytes or not 0<len(report.payload)<=_MAX_BYTES
        or type(report.payload_sha256) is not bytes or len(report.payload_sha256)!=32
        or not hmac.compare_digest(sha256(report.payload).digest(),report.payload_sha256)):_bad()
    day=_day(report.day)
    zone=_zone(binding.time_zone)
    observed=datetime.fromtimestamp(report.as_of,zone).date()
    # Closed local day only. Fresh retrieval is independently checked by W09.
    # Completeness is an attestation from trusted ingestion, not a timestamp inference.
    if not 1<=(observed-day).days<=2:_bad()
    body=_body(report.payload)
    common={"day":report.day,"timeZone":binding.time_zone,"currency":binding.currency,"metric":metric,
            "definition":definition,"scope":aggregate_scope,"providerAccountId":binding.provider_account,
            "appId":binding.app_id,"rowCount":1,"complete":True,"unsegmented":True}
    if binding.source==APPLE:
        expected={**common,"campaignId":binding.campaign_id,"promotedObjectType":"APPSTORE_APP",
                  "paginationComplete":True,"requestGranularity":None}
    else:
        expected={**common,"propertyId":binding.property_id,"streamId":binding.stream_id,"platform":binding.platform,"firebaseAppId":binding.firebase_app_id,
                  "thresholded":False,"sampled":False,"truncated":False,"dataLossFromOtherRow":False,
                  "schemaRestricted":False,"empty":False,"paginationComplete":True,
                  "requestCurrencyOverride":None,"propertyCurrencyVerified":True}
    if set(body)!=set(expected)|{"total"}:_bad()
    # Canonical comparison prevents int/bool equality tricks in metadata.
    if _json({k:body[k] for k in expected})!=_json(expected):_bad()
    count=body["total"]
    if type(count) is not int or not 0<=count<=_MAX_COUNT:_bad()
    return Aggregate(binding.tenant,binding.account,binding.source,metric,report.day,report.as_of,count)

class MarketingReportBroker:
    """Composition reuses W09 request/authorization/freshness/audit checks.

    authority_repo(tenant,subject,source,account) must atomically project
    current Grant+MarketingBinding from trusted authorization and inventory.
    report_repo(context,binding,grant) retrieves one verified private report.
    No provider URI, importer, remote call or dynamic field request is accepted.
    Audit acknowledges sanitized W09 decisions before disclosure.
    """
    def __init__(self,authority_repo,report_repo,*,audit,clock=time):
        if not all(map(callable,(authority_repo,report_repo,audit,clock))):raise ValueError("marketing report configuration")
        self._authority=authority_repo;self._report=report_repo;self._audit=audit;self._clock=clock
    def handle(self,context,request):
        if type(context) is not Context or context.mfa is not True or not _identity(context.tenant) or not _identity(context.subject):
            return Result(Decision.UNAUTHORIZED)
        original=[];metadata=[]
        def grant(tenant,subject,source,account):
            if source not in _POLICY:return None
            snapshot=self._authority(tenant,subject,source,account)
            if type(snapshot) is not MarketingAuthority or not _binding_ok(snapshot.binding,tenant,source,account,snapshot.grant):return None
            if not original:original.append(snapshot)
            elif snapshot.binding!=original[0].binding:return None
            return snapshot.grant
        def read(source,tenant,account,metric):
            if not original:return None
            snapshot=original[0];binding=snapshot.binding
            if (tenant,source,account,metric)!=(binding.tenant,binding.source,binding.account,_POLICY[source][0]):return None
            report=self._report(context,binding,snapshot.grant)
            try:row=_project(report,binding,context,snapshot.grant)
            except InvalidReport:return None
            metadata.append({"resultSchemaVersion":"w17-marketing-aggregate-v1","metricScope":_POLICY[source][4],"metricDefinition":_POLICY[source][5],
                             "reportingTimeZone":binding.time_zone,"currency":binding.currency})
            return row
        adapters=[ReviewedAdapter(s,lambda t,a,m,source=s:read(source,t,a,m)) for s in _POLICY]
        result=ReadBroker(grant,adapters,clock=self._clock,audit=lambda d:self._audit(context,d)).handle(context,request)
        if result.decision is not Decision.OK:return result
        return Result(Decision.OK,{**result.data,**metadata[0]}) if len(metadata)==1 else Result(Decision.UNAVAILABLE)
