"""W19 approved private Instagram professional-account reach projection.

No Meta network client, credentials, media publishing, outreach or scraping.
All repositories are trusted server-owned, never model/request supplied.
"""
from dataclasses import dataclass,replace
from datetime import date,datetime,time as midnight,timedelta,timezone
from hashlib import sha256
import hmac
import json
import re
from time import time
from zoneinfo import ZoneInfo

from internal.contracts.service import Context
from internal.connectors.read_broker import Aggregate,Decision,Grant,ReadBroker,Result,ReviewedAdapter

SOURCE="meta_instagram"
SCOPE="profile:read:reach"
# Narrow, explicitly reviewed Facebook-login read permission profile only.
# Live endpoint/account permission verification remains mandatory.
READ_PERMISSIONS=frozenset({"instagram_basic","instagram_manage_insights","pages_read_engagement"})
FORMAT="meta-ig-user-reach-daily-unsegmented-projection-v1"
RESULT_SCHEMA="smarton-instagram-daily-reach-v1"
ORIGIN="meta-ig-user-insights"
VERSION="v27.0"
_MAX_COUNT=2**53-1
_MAX_EPOCH=253402300799
_MAX_PAYLOAD=4096
_PERMISSION_MAX_AGE=300
_REPORT_MAX_AGE=48*3600
_ZONES=frozenset(("UTC","America/Los_Angeles"))

class InvalidInsight(ValueError):
    """Fixed error with no raw source values."""

@dataclass(frozen=True,slots=True,repr=False)
class InstagramProfile:
    tenant:str
    account:str
    provider_account_id:str
    generation:int
    professional_type:str
    reporting_timezone:str
    api_version:str
    meta_app_id:str
    linked_page_id:str

@dataclass(frozen=True,slots=True,repr=False)
class InstagramPermission:
    """Current trusted provider permission evidence; no access token."""
    tenant:str
    subject:str
    account:str
    provider_account_id:str
    login_flow:str
    granted_permissions:frozenset
    generation:int
    active:bool
    endpoint_verified:bool
    expires_at:int
    checked_at:int
    meta_app_id:str
    linked_page_id:str

@dataclass(frozen=True,slots=True,repr=False)
class InstagramReport:
    """Private approved local projection and its verified collector metadata."""
    tenant:str
    subject:str
    source:str
    account:str
    provider_account_id:str
    scope:str
    format:str
    origin:str
    api_version:str
    reporting_timezone:str
    meta_app_id:str
    linked_page_id:str
    day:str
    as_of:int
    window_start:int
    window_end:int
    binding_generation:int
    permission_generation:int
    grant_generation:int
    complete:bool
    unsegmented:bool
    payload_sha256:bytes
    payload:bytes

def _fail():
    raise InvalidInsight("Instagram aggregate report rejected")

def _generation(value):
    return type(value) is int and 1<=value<=_MAX_COUNT

def _epoch(value):
    return type(value) is int and 0<=value<=_MAX_EPOCH

def _identity(value):
    return type(value) is str and 0<len(value)<=256 and value.strip() and "\x00" not in value

def _provider_id(value):
    return type(value) is str and re.fullmatch(r"[1-9][0-9]{0,24}",value,flags=re.ASCII) is not None

def _utc(value):
    return datetime.fromtimestamp(value,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def _profile(profile,tenant,account):
    return (type(profile) is InstagramProfile and all(type(x) is str for x in
             (profile.tenant,profile.account,profile.provider_account_id,profile.professional_type,
              profile.reporting_timezone,profile.api_version,profile.meta_app_id,profile.linked_page_id))
            and (profile.tenant,profile.account)==(tenant,account)
            and all(map(_provider_id,(profile.provider_account_id,profile.meta_app_id,profile.linked_page_id)))
            and profile.professional_type in ("BUSINESS","CREATOR")
            and profile.reporting_timezone in _ZONES and profile.api_version==VERSION
            and _generation(profile.generation))

def _permission(permission,context,profile,now):
    return (type(permission) is InstagramPermission
            and all(type(v) is str for v in (permission.tenant,permission.subject,permission.account,
                                              permission.provider_account_id,permission.login_flow,permission.meta_app_id,permission.linked_page_id))
            and (permission.tenant,permission.subject,permission.account,permission.provider_account_id)==
                (context.tenant,context.subject,profile.account,profile.provider_account_id)
            and (permission.meta_app_id,permission.linked_page_id)==(profile.meta_app_id,profile.linked_page_id)
            and permission.login_flow=="facebook_login" and type(permission.granted_permissions) is frozenset
            and all(type(v) is str for v in permission.granted_permissions) and permission.granted_permissions==READ_PERMISSIONS
            and _generation(permission.generation) and permission.active is True and permission.endpoint_verified is True
            and _epoch(permission.expires_at) and permission.expires_at>now
            and _epoch(permission.checked_at) and 0<=now-permission.checked_at<=_PERMISSION_MAX_AGE)

def _same_permission(before,after):
    return after.checked_at>=before.checked_at and replace(after,checked_at=before.checked_at)==before

def _unique(pairs):
    out=dict(pairs)
    if len(out)!=len(pairs):_fail()
    return out

def _payload(report):
    try:
        raw=json.loads(report.payload.decode("utf-8",errors="strict"),object_pairs_hook=_unique,
                       parse_constant=lambda _: _fail())
    except (UnicodeError,ValueError,RecursionError):
        _fail()
    if (type(raw) is not dict or set(raw)!={"profile_id","metric","period","start","end","value"}
        or any(type(raw[k]) is not str for k in ("profile_id","metric","period"))
        or (raw["profile_id"],raw["metric"],raw["period"])!=(report.provider_account_id,"reach","day")
        or not _epoch(raw["start"]) or not _epoch(raw["end"])
        or (raw["start"],raw["end"])!=(report.window_start,report.window_end)
        or type(raw["value"]) is not int or not 0<=raw["value"]<=_MAX_COUNT):
        _fail()
    return raw["value"]

def _project(report,context,profile,permission,grant,now):
    if type(report) is not InstagramReport:_fail()
    fields=(report.tenant,report.subject,report.source,report.account,report.provider_account_id,
            report.scope,report.format,report.origin,report.api_version,report.reporting_timezone,report.meta_app_id,report.linked_page_id)
    if (any(type(v) is not str for v in fields) or fields!=
         (context.tenant,context.subject,SOURCE,profile.account,profile.provider_account_id,SCOPE,
          FORMAT,ORIGIN,profile.api_version,profile.reporting_timezone,profile.meta_app_id,profile.linked_page_id)
        or not _generation(report.binding_generation) or report.binding_generation!=profile.generation
        or not _generation(report.permission_generation) or report.permission_generation!=permission.generation
        or not _generation(report.grant_generation) or report.grant_generation!=grant.generation
        or report.complete is not True or report.unsegmented is not True
        or not _epoch(report.as_of) or not _epoch(report.window_start) or not _epoch(report.window_end)
        or not report.window_start<report.window_end<=report.as_of<=now
        or now-report.as_of>_REPORT_MAX_AGE or now-report.window_end>_REPORT_MAX_AGE
        or type(report.payload) is not bytes or not 0<len(report.payload)<=_MAX_PAYLOAD
        or type(report.payload_sha256) is not bytes or len(report.payload_sha256)!=32
        or not hmac.compare_digest(sha256(report.payload).digest(),report.payload_sha256)
        or type(report.day) is not str or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",report.day) is None):
        _fail()
    try:
        day=date.fromisoformat(report.day)
        zone=ZoneInfo(profile.reporting_timezone)
        start=int(datetime.combine(day,midnight.min,tzinfo=zone).timestamp())
        end=int(datetime.combine(day+timedelta(days=1),midnight.min,tzinfo=zone).timestamp())
    except (ValueError,OverflowError,OSError):
        _fail()
    if (report.window_start,report.window_end)!=(start,end):_fail()
    # A provider reporting day can be 23 or 25 hours at a DST change.
    # Never sum reach across media, sources, demographics or days.
    return Aggregate(profile.tenant,profile.account,SOURCE,"reach",report.day,report.as_of,_payload(report))

class InstagramReachBroker:
    """Private local account reach adapter through mandatory W09 broker.

    grant_repo: current W09 logical Grant.
    profile_repo: trusted current private professional-account binding.
    permission_repo: trusted current provider grant verification snapshot.
    report_repo: authorized, complete unsegmented daily reach projection.
    audit: durable sanitized fixed decision acknowledgement.
    """
    def __init__(self,grant_repo,profile_repo,permission_repo,report_repo,*,audit,clock=time):
        if not all(map(callable,(grant_repo,profile_repo,permission_repo,report_repo,audit,clock))):
            raise ValueError("Instagram report configuration")
        self._grant=grant_repo
        self._profile=profile_repo
        self._permission=permission_repo
        self._report=report_repo
        self._audit=audit
        self._clock=clock

    def _now(self):
        value=self._clock()
        if type(value) not in (int,float) or not 0<=value<=_MAX_EPOCH:_fail()
        return value

    def handle(self,context,request):
        if type(context) is not Context or context.mfa is not True or not _identity(context.tenant) or not _identity(context.subject):
            return Result(Decision.UNAUTHORIZED)
        initial=[]
        authorization=[]
        projected_window=[]
        def grant(t,sub,source,account):
            g=self._grant(t,sub,source,account)
            if not initial:
                initial.append(g)
            elif authorization:
                profile,permission,started=authorization[0]
                current_profile=self._profile(t,account)
                if not _profile(current_profile,t,account) or current_profile!=profile:return None
                current_permission=self._permission(context,current_profile)
                current=self._now()
                if current<started or not _permission(current_permission,context,current_profile,current) or not _same_permission(permission,current_permission):
                    return None
            return g
        def read(t,account,metric):
            if t!=context.tenant or metric!="reach" or not initial or type(initial[0]) is not Grant:return None
            profile=self._profile(t,account)
            if not _profile(profile,t,account):return None
            permission=self._permission(context,profile)
            started=self._now()
            if not _permission(permission,context,profile,started):return None
            authorization.append((profile,permission,started))
            report=self._report(context,profile,permission,initial[0])
            try:
                aggregate=_project(report,context,profile,permission,initial[0],self._now())
            except InvalidInsight:return None
            projected_window.append((report.reporting_timezone,report.window_start,report.window_end))
            return aggregate
        result=ReadBroker(grant,[ReviewedAdapter(SOURCE,read)],clock=self._clock,
                          audit=lambda decision:self._audit(context,decision)).handle(context,request)
        if result.decision is not Decision.OK:return result
        # Only augment the already-authorized and audited local projection.
        # Generic W09 schema and all other connector projections remain unchanged.
        if len(projected_window)!=1 or result.data is None:return Result(Decision.UNAVAILABLE)
        zone,start,end=projected_window[0]
        return Result(Decision.OK,dict(result.data,schemaVersion=RESULT_SCHEMA,
            reportingTimeZone=zone,windowStart=_utc(start),windowEnd=_utc(end)))
