"""W16 approved local App Store/Play aggregate report adapters.

This is a private read boundary, not a provider client or arbitrary file import.
Trusted inventory/authorized-report repositories must be supplied by the server.
"""
from dataclasses import dataclass
from datetime import date, datetime, timezone
from hashlib import sha256
from io import StringIO
from time import time
from types import MappingProxyType
from unicodedata import category
import csv
import hmac
import re

from internal.contracts.service import Context
from internal.connectors.read_broker import (
    Aggregate, Decision, Grant, ReadBroker, Result, ReviewedAdapter,
)

APPLE="app_store_connect"
GOOGLE="google_play_console"
APPLE_FORMAT="apple-app-store-downloads-standard-daily-v1"
# This is OUR strict approved projection, not Google's documented wire CSV.
GOOGLE_FORMAT="play-statistics-unsegmented-acquisitions-projection-v1"
APPLE_ORIGIN="apple-analytics-standard"
GOOGLE_ORIGIN="play-console-statistics-unsegmented"
_POLICY=MappingProxyType({
    APPLE:("firstTimeDownloads",APPLE_FORMAT),
    GOOGLE:("storeListingAcquisitions",GOOGLE_FORMAT),
})
# Standard report only. Source Info, Campaign and Page Title are detailed-only
# columns and must never enter this parser.
APPLE_HEADER=("Date","App Name","App Apple Identifier","Download Type","App Version",
              "Device","Platform Version","Source Type","Page Type","Pre-Order","Territory","Counts")
GOOGLE_HEADER=("Date","Package name","Store listing acquisitions")
_DOWNLOAD_TYPES=frozenset(("First-time Download","Redownload","Manual update","Auto-update","Restore"))
_SOURCE_TYPES=frozenset(("App Store search","App Store browse","App referrer","Web referrer",
                         "App Clip","Unavailable","Institutional purchase"))
_PAGE_TYPES=frozenset(("Product page","In-App event","Store sheet","No Page"))
_MAX_BYTES=2*1024*1024
_MAX_ROWS=10000
_MAX_CELL=256
_MAX_COUNT=2**53-1
_MAX_EPOCH=253402300799

class InvalidReport(ValueError):
    """Constant diagnostic; never contains report data."""

@dataclass(frozen=True,slots=True,repr=False)
class AppBinding:
    """Private trusted app inventory mapping; not a JSON input record."""
    tenant:str
    source:str
    account:str
    provider_app_id:str
    generation:int

@dataclass(frozen=True,slots=True,repr=False)
class AuthorizedReport:
    """Trusted private export evidence; never persist or log raw payload here.

    complete+unfiltered must come from reviewed ingestion provenance, NOT
    inferred from a CSV header or asserted by the model/user request.
    """
    tenant:str
    subject:str
    source:str
    account:str
    provider_app_id:str
    scope:str
    format:str
    origin:str
    granularity:str
    processing_day:str|None
    completed_partition:str|None
    day:str
    as_of:int
    binding_generation:int
    grant_generation:int
    complete:bool
    unfiltered:bool
    payload_sha256:bytes
    payload:bytes

def _fail():
    raise InvalidReport("approved aggregate report rejected")

def _provider_id(source,value):
    if type(value) is not str:return False
    if source==APPLE:return re.fullmatch(r"[1-9][0-9]{0,19}",value,flags=re.ASCII) is not None
    if source==GOOGLE:return len(value)<=255 and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+",value,flags=re.ASCII) is not None
    return False

def _generation(value):
    return type(value) is int and 1<=value<=_MAX_COUNT

def _day(value):
    if type(value) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",value):_fail()
    try:return date.fromisoformat(value)
    except ValueError:_fail()

def _count(value):
    if not re.fullmatch(r"0|[1-9][0-9]{0,15}",value,flags=re.ASCII):_fail()
    result=int(value)
    if not 0<=result<=_MAX_COUNT:_fail()
    return result

def _rows(payload,header,delimiter):
    if type(payload) is not bytes or not 0<len(payload)<=_MAX_BYTES:_fail()
    try:
        data=payload.decode("utf-8",errors="strict")
        # No BOM, NUL, raw embedded control/user records or archive decoding.
        rows=csv.reader(StringIO(data,newline=""),delimiter=delimiter,strict=True)
        if tuple(next(rows,()))!=header:_fail()
        for i,row in enumerate(rows,1):
            if i>_MAX_ROWS or len(row)!=len(header):_fail()
            if any(len(cell.encode("utf-8"))>_MAX_CELL or any(category(ch).startswith("C") or category(ch) in ("Zl","Zp") for ch in cell)
                   for cell in row):_fail()
            yield row
    except (UnicodeError,csv.Error,ValueError):
        _fail()

def _apple_total(report):
    seen=set()
    total=0
    observed=False
    for row in _rows(report.payload,APPLE_HEADER,"\t"):
        day,name,app,kind,version,device,platform,source,page,preorder,territory,count=row
        if (day!=report.day or app!=report.provider_app_id or kind not in _DOWNLOAD_TYPES
                or not name.strip() or source not in _SOURCE_TYPES or page not in _PAGE_TYPES
                or preorder not in ("Yes","No")
                or not re.fullmatch(r"[A-Z]{3}",territory,flags=re.ASCII) or territory in ("ALL","ZZZ","ROW")
                or any(value!=value.strip() or not re.fullmatch(r"[A-Za-z0-9 ._()+-]{1,128}",value,flags=re.ASCII)
                       for value in (version,device,platform))):
            _fail()
        # App name isn't identity. Duplicate dimension groups (including across
        # merged batches) reject rather than let a duplicate/revision inflate totals.
        key=(day,app,kind,version,device,platform,source,page,preorder,territory)
        if key in seen:_fail()
        seen.add(key)
        amount=_count(count)
        if kind=="First-time Download":
            observed=True
            total+=amount
            if total>_MAX_COUNT:_fail()
    if not observed:_fail()  # missing/suppressed isn't an observed zero
    return total

def _google_total(report):
    # Only a verified provider-origin app/day total projected by the private
    # importer. Raw country/traffic-source rows are not additive here.
    rows=_rows(report.payload,GOOGLE_HEADER,",")
    row=next(rows,None)
    if row is None or row[0]!=report.day or row[1]!=report.provider_app_id or next(rows,None) is not None:_fail()
    return _count(row[2])

def _binding_for(binding,tenant,source,account):
    return (type(binding) is AppBinding and all(type(v) is str for v in (binding.tenant,binding.source,binding.account))
            and (binding.tenant,binding.source,binding.account)==(tenant,source,account)
            and _provider_id(source,binding.provider_app_id) and _generation(binding.generation))

def _project(report,binding,context,grant):
    if type(report) is not AuthorizedReport:_fail()
    metric,expected_format=_POLICY[binding.source]
    expected_origin=APPLE_ORIGIN if binding.source==APPLE else GOOGLE_ORIGIN
    fields=(report.tenant,report.subject,report.source,report.account,report.provider_app_id,report.scope,report.format,report.origin,report.granularity)
    if (any(type(v) is not str for v in fields)
        or fields!=(binding.tenant,context.subject,binding.source,binding.account,binding.provider_app_id,
                    "app:read:"+metric,expected_format,expected_origin,"DAILY")
        or not _generation(report.binding_generation) or report.binding_generation!=binding.generation
        or not _generation(report.grant_generation) or report.grant_generation!=grant.generation
        or report.complete is not True or report.unfiltered is not True
        or type(report.as_of) is not int or not 0<=report.as_of<=_MAX_EPOCH
        or type(report.payload) is not bytes or not 0<len(report.payload)<=_MAX_BYTES
        or type(report.payload_sha256) is not bytes or len(report.payload_sha256)!=32
        or not hmac.compare_digest(sha256(report.payload).digest(),report.payload_sha256)):
        _fail()
    day=_day(report.day)
    observed=datetime.fromtimestamp(report.as_of,timezone.utc).date()
    if not 0<=(observed-day).days<=2:_fail()
    if binding.source==APPLE:
        # Apple daily Downloads finalizes at processingDate = event day +2.
        # Retrieval timestamp does not establish which partition was finalized.
        processing=_day(report.processing_day)
        partition=_day(report.completed_partition)
        if partition!=day or (processing-day).days!=2 or processing>observed:
            _fail()
        total=_apple_total(report)
    else:
        # No Apple processing metadata on Google. Cloud/monthly or segmented
        # imports are expressly excluded; their delayed data isn't current.
        if report.processing_day is not None or report.completed_partition is not None:_fail()
        total=_google_total(report)
    return Aggregate(binding.tenant,binding.account,binding.source,metric,report.day,report.as_of,total)

class StoreReportBroker:
    """Server-only composition using W09 authorization + audit gates.

    grant_repo(tenant,subject,source,account) supplies current W09 Grant.
    binding_repo(tenant,source,account) supplies an exact private AppBinding.
    report_repo(context,binding,grant) supplies an approved local report, with
    trusted metadata/digest; no arbitrary download or provider endpoint.
    audit(context,decision) must commit a sanitized fixed outcome and return True.
    """
    def __init__(self,grant_repo,binding_repo,report_repo,*,audit,clock=time):
        if not all(map(callable,(grant_repo,binding_repo,report_repo,audit,clock))):
            raise ValueError("store report configuration")
        self._grant=grant_repo
        self._binding=binding_repo
        self._report=report_repo
        self._audit=audit
        self._clock=clock

    def handle(self,context,request):
        if (type(context) is not Context or context.mfa is not True
                or not all(type(v) is str and 0<len(v)<=256 and v.strip() and "\x00" not in v
                           for v in (context.tenant,context.subject))):
            return Result(Decision.UNAUTHORIZED)
        original=[]
        def grant(*args):
            g=self._grant(*args)
            if not original:original.append(g)
            return g
        def read(source,tenant,account,metric):
            if tenant!=context.tenant or metric!=_POLICY[source][0] or not original or type(original[0]) is not Grant:
                return None
            binding=self._binding(tenant,source,account)
            if not _binding_for(binding,tenant,source,account):return None
            report=self._report(context,binding,original[0])
            try:
                aggregate=_project(report,binding,context,original[0])
            except InvalidReport:
                return None
            # Invalidation or remapping while the local read was pending.
            current=self._binding(tenant,source,account)
            if not _binding_for(current,tenant,source,account) or current!=binding:return None
            return aggregate
        adapters=[ReviewedAdapter(source,lambda t,a,m,s=source:read(s,t,a,m)) for source in _POLICY]
        return ReadBroker(grant,adapters,clock=self._clock,audit=lambda d:self._audit(context,d)).handle(context,request)
