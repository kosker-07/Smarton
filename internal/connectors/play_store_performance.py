"""Read-only Play Console Store Performance country partition.

Not Android Publisher API. No account-wide enumeration, search terms, ad data,
financial reports, write operations, implicit consent, or whole-app totals.
"""
from dataclasses import dataclass
from datetime import date,datetime,timezone,timedelta
from decimal import Decimal
from hashlib import sha256
from io import StringIO
from urllib.parse import quote
import csv,http.client,json,re,ssl,time,socket,os
from threading import Timer

SCOPE="https://www.googleapis.com/auth/devstorage.read_only"
HOST="storage.googleapis.com"
MAX_BYTES=4*1024*1024
MAX_COUNT=2**53-1
MIN_GROUP=20
SOURCE="google_play_console"
METRIC="countryStoreListingAcquisitions"
HEADER=("Date","Package name","Country","Store listing acquisitions","Store listing visitors","Store listing conversion rate")

def fail():raise ValueError("Play aggregate unavailable")
def digest(value):return sha256(value).digest()
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def valid(v,p):return type(v) is str and re.fullmatch(p,v,re.ASCII) is not None
def count(v):
    if not valid(v,r"(0|[1-9][0-9]{0,15})") or int(v)>MAX_COUNT:fail()
    return int(v)

@dataclass(frozen=True,slots=True,repr=False)
class ApprovedReport:
    tenant:str;subject:str;account:str;generation:int;bucket:str;package:str
    country:str;day:str;credential_ref:str;expires_at:int
    adult_only_attestation_sha:bytes;single_app_access_attestation_sha:bytes
    @property
    def fingerprint(self):
        return digest(canonical([self.tenant,self.subject,self.account,self.generation,self.bucket,self.package,self.country,self.day,self.credential_ref,self.expires_at,self.adult_only_attestation_sha.hex(),self.single_app_access_attestation_sha.hex()]))

@dataclass(frozen=True,slots=True,repr=False)
class ScopedToken:
    value:str;scope:str;expires_at:int;credential_ref:str

@dataclass(frozen=True,slots=True,repr=False)
class Receipt:
    approval_sha:bytes;generation:int;request_sha:bytes;response_sha:bytes
    observed_at:int;day:str;country:str;acquisitions:int;visitors:int
    @property
    def payload(self):
        return canonical({"source":SOURCE,"metric":METRIC,"day":self.day,"country":self.country,"acquisitions":self.acquisitions,"visitors":self.visitors,"observedAt":self.observed_at,"observedNotFinal":True})
    @property
    def payload_sha(self):return digest(self.payload)
    @property
    def receipt_sha(self):return digest(canonical([self.approval_sha.hex(),self.generation,self.request_sha.hex(),self.response_sha.hex(),self.payload_sha.hex()]))

def approved(a,now):
    if type(a) is not ApprovedReport or type(now) is not int:return False
    if not all(valid(v,r"[A-Za-z0-9_.:@-]{1,128}") for v in (a.tenant,a.subject,a.account)):return False
    if not valid(a.bucket,r"pubsite_prod_rev_[0-9]{1,32}") or not valid(a.package,r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*){1,15}") or len(a.package)>255:return False
    if not valid(a.country,r"[A-Z]{2}") or not valid(a.credential_ref,r"[A-Za-z0-9_-]{1,96}") or not valid(a.day,r"[0-9]{4}-[0-9]{2}-[0-9]{2}"):return False
    if type(a.generation) is not int or not 1<=a.generation<=MAX_COUNT or type(a.expires_at) is not int or not now<a.expires_at<=now+30*86400:return False
    if not all(type(x) is bytes and len(x)==32 and x!=bytes(32) for x in (a.adult_only_attestation_sha,a.single_app_access_attestation_sha)):return False
    try:return 2<=(datetime.fromtimestamp(now,timezone.utc).date()-date.fromisoformat(a.day)).days<=35
    except (ValueError,OverflowError,OSError):return False

def request_path(a):
    month=a.day[:7].replace("-","")
    name=f"stats/store_performance/store_performance_{a.package}_{month}_country.csv"
    return "/storage/v1/b/"+a.bucket+"/o/"+quote(name,safe="")+"?alt=media"

def parse(raw,a):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_BYTES:fail()
    try:
        if raw[:2] in (b"\xff\xfe",b"\xfe\xff"):decoded=raw.decode("utf-16")
        else:decoded=raw.decode("utf-8-sig")
        if "\x00" in decoded:fail()
        rows=csv.reader(StringIO(decoded,newline=""),strict=True)
        if tuple(next(rows))!=HEADER:fail()
        seen=set();selected=None
        for i,row in enumerate(rows):
            if i>=16000 or len(row)!=6:fail()
            day,package,country,acq,vis,rate=row
            if not valid(day,r"[0-9]{4}-[0-9]{2}-[0-9]{2}") or date.fromisoformat(day).isoformat()!=day or day[:7]!=a.day[:7] or package!=a.package:fail()
            if not valid(country,r"[A-Z]{2}") or (day,country) in seen:fail()
            seen.add((day,country))
            # Never aggregate across countries or days; validate numeric form
            # only for the approved row. No raw other-country fields retained.
            if (day,country)!=(a.day,a.country):continue
            n,v=count(acq),count(vis)
            if n>v or not valid(rate,r"(0|1)(\.[0-9]{1,15})?") or not 0<=Decimal(rate)<=1:fail()
            # Small positive cohorts are unavailable, not zero. A zero row
            # with zero visitors can be accepted only if actually present.
            if (0<n<MIN_GROUP) or (0<v<MIN_GROUP) or (v==0 and (n or Decimal(rate)!=0)):fail()
            selected=(n,v)
        if selected is None:fail()
        return selected
    except (ValueError,UnicodeError,csv.Error,StopIteration,OverflowError):fail()

def _get(path,token):
    conn=http.client.HTTPSConnection(HOST,443,timeout=10,context=ssl.create_default_context())
    timer=None;watch=None
    try:
        conn.connect()
        if conn.sock is None:fail()
        watch=socket.socket(fileno=os.dup(conn.sock.fileno()))
        def interrupt():
            try:watch.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        timer=Timer(10,interrupt);timer.daemon=True;timer.start()
        deadline=time.monotonic()+10
        conn.request("GET",path,headers={"Authorization":"Bearer "+token,"Accept-Encoding":"identity"})
        r=conn.getresponse()
        if r.status!=200 or r.getheader("Content-Encoding") not in (None,"identity"):fail()
        kind=(r.getheader("Content-Type") or "").split(";")[0].strip().lower()
        if kind not in ("text/csv","application/octet-stream","application/vnd.ms-excel","text/plain"):fail()
        raw=r.read(MAX_BYTES+1)
        if time.monotonic()>=deadline or not 0<len(raw)<=MAX_BYTES:fail()
        return raw
    finally:
        if timer is not None:timer.cancel()
        if watch is not None:watch.close()
        conn.close()

class PlayReportClient:
    def __init__(self,resolver,*,enabled=False,transport=None,clock=time.time):
        if not callable(resolver) or not callable(clock) or (transport is not None and not callable(transport)):fail()
        self._resolver=resolver;self._transport=transport or _get;self._clock=clock
        self.enabled=enabled is True;self.actual_transport=transport is None
    def collect(self,approval,current):
        """Only trusted server calls with current authority rechecked three times."""
        try:
            start=int(self._clock())
            if not self.enabled or not callable(current) or not approved(approval,start) or current()!=approval:fail()
            token=self._resolver(approval.credential_ref)
            if (type(token) is not ScopedToken or token.scope!=SCOPE or token.credential_ref!=approval.credential_ref
                or type(token.expires_at) is not int or token.expires_at<=start+15
                or not valid(token.value,r"[A-Za-z0-9._~+/=-]{20,4096}")):fail()
            if current()!=approval or not approved(approval,int(self._clock())):fail()
            path=request_path(approval)
            raw=self._transport(path,token.value)
            n,v=parse(raw,approval);end=int(self._clock())
            if end<start or end>=token.expires_at or not approved(approval,end) or current()!=approval:fail()
            return Receipt(approval.fingerprint,approval.generation,digest(("GET https://"+HOST+path).encode("ascii")),digest(raw),end,approval.day,approval.country,n,v)
        except Exception:raise ValueError("Play aggregate unavailable") from None

class PlayCollectionService:
    """Production-shaped storage boundary: injected fixture cannot persist.
    Repository must atomically check current tenant/subject/approval+membership,
    exact digests and append normalized receipt; no raw CSV/token available.
    No browser route, scheduling, or authority provisioned by this package.
    """
    def __init__(self,client,repository,*,enabled=False):
        if type(client) is not PlayReportClient or not callable(getattr(repository,"current",None)) or not callable(getattr(repository,"append_if_current",None)):fail()
        self._client=client;self._repo=repository;self.enabled=enabled is True
    def collect(self,tenant,subject,account):
        if not self.enabled or not self._client.actual_transport:return None
        try:
            def current():return self._repo.current(tenant,subject,account)
            a=current()
            if type(a) is not ApprovedReport or (a.tenant,a.subject,a.account)!=(tenant,subject,account):return None
            r=self._client.collect(a,current)
            if current()!=a:return None
            receipt=self._repo.append_if_current(a,r)
            if type(receipt) is not bytes or receipt!=r.receipt_sha or current()!=a:return None
            return receipt.hex()
        except Exception:return None
