"""Immutable owner-only supplied media snapshots from a protected private mount or read-only bucket.
Not generated media, provider vault, or public object storage. No real input copied.
"""
import hashlib,hmac,http.client,json,os,re,socket,ssl,stat,struct,threading,time,zlib
from datetime import datetime,timezone
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
ASSET_ROOT=Path('/run/smarton-owner-assets')
ASSETS=MappingProxyType({
 'logo':('logo.png','image/png','Resmi logo','Official logo'),
 'mascot':('mascot.png','image/png','Maskot','Mascot'),
 'banner_1':('banner_1.png','image/png','Banner 1','Banner 1'),
 'banner_2':('banner_2.png','image/png','Banner 2','Banner 2'),
 'promo_video':('promo_video.mp4','video/mp4','Orijinal tanıtım','Original promo'),
})
MAX_PNG=16*1024*1024;MAX_MP4=64*1024*1024;MAX_TOTAL=128*1024*1024
SHARE=re.compile(r'/owner/assets/([0-9a-f]{64})/(logo|mascot|banner_1|banner_2|promo_video)',re.ASCII)
RANGE=re.compile(r'bytes=(?:([0-9]{1,10})-([0-9]{0,10})|-([0-9]{1,10}))',re.ASCII)
HEX=re.compile('[0-9a-f]{64}',re.ASCII)

def unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError('asset manifest duplicate')
        result[k]=v
    return result

def bounded_png(data):
    if not data.startswith(b'\x89PNG\r\n\x1a\n'):return False
    p=8;found_header=found_data=False
    while p+12<=len(data):
        n=struct.unpack_from('>I',data,p)[0];end=p+12+n
        if end>len(data):return False
        kind=data[p+4:p+8];body=data[p+8:p+8+n]
        if zlib.crc32(kind+body)&0xffffffff!=struct.unpack_from('>I',data,p+8+n)[0]:return False
        if not found_header:
            if kind!=b'IHDR' or n!=13:return False
            w,h=struct.unpack_from('>II',body);found_header=True
            if not (1<=w<=12000 and 1<=h<=12000 and w*h<=40_000_000):return False
        elif kind==b'IHDR':return False
        if kind==b'IDAT':found_data=True
        if kind==b'IEND':return n==0 and found_data and end==len(data)
        p=end
    return False

def bounded_mp4(data):
    p=0;moov=mdat=False
    while p+8<=len(data):
        n,kind=struct.unpack_from('>I4s',data,p);h=8
        if n==1:
            if p+16>len(data):return False
            n=struct.unpack_from('>Q',data,p+8)[0];h=16
        elif n==0:
            if kind!=b'mdat':return False
            n=len(data)-p
        if n<h or p+n>len(data):return False
        if p==0 and (kind!=b'ftyp' or n<h+8):return False
        if kind==b'moov':moov=True
        if kind==b'mdat':mdat=True
        p+=n
    return p==len(data) and moov and mdat

@dataclass(frozen=True,slots=True)
class Asset:
    asset_id:str
    mime:str
    label_tr:str
    label_en:str
    body:bytes
    sha256:str

class AssetStore:
    def __init__(self,assets):self._assets=MappingProxyType(dict(assets))
    def metadata(self):return [{'id':a.asset_id,'mime':a.mime,'label_tr':a.label_tr,'label_en':a.label_en,'size':len(a.body),'sha256':a.sha256} for a in self._assets.values()]
    def get(self,asset_id):return self._assets.get(asset_id)

def parse_manifest(raw):
    if raw is None:return {}
    if type(raw) is not str or not 1<=len(raw.encode())<=4096:raise ValueError('asset manifest')
    try:d=json.loads(raw,object_pairs_hook=unique)
    except (ValueError,RecursionError):raise ValueError('asset manifest') from None
    if type(d) is not dict or set(d)!={'version','assets'} or type(d['version']) is not int or d['version']!=1 or type(d['assets']) is not list or not 1<=len(d['assets'])<=len(ASSETS):raise ValueError('asset manifest')
    rows={};total=0
    for r in d['assets']:
        if type(r) is not dict or set(r)!={'id','size','sha256'} or type(r['id']) is not str or r['id'] not in ASSETS or r['id'] in rows or type(r['size']) is not int or not 1<=r['size']<=(MAX_MP4 if r['id']=='promo_video' else MAX_PNG) or type(r['sha256']) is not str or not HEX.fullmatch(r['sha256']):raise ValueError('asset manifest row')
        total+=r['size'];rows[r['id']]=r
    if total>MAX_TOTAL:raise ValueError('asset total')
    return rows

def checked_asset(asset_id,r,data):
    _,mime,tr,en=ASSETS[asset_id]
    if len(data)!=r['size'] or not hmac.compare_digest(hashlib.sha256(data).hexdigest(),r['sha256']):raise ValueError('asset file digest')
    if not (bounded_png(data) if mime=='image/png' else bounded_mp4(data)):raise ValueError('asset content type')
    return Asset(asset_id,mime,tr,en,data,r['sha256'])

# The private bucket is configured using only Railway's independent read-only
# variables; nothing uses ambient AWS credentials or public presigned URLs.
BUCKET_ENV=('SMARTON_OWNER_ASSET_S3_BUCKET','SMARTON_OWNER_ASSET_S3_ENDPOINT','SMARTON_OWNER_ASSET_S3_REGION','SMARTON_OWNER_ASSET_S3_READ_ONLY_ACCESS_KEY_ID','SMARTON_OWNER_ASSET_S3_READ_ONLY_SECRET_ACCESS_KEY')
BUCKET_ENDPOINT=re.compile(r'https://(t[0-9]{1,3}\.storageapi\.dev)',re.ASCII)
BUCKET_NAME=re.compile(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]',re.ASCII)
KEY_TOKEN=re.compile(r'[A-Za-z0-9+/=_-]{8,256}',re.ASCII)
EMPTY_SHA=hashlib.sha256(b'').hexdigest()
S3_STEP_TIMEOUT=5.0
S3_OBJECT_TIMEOUT=30.0

def sign_get(host,key,access,secret,region,now):
    # Fixed object names are all RFC3986-unreserved. There is no user-derived
    # path or query, and redirects are never followed.
    if key not in {a[0] for a in ASSETS.values()}:raise ValueError('asset bucket key')
    stamp=now.strftime('%Y%m%dT%H%M%SZ');date=stamp[:8]
    headers={'Host':host,'x-amz-content-sha256':EMPTY_SHA,'x-amz-date':stamp}
    names='host;x-amz-content-sha256;x-amz-date'
    canonical='GET\n/'+key+'\n\nhost:'+host+'\nx-amz-content-sha256:'+EMPTY_SHA+'\nx-amz-date:'+stamp+'\n\n'+names+'\n'+EMPTY_SHA
    scope=date+'/'+region+'/s3/aws4_request'
    to_sign='AWS4-HMAC-SHA256\n'+stamp+'\n'+scope+'\n'+hashlib.sha256(canonical.encode('ascii')).hexdigest()
    def mac(k,v):return hmac.new(k,v.encode('ascii'),hashlib.sha256).digest()
    signing=mac(mac(mac(mac(('AWS4'+secret).encode('ascii'),date),region),'s3'),'aws4_request')
    signature=hmac.new(signing,to_sign.encode('ascii'),hashlib.sha256).hexdigest()
    headers['Authorization']='AWS4-HMAC-SHA256 Credential='+access+'/'+scope+', SignedHeaders='+names+', Signature='+signature
    headers['Connection']='close';headers['Accept-Encoding']='identity'
    return headers

def fetch_s3_object(host,key,access,secret,region,size,mime,*,connection_factory=http.client.HTTPSConnection,now=None):
    deadline=time.monotonic()+S3_OBJECT_TIMEOUT
    conn=connection_factory(host,timeout=S3_STEP_TIMEOUT,context=ssl.create_default_context())
    response=None;watchdog=None
    try:
        conn.connect()
        # Socket retained even if http.client detaches it from the connection
        # when reading a Connection: close response. Absolute timer protects
        # status/header reads and slow dribble, not just inter-read timeouts.
        sock=conn.sock
        remaining=deadline-time.monotonic()
        if remaining<=0 or sock is None:raise ValueError('asset bucket timeout')
        def abort():
            try:sock.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        watchdog=threading.Timer(remaining,abort);watchdog.daemon=True;watchdog.start()
        conn.request('GET','/'+key,headers=sign_get(host,key,access,secret,region,now or datetime.now(timezone.utc)))
        response=conn.getresponse()
        heads=response.getheaders()
        def values(name):return [v for k,v in heads if k.lower()==name]
        if response.status!=200 or values('content-length')!=[str(size)] or values('content-type')!=[mime] or values('content-encoding') not in ([],['identity']) or values('transfer-encoding') or values('content-range'):raise ValueError('asset bucket response')
        result=bytearray()
        while len(result)<size:
            if time.monotonic()>=deadline:raise ValueError('asset bucket timeout')
            data=response.read1(min(256*1024,size-len(result)))
            if not data:raise ValueError('asset bucket length')
            result.extend(data)
        if response.read(1) or time.monotonic()>=deadline:raise ValueError('asset bucket length')
        return bytes(result)
    except Exception:
        # Remote error response, URL, auth header and key never enter logs.
        raise ValueError('asset bucket GET rejected') from None
    finally:
        if watchdog is not None:watchdog.cancel()
        if response is not None:response.close()
        conn.close()

def load_bucket_store(raw,env,*,fetch=fetch_s3_object):
    rows=parse_manifest(raw)
    values=tuple(env.pop(k,None) for k in BUCKET_ENV)
    if raw is None:
        if any(v is not None for v in values):raise ValueError('asset bucket config without manifest')
        return AssetStore({})
    # Manifest and independent credential references are all-or-nothing.
    if any(type(v) is not str for v in values):raise ValueError('asset bucket configuration')
    bucket,endpoint,region,access,secret=values
    match=BUCKET_ENDPOINT.fullmatch(endpoint)
    if not match or not BUCKET_NAME.fullmatch(bucket) or region!='auto' or not KEY_TOKEN.fullmatch(access) or not KEY_TOKEN.fullmatch(secret):raise ValueError('asset bucket configuration')
    host=bucket+'.'+match.group(1)
    result={}
    for asset_id,row in rows.items():
        key,mime,_,_=ASSETS[asset_id]
        data=fetch(host,key,access,secret,region,row['size'],mime)
        if type(data) is not bytes:raise ValueError('asset bucket body')
        result[asset_id]=checked_asset(asset_id,row,data)
    return AssetStore(result)

def load_store(raw,root=ASSET_ROOT,expected_uid=0,*,fixture_only=False):
    rows=parse_manifest(raw)
    if raw is None:return AssetStore({})
    # Fixed production root; operator-owned non-writable mount required. Open
    # descriptor-relative with no symlink, no FIFO, no device. Copy immutable
    # bytes at startup into bounded private process memory, eliminating TOCTOU.
    if fixture_only and (not Path(root).is_absolute() or not str(Path(root)).startswith('/tmp/') or expected_uid!=os.getuid()):raise ValueError('asset fixture mount')
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        ds=os.fstat(fd)
        if not fixture_only and not os.fstatvfs(fd).f_flag&os.ST_RDONLY:raise ValueError('asset mount must be read-only')
        if ds.st_uid!=expected_uid or ds.st_mode&0o222:raise ValueError('asset root mode')
        if set(os.listdir(fd))!={ASSETS[x][0] for x in rows}:raise ValueError('asset root inventory')
        result={}
        for asset_id,r in rows.items():
            filename,mime,tr,en=ASSETS[asset_id]
            f=os.open(filename,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(f,'rb') as stream:
                st=os.fstat(stream.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=expected_uid or st.st_mode&0o222 or st.st_nlink!=1 or st.st_size!=r['size']:raise ValueError('asset file identity')
                data=stream.read(r['size']+1)
            result[asset_id]=checked_asset(asset_id,r,data)
        return AssetStore(result)
    finally:os.close(fd)

def byte_range(raw,length):
    if raw is None:return 0,length-1,False
    if type(raw) is not str:raise ValueError('range')
    match=RANGE.fullmatch(raw)
    if match is None:raise ValueError('range')
    a,b,s=match.groups()
    if s is not None:
        n=int(s)
        if n==0:raise ValueError('range')
        return max(0,length-n),length-1,True
    start=int(a);end=min(length-1,int(b)) if b else length-1
    if start>=length or end<start:raise ValueError('range')
    return start,end,True
