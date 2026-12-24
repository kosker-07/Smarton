"""Authenticated description of one backup. Written after the source fence, by the
operator; checked before a restore starts. The keys, the manifest and the last
restored generation are kept outside both databases. No row, name or credential
appears in it. The caller restores the very bytes it passed to verify()."""
import hmac,json,re
from hashlib import sha256

PARTS=('archive','roles')
_FIELDS={'version','parts','sourceSystem','database','generation','fencedAt','capturedAt','expiresAt','inventorySHA256','watermark'}
_ID=re.compile(r'[A-Za-z0-9_-]{1,64}',re.ASCII)
_HEX=re.compile(r'[a-f0-9]{64}',re.ASCII)
_LIMIT=65536

class ManifestError(RuntimeError):
    """Fixed codes only."""

def watermark(db):
    """What the original had already allowed or spent when it was fenced."""
    one=lambda q:db.execute(q).fetchone()
    return {'attempts':{s:n for s,n in db.execute('SELECT state,count(*) FROM snapshot_v1.role_attempt GROUP BY state ORDER BY state').fetchall()},
        'attemptsSHA256':one("SELECT encode(sha256(convert_to(coalesce(string_agg(a::text,E'\\n' ORDER BY a::text COLLATE \"C\"),''),'UTF8')),'hex') FROM snapshot_v1.role_attempt a")[0],
        'dispatches':one('SELECT count(*) FROM snapshot_v1.production_dispatch')[0],
        'lastDispatchMicros':one("SELECT coalesce((extract(epoch FROM max(dispatched_at))*1000000)::bigint,0) FROM snapshot_v1.production_dispatch")[0],
        'receipts':one('SELECT count(*) FROM snapshot_v1.production_usage_receipt')[0],
        'heldCents':int(one('SELECT coalesce(sum(held),0) FROM snapshot_v1.budget')[0]),
        'settledCents':int(one('SELECT coalesce(sum(settled),0) FROM snapshot_v1.budget')[0]),
        'openHolds':{s:n for s,n in db.execute('SELECT state::text,count(*) FROM snapshot_v1.outbox GROUP BY state ORDER BY state').fetchall()}}

_COUNTS={'dispatches','lastDispatchMicros','receipts','heldCents','settledCents'}
def _mark(m):
    count=lambda n:type(n) is int and n>=0
    states=lambda d:type(d) is dict and all(type(k) is str and _ID.fullmatch(k) and count(n) for k,n in d.items())
    if type(m) is not dict or set(m)!=_COUNTS|{'attempts','attemptsSHA256','openHolds'} or not all(count(m[k]) for k in _COUNTS) or not states(m['attempts']) or not states(m['openHolds']) or type(m['attemptsSHA256']) is not str or not _HEX.fullmatch(m['attemptsSHA256']):raise ManifestError('manifest watermark')
    return m
def _inventory(value):
    if type(value) is not str or not _HEX.fullmatch(value):raise ManifestError('manifest inventory')
    return value
def _bytes(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def _key(key):
    if type(key) is not bytes or not 32<=len(key)<=128:raise ManifestError('manifest key')
    return key

def _parts(files):
    if type(files) is not dict or set(files)!=set(PARTS) or any(type(b) is not bytes or not b for b in files.values()):raise ManifestError('backup parts')
    return {n:{'sha256':sha256(files[n]).hexdigest(),'bytes':len(files[n])} for n in PARTS}
def _mac(key_id,body,key):return hmac.new(_key(key),key_id.encode('ascii')+b'\n'+body,sha256).hexdigest().encode('ascii')

def sign(files,*,source_system,database,generation,fenced_at,captured_at,expires_at,inventory_sha256,mark,key_id,key):
    """Both parts, the archive and the roles, are taken after the fence."""
    if any(type(n) is not int for n in (generation,fenced_at,captured_at,expires_at)) or generation<1 or not 0<fenced_at<=captured_at<expires_at:raise ManifestError('manifest order')
    if type(key_id) is not str or not _ID.fullmatch(key_id):raise ManifestError('manifest key')
    body=_bytes({'version':2,'parts':_parts(files),'sourceSystem':str(source_system),'database':database,'generation':generation,
        'fencedAt':fenced_at,'capturedAt':captured_at,'expiresAt':expires_at,'inventorySHA256':_inventory(inventory_sha256),'watermark':_mark(mark)})
    return key_id.encode('ascii')+b'\n'+body+b'\n'+_mac(key_id,body,key)

def verify(raw,files,*,source_system,database,keys,now,last_generation):
    """Signature first; nothing is parsed or believed before it matches.
    last_generation comes from the operator's own record, never from a backup."""
    if type(raw) is not bytes or not 0<len(raw)<=_LIMIT or raw.count(b'\n')!=2:raise ManifestError('manifest shape')
    name,body,seal=raw.split(b'\n')
    key_id=name.decode('ascii','replace')
    if key_id not in keys:raise ManifestError('manifest key')
    if not hmac.compare_digest(_mac(key_id,body,keys[key_id]),seal):raise ManifestError('manifest signature')
    d=json.loads(body)
    if type(d) is not dict or set(d)!=_FIELDS or d['version']!=2 or _bytes(d)!=body:raise ManifestError('manifest shape')
    times=tuple(d[k] for k in ('generation','fencedAt','capturedAt','expiresAt'))
    if any(type(n) is not int for n in times) or times[0]<1 or not 0<times[1]<=times[2]<times[3]:raise ManifestError('manifest order')
    _inventory(d['inventorySHA256']);_mark(d['watermark'])
    if (d['sourceSystem'],d['database'])!=(str(source_system),database):raise ManifestError('manifest source')
    if type(now) is not int or not d['capturedAt']<=now<d['expiresAt']:raise ManifestError('manifest expired')
    if type(last_generation) is not int or d['generation']<=last_generation:raise ManifestError('manifest generation')
    if _parts(files)!=d['parts']:raise ManifestError('backup changed')
    return d
