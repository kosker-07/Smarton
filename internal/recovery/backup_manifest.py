"""Authenticated description of one backup. Written after the source fence, by the
operator; checked before a restore starts. The key and the manifest are kept
outside both databases. No row, name or credential appears in it."""
import hmac,json
from hashlib import sha256

_FIELDS={'version','archiveSHA256','archiveBytes','sourceSystem','database','fencedAt','capturedAt','watermark'}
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

def _bytes(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def _key(key):
    if type(key) is not bytes or not 32<=len(key)<=128:raise ManifestError('manifest key')
    return key

def sign(archive,*,source_system,database,fenced_at,captured_at,mark,key):
    if type(archive) is not bytes or not archive or type(fenced_at) is not int or type(captured_at) is not int or not 0<fenced_at<=captured_at:raise ManifestError('manifest order')
    body=_bytes({'version':1,'archiveSHA256':sha256(archive).hexdigest(),'archiveBytes':len(archive),'sourceSystem':str(source_system),'database':database,
        'fencedAt':fenced_at,'capturedAt':captured_at,'watermark':mark})
    return body+b'\n'+hmac.new(_key(key),body,sha256).hexdigest().encode('ascii')

def verify(raw,archive,*,source_system,database,key):
    """Signature first; nothing is parsed or believed before it matches."""
    if type(raw) is not bytes or not 0<len(raw)<=_LIMIT or raw.count(b'\n')!=1:raise ManifestError('manifest shape')
    body,seal=raw.split(b'\n')
    if not hmac.compare_digest(hmac.new(_key(key),body,sha256).hexdigest().encode('ascii'),seal):raise ManifestError('manifest signature')
    d=json.loads(body)
    if type(d) is not dict or set(d)!=_FIELDS or d['version']!=1 or _bytes(d)!=body:raise ManifestError('manifest shape')
    if (d['sourceSystem'],d['database'])!=(str(source_system),database):raise ManifestError('manifest source')
    if type(archive) is not bytes or (len(archive),sha256(archive).hexdigest())!=(d['archiveBytes'],d['archiveSHA256']):raise ManifestError('archive changed')
    return d
