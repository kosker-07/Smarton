import io,hashlib,json,os,secrets,struct,tempfile,unittest,zlib
from pathlib import Path
from email.message import Message
from internal.auth.owner_password_session import digest
from internal.runtime.owner_asset_store import load_store,byte_range
from internal.runtime.owner_password_http import OwnerPasswordBoundary,OWNER,generation
from internal.runtime.railway_owner_ingress_081 import route_ok,_extract_headers,PANEL_HOST

def png_chunk(k,b):return struct.pack('>I',len(b))+k+b+struct.pack('>I',zlib.crc32(k+b)&0xffffffff)
PNG=b'\x89PNG\r\n\x1a\n'+png_chunk(b'IHDR',struct.pack('>II5B',1,1,8,2,0,0,0))+png_chunk(b'IDAT',zlib.compress(b'\0\0\0\0'))+png_chunk(b'IEND',b'')
def box(k,b):return struct.pack('>I4s',8+len(b),k)+b
MP4=box(b'ftyp',b'isom\0\0\0\0isom')+box(b'moov',b'')+box(b'mdat',b'synthetic structurally typed only; not a playable video')
def row(k,b):return {'id':k,'size':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def raw(*rows):return json.dumps({'version':1,'assets':list(rows)})
class Auth:
    def __init__(self):self.token=secrets.token_urlsafe(32);self.active=True;self.calls=0;self.expire_after=None
    def resolve(self,t):self.calls+=1;return self.active and t==self.token and (self.expire_after is None or self.calls<=self.expire_after)
class Test(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name);(self.root/'logo.png').write_bytes(PNG);(self.root/'promo_video.mp4').write_bytes(MP4)
        for p in self.root.iterdir():p.chmod(0o444)
        self.root.chmod(0o555);self.manifest=raw(row('logo',PNG),row('promo_video',MP4));self.store=load_store(self.manifest,self.root,os.getuid(),fixture_only=True);self.auth=Auth();self.app=OwnerPasswordBoundary(lambda e,s:[],self.auth,origin='https://smarton.example',username='owner',setup_digest=digest(secrets.token_urlsafe(32)),assets=[],asset_store=self.store)
    def tearDown(self):self.root.chmod(0o755);self.temp.cleanup()
    def req(self,path,token=None,method='GET',r=None,tls=True):
        out=[];e={'PATH_INFO':path,'REQUEST_METHOD':method,'HTTP_HOST':'smarton.example','HTTP_COOKIE':OWNER+'='+token if token else '','smarton.gateway.peer_verified':tls,'wsgi.url_scheme':'https','QUERY_STRING':'','CONTENT_LENGTH':'0','wsgi.input':io.BytesIO()}
        if r is not None:e['HTTP_RANGE']=r
        body=b''.join(self.app(e,lambda s,h:out.append((s,dict(h)))));return *out[0],body
    def test_manifest_private_snapshot(self):
        self.assertEqual(self.store.get('logo').body,PNG);self.root.chmod(0o755);(self.root/'logo.png').chmod(0o644);(self.root/'logo.png').write_bytes(b'evil');self.assertEqual(self.store.get('logo').body,PNG)
        with self.assertRaises(ValueError):load_store(self.manifest,self.root,os.getuid(),fixture_only=True)
        self.assertEqual(load_store(None).metadata(),[])
        with self.assertRaises(ValueError):load_store(self.manifest,self.root,os.getuid())
    def test_invalid_manifest(self):
        for bad in (raw(row('logo',PNG),row('logo',PNG)),raw(row('unknown',PNG)),raw(dict(row('logo',PNG),sha256='0'*64),row('promo_video',MP4)),raw(row('logo',PNG)),raw(dict(row('logo',PNG),filename='../x'),row('promo_video',MP4))):
            with self.assertRaises(ValueError):load_store(bad,self.root,os.getuid(),fixture_only=True)
    def test_read_generation_range(self):
        t=self.auth.token;g=generation(t);p=f'/owner/assets/{g}/logo';s,h,b=self.req('/owner/assets',t);self.assertEqual(s,'200 OK');self.assertEqual(len(json.loads(b)['assets']),2);self.assertEqual(h['Cache-Control'],'no-store');self.assertEqual(self.req('/owner/assets')[0],'401 Unauthorized')
        self.assertEqual(self.req(p)[0],'401 Unauthorized');self.assertEqual(self.req('/owner/assets/'+'a'*64+'/logo',t)[0],'401 Unauthorized');self.assertEqual(self.req(p,t,tls=False)[0],'403 Forbidden');s,h,b=self.req(p,t);self.assertEqual((s,h['Content-Type'],b),('200 OK','image/png',PNG));self.assertEqual(h['X-SMARTon-Owner-Generation'],g);self.assertEqual(h['Cross-Origin-Resource-Policy'],'same-origin')
        s,h,b=self.req(p,t,r='bytes=0-7');self.assertEqual((s,b,h['Content-Range']),('206 Partial Content',PNG[:8],f'bytes 0-7/{len(PNG)}'));self.assertEqual(self.req(p,t,r='bytes=-4')[2],PNG[-4:]);self.assertEqual(self.req(p,t,r='bytes=999-')[0],'416 Range Not Satisfiable');self.assertEqual(self.req(p,t,r='bytes=0-1,3-4')[0],'416 Range Not Satisfiable');self.assertEqual(self.req(p,t,method='HEAD')[2],b'')
        self.auth.active=False;self.assertEqual(self.req(p,t)[0],'401 Unauthorized')
    def test_expiration_during_output(self):
        self.auth.expire_after=1;p=f'/owner/assets/{generation(self.auth.token)}/logo';self.assertEqual(self.req(p,self.auth.token)[0],'401 Unauthorized')
    def test_gateway_owner_only(self):
        p='/owner/assets/'+'a'*64+'/logo';self.assertTrue(route_ok(p,'GET',[],True));self.assertFalse(route_ok(p,'POST',[],True));self.assertFalse(route_ok(p,'GET',[],False));self.assertFalse(route_ok(p+'?x=1','GET',[],True))
        h=Message();h['Host']=PANEL_HOST;h['Range']='bytes=0-';self.assertEqual(_extract_headers(h,'GET',p,True)['Range'],'bytes=0-')
        with self.assertRaises(ValueError):_extract_headers(h,'GET','/owner/status',True)
        h['Range']='bytes=10-';
        with self.assertRaises(ValueError):_extract_headers(h,'GET',p,True)
if __name__=='__main__':unittest.main()
