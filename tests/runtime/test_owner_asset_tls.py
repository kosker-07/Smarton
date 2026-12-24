"""Actual disposable loopback TLS/mTLS media transport; owner authority synthetic."""
import hashlib,http.client,os,ssl,subprocess,tempfile,threading,unittest,time,re,urllib.parse
from pathlib import Path
from unittest.mock import patch
from internal.runtime import railway_owner_ingress_081 as gw
from internal.runtime.owner_asset_store import load_store
from internal.runtime.owner_password_http import OwnerPasswordBoundary,OWNER,generation
from internal.auth.owner_password_session import digest
from test_owner_asset_store import Auth,PNG,box,row,raw

def openssl(*args):subprocess.run(['openssl',*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def certificates(root):
    ca=root/'ca.pem';key=root/'ca.key';openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',key,'-out',ca,'-subj','/CN=Disposable asset root','-addext','basicConstraints=critical,CA:TRUE')
    result={}
    for name,host,usage in [('public',gw.PANEL_HOST+',DNS:'+gw.BRAND_HOST,'serverAuth'),('private','private.localhost','serverAuth'),('gateway','gateway.localhost','clientAuth'),('rogue','rogue.localhost','clientAuth')]:
        k=root/(name+'.key');q=root/(name+'.csr');p=root/(name+'.pem');ext=root/(name+'.ext');ext.write_text('subjectAltName=DNS:'+host+'\nextendedKeyUsage='+usage+'\nbasicConstraints=CA:FALSE\n');openssl('req','-new','-newkey','rsa:2048','-nodes','-keyout',k,'-out',q,'-subj','/CN='+host);openssl('x509','-req','-in',q,'-CA',ca,'-CAkey',key,'-CAcreateserial','-days','1','-out',p,'-extfile',ext);result[name]=(p,k)
    return ca,result

def server(pair,ca=None):
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.minimum_version=ssl.TLSVersion.TLSv1_2;c.load_cert_chain(*pair)
    if ca:c.load_verify_locations(cafile=ca);c.verify_mode=ssl.CERT_REQUIRED
    return c

def client(ca,pair=None):
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);c.minimum_version=ssl.TLSVersion.TLSv1_2;c.load_verify_locations(cafile=ca)
    if pair:c.load_cert_chain(*pair)
    return c
class TestTLS(unittest.TestCase):
    def test_stream_actual_mtls(self):
        # Synthetic box structure only; not a playable supplied video.
        video=box(b'ftyp',b'isom\0\0\0\0isom')+box(b'moov',b'')+box(b'mdat',b'x'*(3*1024*1024+17))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);ca,pairs=certificates(root);mount=root/'assets';mount.mkdir();(mount/'logo.png').write_bytes(PNG);(mount/'promo_video.mp4').write_bytes(video)
            for p in mount.iterdir():p.chmod(0o444)
            mount.chmod(0o555);authority=Auth();store=load_store(raw(row('logo',PNG),row('promo_video',video)),mount,os.getuid(),fixture_only=True);mount.chmod(0o755)
            app=OwnerPasswordBoundary(lambda e,s:[],authority,origin=gw.ORIGIN,username='owner',setup_digest=digest(authority.token),assets=[],asset_store=store)
            pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert(pairs['gateway'][0].read_text())).hexdigest();private=gw.PrivateApp(('127.0.0.1',0),server(pairs['private'],ca),pin,app,[],owner_only=True,control_only=True);binary=gw.ConcurrentAssetApp(('127.0.0.1',0),server(pairs['private'],ca),pin,app,[]);edge=gw.PublicGateway(('127.0.0.1',0),server(pairs['public']),app_address='127.0.0.1',app_port=private.server_port,app_sni='private.localhost',app_tls=client(ca,pairs['gateway']),assets=[],owner_only=True,asset_port=binary.server_port)
            for srv in (private,binary,edge):threading.Thread(target=srv.serve_forever,daemon=True).start()
            def request(path,headers=None,method='GET',direct=False,pair=None,body=None):
                port=(private if direct else edge).server_port;c=gw.NumericHTTPS('127.0.0.1',port,'private.localhost' if direct else gw.PANEL_HOST,client(ca,pair))
                try:c.request(method,path,body=body,headers={'Host':gw.PANEL_HOST,**(headers or {})});r=c.getresponse();return r.status,dict((k.lower(),v) for k,v in r.getheaders()),r.read()
                finally:c.close()
            try:
                path='/owner/assets/'+generation(authority.token)+'/promo_video';headers={'Cookie':OWNER+'='+authority.token};s,h,b=request(path,headers);self.assertEqual((s,h['content-type'],b),(200,'video/mp4',video));self.assertEqual(h['content-length'],str(len(video)));self.assertEqual(h['cross-origin-resource-policy'],'same-origin')
                s,h,b=request(path,headers|{'Range':'bytes=1048576-2097167'});self.assertEqual(s,206);self.assertEqual(b,video[1048576:2097168]);self.assertEqual(h['content-range'],f'bytes 1048576-2097167/{len(video)}')
                s,h,b=request(path,headers,method='HEAD');self.assertEqual((s,h['content-length'],b),(200,str(len(video)),b''));self.assertEqual(request(path)[0],401);self.assertEqual(request(path,headers,direct=True,pair=pairs['rogue'])[0],403)
                # Continuous low-rate producer still loses the absolute deadline.
                original=authority.resolve
                def dribble(token):time.sleep(.2);return original(token)
                authority.resolve=dribble
                start=time.monotonic()
                try:
                    with patch.object(gw,'ASSET_DEADLINE_SECONDS',1.5):
                        with self.assertRaises((OSError,http.client.HTTPException)):request(path,headers)
                    self.assertLess(time.monotonic()-start,3.)
                finally:authority.resolve=original
                self.assertEqual(request('/owner/assets',headers)[0],200)
                # Slow data producer blocked on an actual binary transport; control logout
                # must still finish independently and deny the old generation.
                gate=threading.Event();release=threading.Event();orig=authority.resolve;counts={};lock=threading.Lock()
                def slow_resolve(token):
                    thread=threading.current_thread()
                    with lock:counts[thread]=counts.get(thread,0)+1;count=counts[thread]
                    if thread.name.endswith('(process_request_thread)') and count==5:
                        gate.set();release.wait(5)
                    return orig(token)
                def revoke(token):
                    if not orig(token):return False
                    authority.active=False;release.set();return True
                authority.resolve=slow_resolve;authority.revoke=revoke;received=[]
                def slow_fetch():
                    try:received.append(request(path,headers))
                    except (OSError,http.client.HTTPException):received.append('truncated')
                data_thread=threading.Thread(target=slow_fetch);data_thread.start();self.assertTrue(gate.wait(4))
                started=time.monotonic();s,h,b=request('/owner/logout',headers);self.assertEqual(s,200);csrf=re.search(rb'name="csrf" value="([A-Za-z0-9_-]{43})"',b).group(1).decode();post=urllib.parse.urlencode({'csrf':csrf}).encode();logout_headers=headers|{'Cookie':headers['Cookie']+'; __Host-smarton-owner-csrf='+csrf,'Origin':gw.ORIGIN,'Content-Type':'application/x-www-form-urlencoded','Sec-Fetch-Site':'same-origin'};self.assertEqual(request('/owner/logout',logout_headers,'POST',body=post)[0],303);self.assertLess(time.monotonic()-started,4);data_thread.join(6);self.assertFalse(data_thread.is_alive());self.assertEqual(received,['truncated']);self.assertEqual(request(path,headers)[0],401)
            finally:
                for srv in (edge,private,binary):srv.shutdown();srv.server_close()
if __name__=='__main__':unittest.main()
