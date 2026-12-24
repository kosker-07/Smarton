"""Private fixed Google service-account OAuth exchange, never owner HTTP."""
import base64,hashlib,http.client,json,os,re,ssl,stat,time,socket,threading
from urllib.parse import urlencode
from .firebase_project_live import FirebaseToken,SCOPE,_unique
from internal.contracts.provider_response import json_body_length,verified_body
TOKEN_HOST='oauth2.googleapis.com';TOKEN_PATH='/token';ROOT='/run/smarton-firebase-private'
EMAIL=re.compile(r'[a-z0-9][a-z0-9._-]{0,127}@[a-z0-9][a-z0-9.-]{0,127}\.iam\.gserviceaccount\.com',re.ASCII)
def _b64(raw):return base64.urlsafe_b64encode(raw).rstrip(b'=')
def _safe_json(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode('ascii')
def read_private(ref):
    if type(ref) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,96}',ref,re.ASCII):raise ValueError('credential unavailable')
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        ds=os.fstat(d)
        if ds.st_uid!=os.geteuid() or stat.S_IMODE(ds.st_mode)!=0o700:raise ValueError('credential unavailable')
        fd=os.open(ref+'.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=d)
        with os.fdopen(fd,'rb') as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o400 or not 1<=st.st_size<=32768:raise ValueError('credential unavailable')
            raw=stream.read(32769)
        o=json.loads(raw,object_pairs_hook=_unique)
        if type(o) is not dict or o.get('type')!='service_account' or o.get('token_uri')!='https://oauth2.googleapis.com/token' or o.get('universe_domain','googleapis.com')!='googleapis.com' or type(o.get('client_email')) is not str or not EMAIL.fullmatch(o['client_email']):raise ValueError('credential unavailable')
        return o
    finally:os.close(d)
def resolve(ref,expected_principal,presend,*,clock=time.time):
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import padding,rsa
    if not callable(presend):raise ValueError('credential unavailable')
    info=read_private(ref);email=info['client_email'];principal=hashlib.sha256(email.encode('ascii')).hexdigest()
    if principal!=expected_principal:raise ValueError('credential unavailable')
    key=serialization.load_pem_private_key(info['private_key'].encode('ascii'),password=None)
    if not isinstance(key,rsa.RSAPrivateKey) or not 2048<=key.key_size<=4096:raise ValueError('credential unavailable')
    now=int(clock());header=_b64(_safe_json({'alg':'RS256','typ':'JWT'}));claims=_b64(_safe_json({'iss':email,'scope':SCOPE,'aud':'https://oauth2.googleapis.com/token','iat':now,'exp':now+300}))
    signed=header+b'.'+claims;jwt=signed+b'.'+_b64(key.sign(signed,padding.PKCS1v15(),hashes.SHA256()))
    body=urlencode({'grant_type':'urn:ietf:params:oauth:grant-type:jwt-bearer','assertion':jwt.decode('ascii')}).encode('ascii')
    conn=http.client.HTTPSConnection(TOKEN_HOST,443,timeout=8,context=ssl.create_default_context());reply=timer=watch=None;deadline=time.monotonic()+10
    try:
        conn.connect()
        if conn.sock is None or time.monotonic()>=deadline:raise ValueError('credential unavailable')
        watch=socket.socket(fileno=os.dup(conn.sock.fileno()))
        def interrupt():
            try:watch.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        timer=threading.Timer(max(0,deadline-time.monotonic()),interrupt);timer.daemon=True;timer.start()
        if time.monotonic()>=deadline:raise ValueError('credential unavailable')
        presend()
        if time.monotonic()>=deadline:raise ValueError('credential unavailable')
        conn.request('POST',TOKEN_PATH,body,{'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json','Accept-Encoding':'identity'})
        reply=conn.getresponse()
        if reply.status!=200:raise ValueError('credential unavailable')
        length=json_body_length(reply,32768);r=json.loads(verified_body(reply.read(32769),length,32768),object_pairs_hook=_unique);end=int(clock())
        if time.monotonic()>=deadline or end<now or end-now>12 or type(r) is not dict or r.get('token_type','').lower()!='bearer' or type(r.get('expires_in')) is not int or not 30<=r['expires_in']<=3600 or ('scope' in r and r['scope']!=SCOPE):raise ValueError('credential unavailable')
        return FirebaseToken(r['access_token'],ref,principal,frozenset({SCOPE}),now+r['expires_in'],'trusted_service_identity')
    finally:
        if timer is not None:timer.cancel()
        if watch is not None:watch.close()
        if reply is not None:reply.close()
        conn.close()
