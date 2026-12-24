"""Executed inside an isolated actual Railway owner app container."""
import http.client,json,re,sys,urllib.parse
from http.cookies import SimpleCookie
p=json.load(sys.stdin);host='smarton-app-production.up.railway.app';origin='https://'+host
cookies={}
def req(path,method='GET',fields=None,extra=None,jar=None):
    c=http.client.HTTPConnection('127.0.0.1',8080,timeout=10)
    h={'Host':host}
    j=cookies if jar is None else jar
    if j:h['Cookie']='; '.join(k+'='+v for k,v in j.items())
    body=None
    if fields is not None:body=urllib.parse.urlencode(fields).encode();h.update({'Origin':origin,'Content-Type':'application/x-www-form-urlencoded','Sec-Fetch-Site':'same-origin'})
    if extra:h.update(extra)
    try:
        c.request(method,path,body,h);r=c.getresponse();b=r.read()
        result=(r.status,dict(r.getheaders()),b)
        for k,v in r.getheaders():
            if k.lower()=='set-cookie':
                q=SimpleCookie();q.load(v)
                for n,m in q.items():
                    assert m['secure'] and m['httponly'] and m['samesite']=='Strict'
                    if m['max-age']=='0':cookies.pop(n,None)
                    else:cookies[n]=m.value
        return result
    finally:c.close()
assert req('/customer/')[0]==303
assert req('/owner/login')[1].get('Location')=='/owner/setup'
s,h,b=req('/owner/setup');assert s==200 and h['Referrer-Policy']=='same-origin'
csrf=re.search(rb'name="csrf" value="([A-Za-z0-9_-]{43})"',b).group(1).decode()
fields={'csrf':csrf,'username':p['username'],'password':p['password'],'setup_token':p['setup']}
s,h,b=req('/owner/setup','POST',fields,extra={'Origin':'null'});assert s==400 and h['Content-Type'].startswith('text/html') and b'Return to sign-in' in b
s,h,b=req('/owner/setup','POST',fields,extra={'Origin':'https://evil.invalid'});assert s==400 and h['Content-Type'].startswith('text/html') and b'Return to sign-in' in b
assert req('/owner/setup','POST',fields)[0]==303
s,h,b=req('/owner/login');assert s==200 and h['Referrer-Policy']=='same-origin'
csrf=re.search(rb'name="csrf" value="([A-Za-z0-9_-]{43})"',b).group(1).decode()
assert req('/owner/login','POST',{'csrf':csrf,'username':p['username'],'password':'wrong-long-fixture'})[0]==401
s,h,b=req('/owner/login');csrf=re.search(rb'name="csrf" value="([A-Za-z0-9_-]{43})"',b).group(1).decode()
assert req('/owner/login','POST',{'csrf':csrf,'username':p['username'],'password':p['password']})[0]==303
assert '__Host-smarton-owner' in cookies
s,h,b=req('/owner/status');assert s==200
v=json.loads(b);assert v['authenticated'] and v['assurance']=='owner-password-only' and not any(v[k] for k in ('customer_mfa','customer_data_ready','provider_ready'))
assert h['X-SMARTon-Owner-Generation']==v['generation']
sr,hr,br=req('/owner/source-register');assert sr==200 and hr['X-SMARTon-Owner-Generation']==v['generation'];reg=json.loads(br);assert reg['version']==1 and reg['generation']==v['generation'] and reg['provider_data_live'] is False and [x['source'] for x in reg['rows']]==['ga4'] and reg['rows'][0]['api']=='not_verified' and reg['rows'][0]['facts'][0]['code']=='api_not_verified'
assert req('/owner/source-register',jar={})[0]==401
assert req('/owner/source-register?x=1')[0]==404
s,h,b=req('/customer/');assert s==200 and b'smarton-owner-assurance' in b and b'customer-root' in b
assert req('/ready')[0]==503
for route in ('/v1/session/status','/v1/jobs','/v1/customer/strategy/final-status','/oidc/callback','/v1/observations/ga4/latest'):
    assert req(route)[0] in (403,404,503)
assert req('/owner/status',jar={})[0]==401
assert req('/owner/status?x=1')[0]==404
old=dict(cookies);s,h,b=req('/owner/logout');assert s==200
csrf=re.search(rb'name="csrf" value="([A-Za-z0-9_-]{43})"',b).group(1).decode()
assert req('/owner/logout','POST',{'csrf':csrf})[0]==303
assert req('/owner/status',jar=old)[0]==401
assert req('/owner/source-register',jar=old)[0]==401
# The branded name: its own sign-in, its own form origin, nothing from another.
first=host
for wrong in ('evil.invalid','x.smarton.4you-tech.com','4you-tech.com','www.4you-tech.com','smarton.4you-tech.com.','smarton.4you-tech.com:443','SMARTON.4you-tech.com','smarton.4you-tech.com.evil.invalid'):
    host=wrong
    for path in ('/health','/owner/login'):assert req(path,jar={})[0]==421,wrong
host='smarton.4you-tech.com';cookies.clear()
assert req('/health')[0]==200 and req('/ready')[0]==503 and req('/owner/assets')[0]==401
s,h,b=req('/owner/login');assert s==200
csrf=re.search(rb'name="csrf" value="([A-Za-z0-9_-]{43})"',b).group(1).decode()
fields={'csrf':csrf,'username':p['username'],'password':p['password']}
for wrong in ('https://'+first,'https://evil.invalid','http://'+host,'null'):assert req('/owner/login','POST',fields,extra={'Origin':wrong})[0]==400
origin='https://'+host;assert req('/owner/login','POST',fields)[0]==303
s,h,b=req('/customer/');assert s==200 and b'smarton-owner-assurance' in b and b'customer-root' in b
s,h,b=req('/owner/logout');csrf=re.search(rb'name="csrf" value="([A-Za-z0-9_-]{43})"',b).group(1).decode();old=dict(cookies)
assert req('/owner/logout','POST',{'csrf':csrf},extra={'Origin':'https://'+first})[0]==400 and req('/owner/status')[0]==200
assert req('/owner/logout','POST',{'csrf':csrf})[0]==303 and req('/owner/status',jar=old)[0]==401
print('PASS branded name: health, sign-in, panel, logout; other names and origins refused')
print('PASS actual setup, password login, private mTLS gateway, PG session state, owner actual panel and logout; customer/provider denied')
