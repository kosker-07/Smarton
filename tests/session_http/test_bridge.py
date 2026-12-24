import unittest
import json
from io import BytesIO
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.session_http import SessionCookieBridge,SESSION_COOKIE
from internal.auth.oidc_callback import CallbackResult
from internal.contracts.service import Context

ORIGIN="https://example.invalid"
TOKEN="a"*43

class FixtureAuthority:
    def __init__(self):self.active=True;self.verify_calls=0;self.revoke_calls=0;self.fail=False
    def verify(self,token):
        self.verify_calls+=1
        if self.fail:raise RuntimeError("private")
        return Context("tenant","subject",True,True) if self.active and token==TOKEN else None
    def revoke_token(self,token):
        self.revoke_calls+=1
        if self.fail:raise RuntimeError("private")
        self.active=False;return True

class BridgeTests(unittest.TestCase):
    def setUp(self):
        def never():self.fail("unexpected real DB")
        self.runtime=CustomerRuntime(ConnectionFactories(*([never]*8)),expected_database="fixture",allowed_origin=ORIGIN)
        self.authority=FixtureAuthority();self.runtime._authority=self.authority
        self.runtime._oidc=object();self.runtime._idp_ready=lambda:True
        self.enabled=True;self.bridge=SessionCookieBridge(self.runtime,origin=ORIGIN,enabled=lambda:self.enabled,view_key=b"v"*32)
        self.forwarded=[]
        def boundary(env,start):
            self.forwarded.append(dict(env))
            start("200 OK",[]);return [b"{}"]
        self.runtime._boundary=boundary
    def env(self,path,method="GET",**extra):
        return {"REQUEST_METHOD":method,"PATH_INFO":path,"QUERY_STRING":"","CONTENT_LENGTH":"0",
                "wsgi.input":BytesIO(b""),"wsgi.url_scheme":"https","HTTP_HOST":"example.invalid",
                "HTTP_COOKIE":SESSION_COOKIE+"="+TOKEN,"HTTP_X_SMARTON_SESSION_VIEW":self.bridge._view(TOKEN),**extra}
    def call(self,path,method="GET",**extra):
        headers=[]
        body=b"".join(self.bridge(self.env(path,method,**extra),lambda s,h:headers.append((s,h))))
        return int(headers[0][0].split()[0]),headers[0][1],body
    def test_status_and_protected_forward(self):
        code,headers,body=self.call("/v1/session/status")
        self.assertEqual((code,json.loads(body)),(200,{"authenticated":True,"viewTag":self.bridge._view(TOKEN)}))
        self.assertNotIn(TOKEN,body.decode())
        self.assertEqual(self.call("/v1/snapshots/a/versions/1")[0],200)
        self.assertEqual(self.forwarded[-1]["HTTP_AUTHORIZATION"],"Bearer "+TOKEN)
        self.assertNotIn("HTTP_COOKIE",self.forwarded[-1])
    def test_view_tag_binds_session_and_origin_and_separate_secret(self):
        tag=self.bridge._view(TOKEN)
        self.assertNotEqual(tag,self.bridge._view("b"*43))
        self.assertNotEqual(tag,SessionCookieBridge(self.runtime,origin=ORIGIN,enabled=lambda:True,view_key=b"w"*32)._view(TOKEN))
        for bad in (None,"0"*64,"bad",self.bridge._view("b"*43)):
            self.assertEqual(self.call("/v1/snapshots/a/versions/1",HTTP_X_SMARTON_SESSION_VIEW=bad)[0],409)
            self.assertEqual(self.call("/v1/session/logout","POST",HTTP_ORIGIN=ORIGIN,HTTP_X_SMARTON_CSRF="1",HTTP_X_SMARTON_SESSION_VIEW=bad)[0],409)
        self.assertEqual(self.forwarded,[]);self.assertEqual(self.authority.revoke_calls,0)
        code,headers,_=self.call("/v1/snapshots/a/versions/1")
        self.assertIn(("X-SMARTON-Session-View",tag),headers)
        self.assertNotIn("HTTP_X_SMARTON_SESSION_VIEW",self.forwarded[-1])
    def test_queue_status_is_protected_get_only_and_view_bound(self):
        self.assertEqual(self.call("/v1/jobs/status",HTTP_X_SMARTON_SESSION_VIEW=None)[0],409)
        self.assertEqual(self.call("/v1/jobs/status","POST",HTTP_ORIGIN=ORIGIN,HTTP_X_SMARTON_CSRF="1")[0],405)
        code,headers,_=self.call("/v1/jobs/status")
        self.assertEqual(code,200)
        self.assertIn(("X-SMARTON-Session-View",self.bridge._view(TOKEN)),headers)
        self.assertEqual(self.forwarded[-1]["HTTP_AUTHORIZATION"],"Bearer "+TOKEN)
    def test_budget_report_exact_get_is_session_view_bound(self):
        path="/v1/budgets/operating/2026-12-01/USD"
        self.assertEqual(self.call(path,HTTP_X_SMARTON_SESSION_VIEW=None)[0],409)
        code,_,body=self.call(path,HTTP_COOKIE=None)
        self.assertEqual((code,body),(401,b"{}"))
        self.assertEqual(self.call(path,"POST",HTTP_ORIGIN=ORIGIN,HTTP_X_SMARTON_CSRF="1")[0],405)
        self.assertEqual(self.call(path,QUERY_STRING="tenant=foreign")[0],400)
        for route in (path,"/v1/budgets/malformed"):
            self.assertEqual(self.call(route,HTTP_AUTHORIZATION="Bearer "+TOKEN)[0],400)
        self.assertEqual(self.forwarded,[])
        code,headers,_=self.call(path)
        self.assertEqual(code,200);self.assertIn(("X-SMARTON-Session-View",self.bridge._view(TOKEN)),headers)
        self.assertEqual(self.forwarded[-1]["HTTP_AUTHORIZATION"],"Bearer "+TOKEN)
    def test_duplicate_cookies_queries_and_authorization(self):
        for extra in ({"HTTP_COOKIE":f"{SESSION_COOKIE}={TOKEN}; {SESSION_COOKIE}={TOKEN}"},
                      {"HTTP_COOKIE":f"x=1; x=2; {SESSION_COOKIE}={TOKEN}"},
                      {"HTTP_COOKIE":f"{SESSION_COOKIE}={TOKEN},x=1"},
                      {"HTTP_COOKIE":f"{SESSION_COOKIE}=\"{TOKEN}\""},
                      {"QUERY_STRING":"state=a&state=b"},{"HTTP_AUTHORIZATION":"Bearer "+TOKEN},
                      {"HTTP_X_TENANT":"foreign"}):
            self.assertEqual(self.call("/v1/session/status",**extra)[0],400)
        self.assertEqual(self.authority.verify_calls,0)
    def test_origin_csrf_tls_and_host(self):
        for extra in ({},{"HTTP_ORIGIN":ORIGIN},{"HTTP_ORIGIN":"https://evil.invalid","HTTP_X_SMARTON_CSRF":"1"},
                      {"HTTP_ORIGIN":ORIGIN,"HTTP_X_SMARTON_CSRF":"1","HTTP_SEC_FETCH_SITE":"cross-site"}):
            self.assertEqual(self.call("/v1/jobs","POST",**extra)[0],403)
        self.assertEqual(self.call("/v1/jobs","POST",HTTP_ORIGIN=ORIGIN,HTTP_X_SMARTON_CSRF="1")[0],200)
        self.assertEqual(self.call("/v1/session/status",HTTP_HOST="evil.invalid")[0],403)
        self.assertEqual(self.call("/v1/session/status",**{"wsgi.url_scheme":"http","HTTP_X_FORWARDED_PROTO":"https"})[0],403)
    def test_logout_revokes_without_cookie_mutation(self):
        code,headers,body=self.call("/v1/session/logout","POST",HTTP_ORIGIN=ORIGIN,HTTP_X_SMARTON_CSRF="1")
        self.assertEqual((code,body),(200,b'{"authenticated":false}'))
        self.assertFalse(any(k.lower()=="set-cookie" for k,v in headers));self.assertEqual(self.authority.revoke_calls,1)
        self.assertEqual(self.call("/v1/session/status")[0],401)
    def test_logout_uncertain_preserves_retry_cookie(self):
        self.authority.fail=True
        code,headers,_=self.call("/v1/session/logout","POST",HTTP_ORIGIN=ORIGIN,HTTP_X_SMARTON_CSRF="1")
        self.assertEqual(code,503);self.assertFalse(any(k.lower()=="set-cookie" for k,v in headers))
    def test_hold_and_callback_result(self):
        self.enabled=False
        self.assertEqual(self.call("/v1/snapshots/a/versions/1")[0],503)
        self.enabled=True
        headers=[]
        body=b"".join(self.bridge.complete_callback(CallbackResult(TOKEN),self.env("/fixture"),lambda s,h:headers.append((s,h))))
        self.assertEqual(body,b"");self.assertEqual(headers[0][0],"303 See Other")
        cookie=next(v for k,v in headers[0][1] if k=="Set-Cookie" and v.startswith(SESSION_COOKIE+"="+TOKEN))
        self.assertIn("Secure; HttpOnly; SameSite=Strict",cookie)
        self.assertNotIn("Domain=",cookie)
        self.assertIn(("Location","/customer/"),headers[0][1])
    def test_failed_callback_does_not_erase_existing_session(self):
        for result,enabled in ((None,True),(CallbackResult(TOKEN),False),(CallbackResult("b"*43),True)):
            self.enabled=enabled;headers=[]
            self.bridge.complete_callback(result,self.env("/fixture"),lambda s,h:headers.extend(h))
            self.assertEqual([v.split("=")[0] for k,v in headers if k=="Set-Cookie"],["__Host-smarton-oidc"])
    def test_unresolved_protected_cookie_preserved(self):
        def boundary(env,start):start("401 Unauthorized",[]);return[b"{}"]
        self.runtime._boundary=boundary
        code,headers,_=self.call("/v1/snapshots/a/versions/1")
        self.assertEqual(code,401);self.assertFalse(any(k.lower()=="set-cookie" for k,v in headers))

    def test_unresolved_valid_token_revoked_by_digest(self):
        self.authority.active=False
        code,headers,_=self.call("/v1/session/logout","POST",HTTP_ORIGIN=ORIGIN,HTTP_X_SMARTON_CSRF="1")
        self.assertEqual(code,200)
        self.assertFalse(any(k.lower()=="set-cookie" for k,v in headers))
        self.assertEqual(self.authority.revoke_calls,1)
        self.assertEqual(self.authority.verify_calls,0)

    def test_false_revocation_race_is_not_successful_logout(self):
        def lost_membership(*_):
            self.authority.active=False
            return False
        self.authority.revoke_token=lost_membership
        code,headers,_=self.call("/v1/session/logout","POST",HTTP_ORIGIN=ORIGIN,HTTP_X_SMARTON_CSRF="1")
        self.assertEqual(code,503)
        self.assertFalse(any(k.lower()=="set-cookie" for k,v in headers))
