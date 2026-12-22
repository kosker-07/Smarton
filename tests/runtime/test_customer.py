import io
import unittest
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.auth.session import VerifiedIdentity

ORIGIN="https://panel.example.invalid"


class CustomerRuntimeTests(unittest.TestCase):
    def setUp(self):
        def never():self.fail("unexpected database call")
        self.factories=ConnectionFactories(*([never]*8))
        self.runtime=CustomerRuntime(self.factories,expected_database="synthetic",allowed_origin=ORIGIN)
    def wsgi(self,path,method="GET",**kwargs):
        env={"REQUEST_METHOD":method,"PATH_INFO":path,"QUERY_STRING":"","CONTENT_LENGTH":"0",
             "wsgi.input":io.BytesIO(b""),**kwargs}
        state=[]
        raw=b"".join(self.runtime(env,lambda status,headers:state.append((status,dict(headers)))))
        status,headers=state[0]
        self.assertEqual(headers["Cache-Control"],"no-store")
        self.assertIn("frame-ancestors 'none'",headers["Content-Security-Policy"])
        self.assertEqual(headers["Referrer-Policy"],"no-referrer")
        return int(status.split()[0]),headers,raw
    def test_shell_assets_only(self):
        for path,fragment in (("/customer/",b"customer-root"),("/customer/index.html",b"main.mjs"),
            ("/customer/main.mjs",b"smartonVerifiedSessionProvider"),("/customer/panel.mjs",b"mountCustomerPanel"),
            ("/customer/api.mjs",b"createCustomerClient"),("/customer/locale.mjs",b"chooseLocale"),
            ("/customer/panel.css",b".shell")):
            status,headers,payload=self.wsgi(path)
            self.assertEqual(status,200)
            self.assertIn(fragment,payload)
            self.assertEqual(int(headers["Content-Length"]),len(payload))
        self.assertEqual(self.wsgi("/customer")[1]["Location"],"/customer/")
        self.assertEqual(self.wsgi("/customer/main.mjs","HEAD")[2],b"")
    def test_unknown_files_and_auth_routes_denied(self):
        for path in ("/AGENTS.md","/customer/../../AGENTS.md","/customer/unknown.js",
                     "/customer/../panel.js","/login","/v1/sessions","/customer/.env"):
            self.assertEqual(self.wsgi(path)[0],404)
    def test_bad_inputs(self):
        self.assertEqual(self.wsgi("/customer/",QUERY_STRING="token=x")[0],400)
        self.assertEqual(self.wsgi("/customer/",method="POST")[0],405)
        self.assertEqual(self.wsgi("/customer/",HTTP_X_MFA="true")[0],400)
        self.assertEqual(self.wsgi("/customer/",HTTP_ORIGIN="https://evil.invalid")[0],403)
    def test_no_identity_provider_means_no_session_issue(self):
        self.assertIsNone(self.runtime.issue_verified_session(VerifiedIdentity("t","s",True)))
        self.assertIsNone(self.runtime.issue_oidc_session("fake",expected_nonce="invalid"))
        self.assertEqual(self.wsgi("/health")[0],200)
        self.assertEqual(self.wsgi("/ready")[0],503)
        self.assertEqual(self.wsgi("/v1/jobs","POST")[0],401)
    def test_invalid_config(self):
        for origin in ("http://panel.example.invalid","https://panel.example.invalid/path",
                       "https://x:y@panel.example.invalid","https://panel.example.invalid?token=x"):
            with self.assertRaises(ValueError):
                CustomerRuntime(self.factories,expected_database="db",allowed_origin=origin)
