"""No active fixture; exercise original HTTP refusal outcomes, only fixed diagnostics."""
import ast,contextlib,io,json,subprocess,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from internal.runtime import current115_metadata_reviewer_fixture_http as http
import current115_native_reviewer_e2e_host as host
ROOT=Path(__file__).resolve().parents[2]
PATH="internal/runtime/current115_metadata_reviewer_fixture_http.py"
class Cases(unittest.TestCase):
    def fixture(self):
        app=object.__new__(http.ReviewerFixtureHTTP);app._clock=lambda:100;app._until=200
        app._tx=SimpleNamespace(session=lambda token:(object(),180));app._scope=object()
        app._current_scope=lambda:(SimpleNamespace(expires_at=150),"synthetic",SimpleNamespace(post_decision=lambda **kw:(_ for _ in ()).throw(RuntimeError("raw-secret"))))
        return app
    def call(self,app,expected,**extra):
        args=dict(method="POST",target=http.ACTION_PATH,host=http.UI_HOST,origin=http.UI_ORIGIN,content_type="application/x-www-form-urlencoded",body=b"state_token="+b"a"*43+b"&csrf_token="+b"b"*43+b"&choice=APPROVE_METADATA_ONLY")
        args.update(extra);out=io.StringIO()
        with contextlib.redirect_stdout(out):reply=app.handle(**args)
        self.assertEqual((reply.status,reply.state),(403,"HOLD"))
        self.assertEqual(out.getvalue().strip(),"REVIEWER_PRIVATE_POST_HOLD "+expected)
        self.assertNotIn("raw-secret",out.getvalue())
    def test_exact_unchanged_refusals(self):
        for origin,expected in [(None,"action_origin_missing"),("null","action_origin_null"),("https://raw-secret.example","action_origin_mismatch")]:
            self.call(self.fixture(),expected+" guard",origin=origin)
        self.call(self.fixture(),"action_content_type_mismatch guard",content_type="raw-secret")
        a=self.fixture();a._tx.session=lambda token:None;self.call(a,"action_no_session guard")
        a=self.fixture();a._scope=None;self.call(a,"action_no_scope guard")
        a=self.fixture();a._current_scope=lambda:(_ for _ in ()).throw(http.Hold("raw-secret"));self.call(a,"action_current_scope guard")
        self.call(self.fixture(),"action_form_validation guard",body=b"raw-secret")
        self.call(self.fixture(),"action_durable_ui exception")
    def test_host_extract_only_finite_unique_categories(self):
        for raw,expected in [(b"raw-secret\nREVIEWER_PRIVATE_POST_HOLD action_origin_null guard\nREVIEWER_PRIVATE_POST_RESPONSE none referrer_same_origin csp_exact_issuer_auth\n","action_origin_null"),(b"REVIEWER_PRIVATE_POST_HOLD raw_secret guard\n","unobserved"),(b"REVIEWER_PRIVATE_POST_HOLD action_origin_null guard\nREVIEWER_PRIVATE_POST_HOLD action_origin_mismatch guard\n","ambiguous")]:
            out=io.StringIO()
            with patch.object(host.subprocess,"run",return_value=subprocess.CompletedProcess([],0,raw,b"raw-secret")),contextlib.redirect_stdout(out):host.private_post_hold_diagnostic("fixture")
            val=json.loads(out.getvalue());self.assertEqual(val["category"],expected);self.assertNotIn("raw-secret",out.getvalue())
            if expected=="action_origin_null":self.assertEqual((val["sent_redirect"],val["sent_referrer_policy"],val["sent_csp"]),("none","referrer_same_origin","csp_exact_issuer_auth"))
    def test_original_http_guard_and_listener_ast_unchanged(self):
        prior=subprocess.run(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show","ddec58f7dbb6646e8583fceb78c1dd06572f79c8:"+PATH],check=True,capture_output=True).stdout.decode().replace('("Referrer-Policy","no-referrer")','("Referrer-Policy","same-origin")').replace('("Content-Security-Policy","default-src \'none\'; form-action \'self\'; frame-ancestors \'none\'")','("Content-Security-Policy","default-src \'none\'; form-action \'self\' "+ISSUER+"/protocol/openid-connect/auth; frame-ancestors \'none\'")')
        original=ast.parse(prior);candidate=ast.parse((ROOT/PATH).read_text())
        class Strip(ast.NodeTransformer):
            def visit_Assign(self,n):
                if len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="phase" and isinstance(n.value,ast.Constant) and isinstance(n.value.value,str) and n.value.value.startswith(("request_","action_")):return None
                return self.generic_visit(n)
            def visit_ExceptHandler(self,n):
                if n.name=="error":
                    assert len(n.body)==2 and isinstance(n.body[0],ast.If)
                    n.name=None;n.body=n.body[1:]
                return self.generic_visit(n)
            def visit_If(self,n):
                if ast.unparse(n.test)=="self.command == 'POST' and self.path == ACTION_PATH":
                    assert len(n.body)==1 and isinstance(n.body[0],ast.Try);return None
                return self.generic_visit(n)
        self.assertEqual(ast.dump(Strip().visit(candidate),include_attributes=False),ast.dump(original,include_attributes=False))
        self.assertEqual(http.REVIEWED_LISTENER_PINS,());self.assertEqual(host.REVIEWED_E2E_PINS,())
if __name__=="__main__":unittest.main(verbosity=2)
