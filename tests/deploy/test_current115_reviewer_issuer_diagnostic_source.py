"""Source-only issuer diagnostic regressions, no runtime activation."""
import ast,subprocess,unittest
from unittest.mock import patch
import current115_native_reviewer_e2e_host as host
import current115_native_reviewer_issuer_diagnostic_ci as probe
import customer_current115_native_metadata_review_e2e_ci as base
class Diagnostic(unittest.TestCase):
    def test_redacted_curl_categories(self):
        for rc,raw,category,status in [(60,b"\n000","tls_certificate",0),(7,b"\n000","connect",0),(28,b"\n000","timeout",0),(0,b"secret-html\n503","http_status",503),(0,b"secret-not-json\n200","invalid_json",200),(0,b'{"issuer":"private"}\n200',"json",200)]:
            with self.subTest(rc=rc,category=category),patch.object(host.subprocess,"run",return_value=subprocess.CompletedProcess([],rc,raw,b"secret-stderr")):
                doc,w=host.issuer_https_probe("/.well-known/openid-configuration","10.231.1.10","/private/ca")
                self.assertEqual(w,{"category":category,"curl_exit":rc,"http_status":status})
                self.assertNotIn("secret",str(w))
                if category!="json":self.assertIsNone(doc)
    def test_only_fixed_log_categories(self):
        raw=b"SECRET user=redacted password authentication failed; PKIX path building failed; Failed to import realm"
        categories=host.issuer_log_categories(raw)
        self.assertEqual(categories,["db_authentication","db_tls","realm_import"])
        self.assertNotIn("SECRET",str(categories))
    def test_exact_prefix_and_generated_clone_excludes_claim_scope(self):
        tree=probe.issuer_prepare_source();compile(tree,"<issuer-only-prefix>","exec")
        source=probe.helper_source();tree=ast.parse(source);compile(tree,"<issuer-helper>","exec")
        bridge=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="bridge")
        body=[]
        for n in bridge.body[1:]:
            if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="ns" for t in n.targets):break
            body.append(n)
        assert all(not isinstance(n,ast.Expr) or not isinstance(n.value,ast.Call) for n in body)
        fn=ast.FunctionDef(name="generate",args=ast.arguments(posonlyargs=[],args=[],vararg=None,kwonlyargs=[],kw_defaults=[],kwarg=None,defaults=[]),body=body+[ast.Return(ast.Name("code",ast.Load()))],decorator_list=[],type_params=[])
        ns={"exact":base.exact,"swap":base.swap,"CLAIM":base.CLAIM,"CLAIM_BLOB":base.CLAIM_BLOB}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[])),"<pure-text>","exec"),ns)
        code=ns["generate"]();compile(code,"<issuer-generated-clone>","exec")
        self.assertIn("run_issuer_probe(panel,key,request_sha,work,check)",code)
        anchor=code.index("        run_start(panel,key,check)")
        block=code[anchor:code.index("    finally:\n        actions=[]",anchor)]
        for unexpected in ("job=measured_claim","registered_scope(","prepare_operator_before_claim","metadata_e2e_one_decision"):
            self.assertNotIn(unexpected,block)
        self.assertIn("panel.retire()",block)
        self.assertIn("issuer_diagnostic_all_five_still_planned",block)
        self.assertIn("issuer_diagnostic_clone_cleanup_verified",code)
        self.assertEqual(host.REVIEWED_E2E_PINS,())
if __name__=="__main__":unittest.main(verbosity=2)
