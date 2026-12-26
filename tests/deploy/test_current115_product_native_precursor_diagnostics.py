"""Fixed diagnostic categories; source-only no actual browser or issuer."""
import ast,contextlib,io,json,os,subprocess,sys,unittest,errno
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import current115_product_test_native_browser as browser
import current115_product_test_native_browser_child as child
import current115_product_test_native_scratch_supervisor as host
from internal.runtime.current115_product_test_profile import CUSTOMER_ORIGIN,CALLBACK,ISSUER
ROOT=Path(__file__).resolve().parents[2]
BROWSER="tests/deploy/current115_product_test_native_browser.py"
class Cases(unittest.TestCase):
    def test_actual_http_category_no_raw_and_errno(self):
        f=lambda url,status,state,method="GET":SimpleNamespace(url=url,status=status,headers={browser.STATE_HEADER:state,"raw-secret":"raw-secret"},request=SimpleNamespace(method=method))
        for item,expected in [(f(CUSTOMER_ORIGIN+"/login?raw-secret",303,"INITIAL_NATIVE_LOGIN_REQUIRED"),("customer_login",303,"INITIAL_NATIVE_LOGIN_REQUIRED")),(f(CUSTOMER_ORIGIN+"/consent",403,"raw-secret","POST"),("customer_post",403,"other")),(f(ISSUER+"/login-actions/authenticate?raw-secret",200,None),("issuer_login",200,"unobserved")),(f("https://raw-secret.invalid/",400,"raw-secret"),None)]:
            self.assertEqual(browser.classify_response(item,mode="customer",site=CUSTOMER_ORIGIN,action="/consent",callback=CALLBACK),expected)
        for e,code in [(OSError(errno.EACCES,"raw-secret"),"EACCES"),(OSError(errno.ENOENT,"raw-secret"),"ENOENT"),(RuntimeError("raw-secret"),"not_os_error")]:self.assertEqual(child.errno_category(e),code)
        self.assertEqual(child.failure_record(RuntimeError("raw-secret"))["category"],"other")
    def test_root_exact_allowlist_and_local_readonly_counts(self):
        prefix=b"PRODUCT_TEST_PRECURSOR_DIAGNOSTIC "
        valid={"stage":"customer_otp_wait","category":"playwright_timeout","errno":"not_os_error","network":"unclassified","http":{"customer_login":[303,"INITIAL_NATIVE_LOGIN_REQUIRED"],"issuer_login":[200,"unobserved"]}}
        rows=(("customer","VERIFIED"),),(("customer","product-test-customer"),),("customer",),()
        for data,expect in ((valid,"customer_otp_wait"),({**valid,"stage":"raw-secret"},"unobserved"),({**valid,"http":{"raw-secret":[200,"raw-secret"]}},"unobserved"),({**valid,"raw":"raw-secret"},"unobserved")):
            out=io.StringIO()
            with patch.object(host,"local_counts",return_value=rows),contextlib.redirect_stdout(out):
                host.browser_failure_diagnostic(None,prefix+json.dumps(data).encode(),host.PHASES[0],Path("/unobserved"),{})
            result=json.loads(out.getvalue());self.assertEqual(result["stage"],expect);self.assertNotIn("raw-secret",out.getvalue());self.assertEqual(result["local_counts"],{"auth":1,"auth_verified":1,"sessions":1,"pending_form":1,"customer_precursor":0,"reviewer_precursor":0})
    def test_original_native_browser_exact_action_and_security_ast_unchanged(self):
        prior=subprocess.run(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show","1d1239b2f686736d1df922167a3ca802fad5da16:"+BROWSER],check=True,capture_output=True).stdout
        original=next(n for n in ast.parse(prior).body if isinstance(n,ast.FunctionDef) and n.name=="run_native_precursors")
        changed=next(n for n in ast.parse((ROOT/BROWSER).read_text()).body if isinstance(n,ast.FunctionDef) and n.name=="run_native_precursors")
        class Strip(ast.NodeTransformer):
            def visit_FunctionDef(self,n):
                if n.name in ("stage","observe"):return None
                if n.name=="run_native_precursors":
                    assert [x.arg for x in n.args.kwonlyargs[-2:]]==["diagnostic_stage","diagnostic_http"];del n.args.kwonlyargs[-2:];del n.args.kw_defaults[-2:]
                return self.generic_visit(n)
            def visit_Expr(self,n):
                if isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=="stage":return None
                if ast.unparse(n)=="page.on('response', observe)":return None
                return self.generic_visit(n)
        self.assertEqual(ast.dump(Strip().visit(changed),include_attributes=False),ast.dump(original,include_attributes=False))
if __name__=="__main__":unittest.main(verbosity=2)
