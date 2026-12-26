"""Fixed diagnostic categories; source-only no actual browser or issuer."""
import ast,contextlib,io,json,os,subprocess,sys,unittest,errno,hmac,struct
from uuid import uuid4
from internal.runtime.current115_product_test_native_identity import SyntheticUser,compile_realm
import current115_native_metadata_reviewer_browser as accepted_browser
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
        valid={"stage":"customer_otp_wait","category":"playwright_timeout","errno":"not_os_error","network":"unclassified","http":{"customer_login":[303,"INITIAL_NATIVE_LOGIN_REQUIRED"],"issuer_login":[200,"unobserved"]},"native_page":"issuer_otp_rejected"}
        rows=(("customer","VERIFIED"),),(("customer","product-test-customer"),),("customer",),()
        for data,expect in ((valid,"customer_otp_wait"),({**valid,"stage":"raw-secret"},"unobserved"),({**valid,"http":{"raw-secret":[200,"raw-secret"]}},"unobserved"),({**valid,"raw":"raw-secret"},"unobserved")):
            out=io.StringIO()
            with patch.object(host,"local_counts",return_value=rows),contextlib.redirect_stdout(out):
                host.browser_failure_diagnostic(None,prefix+json.dumps(data).encode(),host.PHASES[0],Path("/unobserved"),{})
            result=json.loads(out.getvalue());self.assertEqual(result["stage"],expect);self.assertNotIn("raw-secret",out.getvalue());self.assertEqual(result["local_counts"],{"auth":1,"auth_verified":1,"auth_open":0,"auth_claimed":0,"sessions":1,"pending_form":1,"customer_precursor":0,"reviewer_precursor":0})
    def test_exact_previously_accepted_imported_otp_ascii_contract(self):
        original=(ROOT/"deploy/smarton/customer-metadata-reviewer-fixture-idp/smarton-metadata-reviewers-fixture-realm.json")
        new=(ROOT/"deploy/smarton/customer-current115-product-test-native-idp/smarton-product-review-test-realm.json")
        old=json.loads(original.read_text());realm=json.loads(new.read_text())
        keys=("otpPolicyType","otpPolicyAlgorithm","otpPolicyDigits","otpPolicyPeriod","otpPolicyLookAheadWindow","otpPolicyCodeReusable")
        self.assertEqual(tuple(old[k] for k in keys),tuple(realm[k] for k in keys))
        material=SyntheticUser(str(uuid4()),"product-test-customer-"+"a"*12,"b"*43+"-Az1!","0123456789abcdef0123456789abcdef01234567")
        other=SyntheticUser(str(uuid4()),"product-test-reviewer-"+"c"*12,"d"*43+"-Az1!","abcdef0123456789abcdef0123456789abcdef01")
        raw=compile_realm(customer=material,reviewer=other,customer_secret="e"*43,reviewer_secret="f"*43)
        users=json.loads(raw)["users"]
        credential=next(v for v in users[0]["credentials"] if v["type"]=="otp")
        self.assertEqual(json.loads(credential["credentialData"]),{"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"})
        stored=json.loads(credential["secretData"])["value"];self.assertEqual(stored,material.otp)
        distinct=0
        for counter in (1,2,12345,9876543):
            self.assertEqual(browser.otp(stored,counter),accepted_browser.otp(stored,counter))
            wrong=hmac.digest(bytes.fromhex(stored),struct.pack(">Q",counter),"sha1");off=wrong[-1]&15
            legacy="%06d"%((int.from_bytes(wrong[off:off+4],"big")&0x7fffffff)%1000000)
            distinct+=legacy!=browser.otp(stored,counter)
        self.assertEqual(distinct,4)
        print("DETERMINISTIC_IMPORTED_ASCII_OTP_MATCH_PREVIOUS_NATIVE_CONTRACT_4_COUNTERS",flush=True)
    def test_page_category_and_readonly_identity_query_are_fixed(self):
        class Page:
            url=ISSUER+"/login-actions/authenticate?raw-secret"
            def locator(self,s):return SimpleNamespace(count=lambda:1 if s=="input[name=otp]" else 0)
            def get_by_text(self,s,exact):return SimpleNamespace(count=lambda:1 if s=="Invalid authenticator code." and exact else 0)
        self.assertEqual(browser.native_login_page_category(Page(),site=CUSTOMER_ORIGIN,callback=CALLBACK,action="/consent"),"issuer_otp_rejected")
        outputs=[{"otp_count":2,"totp6_hmacsha1_period30":2,"ascii_hex_shape":2,"stored_value_matches_import":2},{"enabled":False},{"total":0,"login_success":0,"login_error":0,"code_to_token_success":0,"code_to_token_error":0,"invalid_credential":0,"invalid_otp":0,"invalid_code":0,"required_action":0,"other_error":0}]
        with patch.object(host.subprocess,"run",side_effect=[subprocess.CompletedProcess([],0,json.dumps(x).encode(),b"raw-secret") for x in outputs]) as call:
            out=host.identity_db_login_diagnostic("smarton-product-native-abcdef012345-db",("1"*64,"2"*64))
        self.assertEqual(out,{"credential_metadata":outputs[0],"events_enabled":False,"event_counts":outputs[2],"read_only":True})
        self.assertEqual(call.call_count,3)
        for arg in call.call_args_list:
            sql=arg.args[0][-1];self.assertTrue(sql.startswith("BEGIN READ ONLY; SET LOCAL statement_timeout='1000ms'; SELECT") and sql.endswith("; ROLLBACK"))
            self.assertNotIn("INSERT",sql);self.assertNotIn("UPDATE ",sql)
        self.assertNotIn("raw-secret",json.dumps(out))
    def test_original_native_browser_exact_action_and_security_ast_unchanged(self):
        prior=subprocess.run(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show","1d1239b2f686736d1df922167a3ca802fad5da16:"+BROWSER],check=True,capture_output=True).stdout
        original=next(n for n in ast.parse(prior).body if isinstance(n,ast.FunctionDef) and n.name=="run_native_precursors")
        changed=next(n for n in ast.parse((ROOT/BROWSER).read_text()).body if isinstance(n,ast.FunctionDef) and n.name=="run_native_precursors")
        class Strip(ast.NodeTransformer):
            def visit_FunctionDef(self,n):
                if n.name in ("stage","observe"):return None
                if n.name=="run_native_precursors":
                    assert [x.arg for x in n.args.kwonlyargs[-3:]]==["diagnostic_stage","diagnostic_http","diagnostic_page"];del n.args.kwonlyargs[-3:];del n.args.kw_defaults[-3:]
                return self.generic_visit(n)
            def visit_Try(self,n):
                if len(n.handlers)==1 and ast.unparse(n.handlers[0].body[0]).startswith("try:") and "diagnostic_page" in ast.unparse(n.handlers[0]):n.handlers=[]
                return self.generic_visit(n)
            def visit_Expr(self,n):
                if isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=="stage":return None
                if ast.unparse(n)=="page.on('response', observe)":return None
                return self.generic_visit(n)
        self.assertEqual(ast.dump(Strip().visit(changed),include_attributes=False),ast.dump(original,include_attributes=False))
if __name__=="__main__":unittest.main(verbosity=2)
