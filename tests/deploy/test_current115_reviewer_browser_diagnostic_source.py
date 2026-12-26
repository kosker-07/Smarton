"""Fixed browser diagnostics and exact no-claim generated prefix source only."""
import ast,contextlib,io,json,os,subprocess,sys,tempfile,unittest,time
from pathlib import Path
import current115_native_reviewer_e2e_host as host
import current115_native_reviewer_browser_child as child
import current115_native_metadata_reviewer_browser as browser
import current115_native_reviewer_browser_preparation_ci as probe
import customer_current115_native_metadata_review_e2e_ci as base
ROOT=Path(__file__).resolve().parents[2]
BROWSER="tests/deploy/current115_native_metadata_reviewer_browser.py"
class StripDiagnostics(ast.NodeTransformer):
    def visit_FunctionDef(self,node):
        if node.name=="stage":return None
        if node.name=="run_browser":
            assert [x.arg for x in node.args.kwonlyargs[-2:]]==["diagnostic_stage","diagnostic_response"]
            del node.args.kwonlyargs[-2:];del node.args.kw_defaults[-2:]
        if node.name=="login":
            assert node.args.args[-1].arg=="prefix";node.args.args.pop()
        return self.generic_visit(node)
    def visit_If(self,node):
        if ast.unparse(node.test)=="diagnostic_response is not None":
            assert len(node.body)==1 and ast.unparse(node.body[0])=="diagnostic_response(*action_response_category(response))"
            return None
        return self.generic_visit(node)
    def visit_Expr(self,node):
        if isinstance(node.value,ast.Call) and isinstance(node.value.func,ast.Name) and node.value.func.id=="stage":return None
        if isinstance(node.value,ast.Call) and isinstance(node.value.func,ast.Name) and node.value.func.id=="preauth_ui_health":
            assert [a.id for a in node.value.args]==["page","blocked"] and not node.value.keywords
            return None
        return self.generic_visit(node)
    def visit_Call(self,node):
        if isinstance(node.func,ast.Name) and node.func.id=="login":
            assert len(node.args)==3 and isinstance(node.args[2],ast.Constant) and node.args[2].value in ("initial","stepup")
            node.args.pop()
        return self.generic_visit(node)
class BrowserDiagnostic(unittest.TestCase):
    def test_original_native_action_and_stepup_ast_unchanged(self):
        prior=subprocess.run(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show","f75cd2f31ab49ea84369a3aa4bcd334f45e3cc50:"+BROWSER],check=True,capture_output=True).stdout
        old=next(n for n in ast.parse(prior).body if isinstance(n,ast.FunctionDef) and n.name=="run_browser")
        current=next(n for n in ast.parse((ROOT/BROWSER).read_text()).body if isinstance(n,ast.FunctionDef) and n.name=="run_browser")
        self.assertLess(ast.unparse(current).index("preauth_ui_health(page, blocked)"),ast.unparse(current).index("stage(\'initial_ui_navigation\')"))
        self.assertEqual(ast.dump(StripDiagnostics().visit(current),include_attributes=False),ast.dump(old,include_attributes=False))
        self.assertEqual(browser.PROFILE_PINS,());self.assertEqual(child.REVIEWED_IPC_PINS,());self.assertEqual(host.REVIEWED_E2E_PINS,())
    def test_fixed_child_failure_categories(self):
        self.assertEqual(child.failure_category(child.Hold("raw-secret")),"guard_hold")
        self.assertEqual(child.failure_category(browser.Hold("raw-secret")),"guard_hold")
        self.assertEqual(child.failure_category(TimeoutError("raw-secret")),"timeout")
        self.assertEqual(child.failure_category(ValueError("raw-secret")),"value_error")
        self.assertEqual(child.failure_category(OSError("raw-secret")),"os_error")
        self.assertEqual(child.failure_category(RuntimeError("raw-secret")),"other")
        from playwright.sync_api import TimeoutError as PlaywrightTimeout
        self.assertEqual(child.failure_category(PlaywrightTimeout("raw-secret")),"playwright_timeout")
    def test_actual_harmless_child_exit_report_only_fixed_values(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"absent"
            for message,want in [
                ({"reviewer_browser_child_diagnostic":True,"stage":"initial_otp_submit","category":"playwright_timeout","errno_category":"not_os_error","network_category":"ERR_TIMED_OUT","action_http_status":None,"action_state":"unobserved"},("initial_otp_submit","playwright_timeout","ERR_TIMED_OUT")),
                ({"reviewer_browser_child_diagnostic":True,"stage":"raw-secret-url","category":"raw-secret","errno_category":"other","network_category":"raw-secret","action_http_status":None,"action_state":"unobserved"},("unobserved","unobserved","unobserved")),
                ({"reviewer_browser_child_diagnostic":True,"stage":"initial_otp_submit","category":"guard_hold","errno_category":"not_os_error","network_category":"not_playwright","action_http_status":None,"action_state":"unobserved","raw":"raw-secret"},("unobserved","unobserved","unobserved"))]:
                proc=subprocess.Popen([sys.executable,"-c","import json,sys;print('raw-secret');print(sys.argv[1]);print('raw-secret-stderr',file=sys.stderr);raise SystemExit(78)",json.dumps(message)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                try:
                    proc.wait(timeout=5)
                    out=io.StringIO()
                    with contextlib.redirect_stdout(out):host.browser_phase_diagnostic(proc,p,"INITIAL_AUTHENTICATED",os.geteuid(),os.getegid(),time.time()+10)
                    result=json.loads(out.getvalue())
                    self.assertNotIn("raw-secret",out.getvalue())
                    self.assertEqual((result["child_stage"],result["child_category"],result["network_category"]),want)
                    self.assertEqual(result["child_exit"],78)
                    self.assertFalse(result["event_present"]);self.assertFalse(result["event_verified"])
                finally:
                    proc.stdout.close();proc.stderr.close()
    def test_fixed_playwright_network_error_names_only(self):
        from playwright.sync_api import Error
        for raw,expected in [
          ("Page.goto net::ERR_CERT_AUTHORITY_INVALID at https://raw-secret.example/path","ERR_CERT_AUTHORITY_INVALID"),
          ("Page.goto net::ERR_CONNECTION_REFUSED with raw-secret","ERR_CONNECTION_REFUSED"),
          ("Page.goto net::ERR_PROXY_CONNECTION_FAILED raw-secret","ERR_PROXY_CONNECTION_FAILED"),
          ("Page.goto net::ERR_UNKNOWN_RAW_SECRET","other"),
          ("net::ERR_CERT_AUTHORITY_INVALID net::ERR_CONNECTION_REFUSED raw-secret","ambiguous"),
          ("raw-secret only","unclassified")]:
            self.assertEqual(child.failure_network_category(Error(raw)),expected)
        self.assertEqual(child.failure_network_category(RuntimeError("net::ERR_CONNECTION_REFUSED raw-secret")),"not_playwright")
    def test_private_ui_health_only_fixed_numeric_state(self):
        from unittest.mock import patch
        item={"State":{"Status":"running","ExitCode":0,"OOMKilled":False},"env":"raw-secret"}
        out=io.StringIO()
        with patch.object(host,"inspect_resource",return_value=item),patch.object(host.subprocess,"run",return_value=subprocess.CompletedProcess([],0,b"404",b"raw-secret")) as call,contextlib.redirect_stdout(out):
            host.private_ui_health_diagnostic("fixture-app","10.231.2.11","/private/ui-ca.pem")
        result=json.loads(out.getvalue())
        self.assertEqual(result["container_state"],"running");self.assertEqual(result["http_status"],404);self.assertTrue(result["expected_root_404"])
        self.assertNotIn("raw-secret",out.getvalue())
        args=call.call_args.args[0];self.assertIn("--cacert",args);self.assertIn("--noproxy",args);self.assertNotIn("--insecure",args)
        self.assertEqual(args[-1],"https://metadata-reviewer.smarton.invalid/")
    def test_fixed_post_response_categories_and_exact_app_contract(self):
        from types import SimpleNamespace
        for status,value,want in [(303,"STEP_UP_REQUIRED",(303,"STEP_UP_REQUIRED")),(200,"NO_APPROVAL_OR_HOLD",(200,"NO_APPROVAL_OR_HOLD")),(403,"HOLD",(403,"HOLD")),(200,"raw-secret",(200,"other")),(200,None,(200,"missing")),("raw",None,(None,"missing"))]:
            headers={"raw-secret":"raw-secret"}
            if value is not None:headers["x-smarton-review-state"]=value
            self.assertEqual(browser.action_response_category(SimpleNamespace(status=status,headers=headers)),want)
        ui=(ROOT/"internal/runtime/current115_metadata_review_ui.py").read_text()
        http=(ROOT/"internal/runtime/current115_metadata_reviewer_fixture_http.py").read_text()
        self.assertIn('return UIResponse(200,"STEP_UP_REQUIRED"',ui)
        self.assertIn('return UIResponse(200,"NO_APPROVAL_OR_HOLD"',ui)
        self.assertIn('if rr.state!="STEP_UP_REQUIRED":return Reply(rr.status,rr.state,rr.html or "")',http)
        self.assertIn('return Reply(303,"STEP_UP_REQUIRED",location=reviewer_authorization_url',http)
        self.assertIn('("X-SMARTON-REVIEW-STATE",reply.state)',http)
    def test_root_failure_counts_readonly_and_redacted(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        calls=[]
        class Result:
            def __init__(self,value):self.value=value
            def fetchone(self):return self.value
        class Conn:
            def execute(self,q):
                calls.append(q)
                if q.startswith("SELECT current_database"):return Result(("smarton","smarton_admin","smarton_admin",True))
                if q.startswith("SELECT (SELECT count(*)"):return Result((1,1,1,0,0,0,0,0,0,1,0,1,False))
                return Result(None)
            def rollback(self):calls.append("rollback")
        @contextmanager
        def connect(db):
            self.assertEqual(db,"smarton");yield Conn()
        panel=SimpleNamespace(admin_connect=connect)
        out=io.StringIO()
        with contextlib.redirect_stdout(out):host.review_failure_durable_counts(panel)
        value=json.loads(out.getvalue())
        self.assertTrue(value["read_only"]);self.assertFalse(value["diagnostic_retried_action"])
        self.assertEqual(value["counts"]["pending_state"],1);self.assertEqual(value["counts"]["action_receipt"],0)
        self.assertEqual(value["counts"]["review_decision"],0);self.assertFalse(value["counts"]["epoch_is_called"])
        self.assertEqual(calls[0],"SET TRANSACTION READ ONLY");self.assertEqual(calls[-1],"rollback")
        self.assertNotIn("record_owner_decision","\n".join(calls));self.assertNotIn("consume_action","\n".join(calls))
    def test_generated_preparation_only_stops_before_claim_and_scope(self):
        src=probe.helper_source();tree=ast.parse(src);compile(tree,"<browser-preparation-helper>","exec")
        bridge=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="bridge")
        body=[]
        for n in bridge.body[1:]:
            if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="ns" for t in n.targets):break
            body.append(n)
        fn=ast.FunctionDef(name="generate",args=ast.arguments(posonlyargs=[],args=[],vararg=None,kwonlyargs=[],kw_defaults=[],kwarg=None,defaults=[]),body=body+[ast.Return(ast.Name("code",ast.Load()))],decorator_list=[],type_params=[])
        ns={"exact":base.exact,"swap":base.swap,"CLAIM":base.CLAIM,"CLAIM_BLOB":base.CLAIM_BLOB}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[])),"<pure-text>","exec"),ns)
        code=ns["generate"]();compile(code,"<browser-preparation-generated>","exec")
        anchor=code.index("        run_start(panel,key,check)");block=code[anchor:code.index("    finally:\n        actions=[]",anchor)]
        self.assertIn("run_browser_probe(panel,key,request_sha,work,check)",block)
        for forbidden in ("job=measured_claim(","registered_scope(","prepare_operator_before_claim","metadata_e2e_one_decision"):
            self.assertNotIn(forbidden,block)
        self.assertIn("panel.retire()",block);self.assertIn("browser_preparation_clone_cleanup_verified",code)
if __name__=="__main__":unittest.main(verbosity=2)
