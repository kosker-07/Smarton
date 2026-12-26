"""Source-only narrow customer-only failure diagnostics, no actual DB/roles."""
import ast,contextlib,hashlib,io,json,errno,os,sqlite3,subprocess,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from internal.runtime.current115_product_test_native_identity import Hold
from current115_product_test_business_scratch import failure_category
from current115_product_test_business_scratch_supervisor import readonly_failure_counts,parse_browser_diagnostic,failure_diagnostic
from current115_product_test_canonical_customer_browser import response_category
ROOT=Path(__file__).resolve().parents[2]
BROWSER="tests/deploy/current115_product_test_canonical_customer_browser.py"
class Cases(unittest.TestCase):
    def test_fixed_category_and_actual_guard_errno(self):
        self.assertEqual(failure_category(Hold("raw-secret")),("guard_hold","not_os_error"))
        self.assertEqual(failure_category(OSError(errno.EACCES,"raw-secret")),("os_error","EACCES"))
        self.assertEqual(failure_category(subprocess.TimeoutExpired(["raw-secret"],1)),("timeout","not_os_error"))
    def test_readonly_failure_counts_and_unavailable_not_zero(self):
        keys={"request","queue_grant","limit","membership","tenant","run_job","attempt_grant","attempt","dispatch","usage","broker_binding","principal_policy","principal_start","password_roles","extra_worker_connect","temporary_policy_connect"}
        d={k:0 for k in keys};d["password_roles"]=19
        def query(db,q):
            self.assertNotIn("INSERT",q);self.assertNotIn("UPDATE ",q)
            if "json_build_object" in q:return json.dumps(d)
            if "to_regclass" in q:return "false"
            raise ValueError("raw-secret")
        with patch("current115_product_test_business_scratch_supervisor.read_only",side_effect=query),patch("current115_product_test_business_scratch_supervisor.business_catalog",return_value=("1234567890123456789","a"*64,"e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58")):
            v=readonly_failure_counts("fixed")
        self.assertEqual(v["counts"],d);self.assertTrue(all(x is None for x in v["session_tables"].values()));self.assertTrue(v["archive_marker"]["exact_plan"]);self.assertNotIn("raw-secret",json.dumps(v))
    def test_browser_exact_finite_categories_and_root_parser(self):
        res=SimpleNamespace(url="https://customer.product-test.smarton.invalid/request/strategy?raw-secret",status=503,headers={"x-smarton-product-test-state":"CANONICAL_REQUEST_UNKNOWN_HOLD","raw":"raw-secret"},request=SimpleNamespace(method="POST"))
        self.assertEqual(response_category(res),("request",503,"CANONICAL_REQUEST_UNKNOWN_HOLD"))
        base={"stage":"request_submit","category":"playwright_timeout","errno":"not_os_error","network":"unclassified","http":{"request":[503,"CANONICAL_REQUEST_UNKNOWN_HOLD"]}}
        def wire(v):return b"PRODUCT_TEST_CANONICAL_CUSTOMER_BROWSER_DIAGNOSTIC "+json.dumps(v).encode()
        self.assertEqual(parse_browser_diagnostic(wire(base)),base)
        with self.assertRaises(Exception):parse_browser_diagnostic(wire({**base,"http":{"raw-secret":[200,"raw-secret"]}}))
        with self.assertRaises(Exception):parse_browser_diagnostic(wire({**base,"raw":"raw-secret"}))
    def test_failure_reports_unavailable_original_without_claiming_cleanup_or_zero(self):
        s=SimpleNamespace(stage="archive_backup",browser_last_line=b"",work=Path("/missing"))
        out=io.StringIO()
        with contextlib.redirect_stdout(out):failure_diagnostic(s,{},Hold("raw-secret"))
        d=json.loads(out.getvalue());self.assertEqual(d["stage"],"archive_backup");self.assertIsNone(d["original_archive_unchanged"]);self.assertIsNone(d["local_marker"]);self.assertEqual(d["catalog"],{});self.assertNotIn("raw-secret",out.getvalue())
    def test_actual_local_marker_readonly_and_invalid_unavailable(self):
        # Exact fixture ownership is part of the diagnostic policy; CI runs this
        # local-only regression as root to create the same nobody-owned file.
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory() as d:
            state=Path(d);path=state/"request.sqlite"
            s=SimpleNamespace(stage="browser",browser_last_line=b"",work=state)
            def observe():
                out=io.StringIO()
                with contextlib.redirect_stdout(out):failure_diagnostic(s,{"state":state},Hold("raw-secret"))
                self.assertNotIn("raw-secret",out.getvalue())
                return json.loads(out.getvalue())["local_marker"]
            def put(values):
                if path.exists():path.unlink()
                with sqlite3.connect(path) as db:
                    db.execute("CREATE TABLE request_gate(phase TEXT)")
                    db.executemany("INSERT INTO request_gate VALUES(?)",[(x,) for x in values])
                os.chown(path,65534,65534);path.chmod(0o600)
            for phase in ("OPEN","CLAIMED","QUEUED"):
                put([phase]);before=hashlib.sha256(path.read_bytes()).digest()
                expected={"rows":1,"open":int(phase=="OPEN"),"claimed":int(phase=="CLAIMED"),"queued":int(phase=="QUEUED")}
                self.assertEqual(observe(),expected);self.assertEqual(hashlib.sha256(path.read_bytes()).digest(),before)
            put([]);self.assertEqual(observe(),{"rows":0,"open":0,"claimed":0,"queued":0})
            for values in (["INVALID"],[None],["OPEN","QUEUED"]):
                put(values);self.assertIsNone(observe())
            put(["OPEN"]);path.chmod(0o644);self.assertIsNone(observe())
            path.unlink();self.assertIsNone(observe());self.assertFalse(path.exists())
    def test_original_customer_browser_action_and_security_ast_unchanged(self):
        previous=subprocess.run(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show","06bc6192fe2bc2683a414adac9c742266310b80c:"+BROWSER],check=True,capture_output=True).stdout
        before=next(x for x in ast.parse(previous).body if isinstance(x,ast.FunctionDef) and x.name=="run_customer")
        after=next(x for x in ast.parse((ROOT/BROWSER).read_text()).body if isinstance(x,ast.FunctionDef) and x.name=="run_customer")
        class Strip(ast.NodeTransformer):
            def visit_FunctionDef(self,n):
                if n.name in ("stage","observe"):return None
                if n.name=="run_customer":
                    assert [x.arg for x in n.args.kwonlyargs[-2:]]==["diagnostic_stage","diagnostic_http"];del n.args.kwonlyargs[-2:];del n.args.kw_defaults[-2:]
                return self.generic_visit(n)
            def visit_Expr(self,n):
                if isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=="stage":return None
                if ast.unparse(n)=="page.on('response', observe)":return None
                return self.generic_visit(n)
        self.assertEqual(ast.dump(Strip().visit(after),include_attributes=False),ast.dump(before,include_attributes=False))
if __name__=="__main__":unittest.main(verbosity=2)
