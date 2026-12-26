"""Fixed startup classifications and exact prior authority/guard AST."""
import ast,errno,json,os,subprocess,sys,unittest
from pathlib import Path
from internal.runtime import current115_product_test_canonical_customer as app
from internal.runtime import current115_product_test_business_roles as roles
from internal.runtime.current115_product_test_native_identity import Hold
from current115_product_test_business_scratch_supervisor import parse_customer_app_hold
ROOT=Path(__file__).resolve().parents[2]
OLD="760be9618a30fbdfd89377dd32d36846d7d70c13"
APP="internal/runtime/current115_product_test_canonical_customer.py"
ROLES="internal/runtime/current115_product_test_business_roles.py"
ENTRY="deploy/smarton/customer-current115-product-canonical-test/entry.py"
class Strip(ast.NodeTransformer):
    def visit_Expr(self,n):
        if isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id in ("_trace_start","_trace_role_start"):return None
        return self.generic_visit(n)
def selected(tree,name,cls=None):
    if cls:tree=next(x for x in tree.body if isinstance(x,ast.ClassDef) and x.name==cls)
    return next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name==name)
class Cases(unittest.TestCase):
    def test_startup_guard_and_constructor_ast(self):
        for path,fn,cls in ((APP,"load_protected_customer",None),(APP,"serve_private",None),(APP,"__init__","CanonicalCustomerRequestApp"),(APP,"handle","CanonicalCustomerRequestApp"),(ROLES,"role_factories",None)):
            raw=subprocess.run(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show",OLD+":"+path],check=True,capture_output=True).stdout
            before=selected(ast.parse(raw),fn,cls);after=selected(ast.parse((ROOT/path).read_text()),fn,cls)
            self.assertEqual(ast.dump(Strip().visit(after),include_attributes=False),ast.dump(before,include_attributes=False),fn)
    def test_actual_default_gate_refusal_no_runtime(self):
        app._trace_start("entry_arity")
        with self.assertRaises(Hold) as error:app.load_protected_customer(**{k:"a"*64 for k in ("native_sha","binding_sha","identity_sha","native_policy_sha","reviewer_policy_sha","scratch_sha","material_sha")})
        self.assertEqual(app.startup_failure(error.exception),("application_gate","guard_hold","not_os_error"))
    def test_role_guard_and_listener_error_categories(self):
        app._trace_start("role_factories")
        with self.assertRaises(Hold) as error:roles.role_factories(None,expected_material_sha="a"*64)
        self.assertEqual(app.startup_failure(error.exception),("role_guard","guard_hold","not_os_error"))
        app._trace_start("listener_bind")
        v=app.startup_hold_line(OSError(errno.EADDRNOTAVAIL,"raw-secret"));self.assertNotIn("raw-secret",v)
        self.assertEqual(parse_customer_app_hold(v.encode()),{"stage":"listener_bind","category":"os_error","errno":"EADDRNOTAVAIL"})
    def test_entry_actual_invalid_arity(self):
        q=subprocess.run([sys.executable,str(ROOT/ENTRY)],capture_output=True,timeout=5,env={**os.environ,"PYTHONPATH":str(ROOT)})
        self.assertEqual(q.returncode,78);self.assertEqual(q.stdout,b"")
        self.assertEqual(parse_customer_app_hold(q.stderr),{"stage":"entry_arity","category":"value_error","errno":"not_os_error"})
    def test_parser_unavailable_and_malformed_never_exposes_raw(self):
        app._trace_start("rpc_readiness")
        valid=app.startup_hold_line(Hold("raw-secret")).encode()
        self.assertNotIn(b"raw-secret",valid);self.assertEqual(parse_customer_app_hold(valid)["stage"],"rpc_readiness")
        self.assertIsNone(parse_customer_app_hold(valid+b"\n"+valid));self.assertIsNone(parse_customer_app_hold(valid.replace(b"rpc_readiness",b"raw-secret")));self.assertIsNone(parse_customer_app_hold(valid.replace(b'"errno":',b'"raw":')))
        self.assertIsNone(parse_customer_app_hold(b"unrelated raw-secret"))
if __name__=="__main__":unittest.main(verbosity=2)
