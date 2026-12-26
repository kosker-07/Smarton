"""Actual transformed module definition/namespace preflight only.

No guarded fixture entry, claim, role activation, DB, network or authority
calls. Execute the exact module definitions and actual namespace dictionary
initializers; text-transform prefixes stop before any runtime statement.
"""
import ast,builtins,dis,inspect,types,unittest
from pathlib import Path
import customer_current115_native_metadata_review_e2e_ci as base
import current115_native_reviewer_e2e_host as host
ROOT=Path(__file__).resolve().parents[2]
def function(tree,name):
    return next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name)
def is_ns(node):
    return isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="ns" for t in node.targets)
def actual_outer_namespace():
    # Evaluate the real authored dict expression, not a duplicate fixture map.
    fn=function(ast.parse(Path(base.__file__).read_text()),"bridge")
    node=next(n for n in fn.body if is_ns(n))
    return eval(compile(ast.Expression(node.value),"<actual-outer-ns>","eval"),vars(base))
def definitions(source,ns):
    tree=ast.parse(source)
    # The immutable reviewed modules have only imports, declarations,
    # assignments and repo import-path setup at module scope. No invocation
    # of any business runtime function; any main guard is not entered.
    for n in tree.body:
        if isinstance(n,(ast.Import,ast.ImportFrom,ast.Assign,ast.AnnAssign,ast.FunctionDef,ast.ClassDef)):continue
        if isinstance(n,ast.Expr) and isinstance(n.value,ast.Constant):continue
        if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Attribute) and n.value.func.attr=="insert" and ast.unparse(n.value.func.value)=="sys.path":continue
        if isinstance(n,ast.If) and ast.unparse(n.test)=="__name__ == '__main__'":continue
        raise AssertionError(("unexpected module top-level",type(n).__name__,getattr(n,"lineno",0)))
    assert ns.get("__name__")!="__main__"
    exec(compile(tree,ns["__file__"],"exec"),ns)
    return tree
def build_text_and_namespace(tree,name,globals_,source_var,skip_first=False):
    fn=function(tree,name);body=[]
    for n in fn.body[int(skip_first):]:
        body.append(n)
        if is_ns(n):break
    assert body and is_ns(body[-1])
    # Only exact text transforms and namespace initializer until ns.
    # The first statement of generated helper is its actual runtime guard,
    # excluded; measured_claim begins with a docstring and text transforms.
    for n in body:
        assert isinstance(n,(ast.Assign,ast.AugAssign,ast.For,ast.Assert)) or isinstance(n,ast.Expr) and isinstance(n.value,ast.Constant),("unexpected prefix statement",type(n).__name__)
        for item in ast.walk(n):
            if isinstance(item,ast.Name) and isinstance(item.ctx,ast.Load):
                assert item.id not in ("panel","key","check","request_sha"),("runtime value in source prefix",item.id)
    prefix=ast.FunctionDef(name="_namespace_preflight_text_only",args=ast.arguments(posonlyargs=[],args=[],vararg=None,kwonlyargs=[],kw_defaults=[],kwarg=None,defaults=[]),body=body+[ast.Return(ast.Tuple([ast.Name(source_var,ast.Load()),ast.Name("ns",ast.Load())],ast.Load()))],decorator_list=[],type_params=[])
    exec(compile(ast.fix_missing_locations(ast.Module(body=[prefix],type_ignores=[])),"<actual-text-prefix>","exec"),globals_)
    return globals_.pop("_namespace_preflight_text_only")()
def nested_codes(c):
    yield c
    for x in c.co_consts:
        if isinstance(x,types.CodeType):yield from nested_codes(x)
def module_owned_functions(ns):
    seen=set()
    def consider(value):
        if inspect.isfunction(value):
            fn=inspect.unwrap(value)
            if fn.__globals__ is ns and id(fn) not in seen:
                seen.add(id(fn));yield fn
        elif inspect.isclass(value) and value.__module__==ns["__name__"]:
            for v in vars(value).values():
                if isinstance(v,(staticmethod,classmethod)):v=v.__func__
                if isinstance(v,property):
                    for f in (v.fget,v.fset,v.fdel):
                        if f is not None:yield from consider(f)
                else:yield from consider(v)
    for v in tuple(ns.values()):yield from consider(v)
def unresolved(ns,late=()):
    missing=set();count=0
    for fn in module_owned_functions(ns):
        count+=1
        for code in nested_codes(fn.__code__):
            for ins in dis.get_instructions(code):
                if ins.opname=="LOAD_GLOBAL" and ins.argval not in ns and not hasattr(builtins,ins.argval) and ins.argval not in late:
                    missing.add((fn.__qualname__,ins.argval))
    return count,sorted(missing)
def late_hooks(tree):
    # The real measured_claim explicitly supplies these after definitions;
    # prove assignments, do not fabricate/run values or services.
    fn=function(tree,"measured_claim")
    keys=set()
    for n in ast.walk(fn):
        if isinstance(n,ast.Assign):
            for target in n.targets:
                if isinstance(target,ast.Subscript) and isinstance(target.value,ast.Name) and target.value.id=="ns" and isinstance(target.slice,ast.Constant) and isinstance(target.slice.value,str):
                    keys.add(target.slice.value)
    return keys
class GeneratedNamespace(unittest.TestCase):
    def test_actual_layers_bind_exact_reviewed_callback_and_no_unresolved_globals(self):
        self.assertEqual(host.REVIEWED_E2E_PINS,())
        helper_ns=actual_outer_namespace()
        self.assertIs(helper_ns["capture_metadata_review"],base.capture_metadata_review)
        helper=base.launch_helper_source();helper_tree=definitions(helper,helper_ns)
        clone_source,clone_ns=build_text_and_namespace(helper_tree,"bridge",helper_ns,"code",skip_first=True)
        self.assertIs(clone_ns["capture_metadata_review"],base.capture_metadata_review)
        self.assertIs(clone_ns["prepare_operator_before_claim"],base.prepare_operator_before_claim)
        clone_tree=definitions(clone_source,clone_ns)
        self.assertIs(clone_ns["measured_claim"].__globals__["capture_metadata_review"],base.capture_metadata_review)
        measured_source,measured_ns=build_text_and_namespace(clone_tree,"measured_claim",clone_ns,"source")
        self.assertIs(measured_ns["capture_metadata_review"],base.capture_metadata_review)
        self.assertIs(measured_ns["prepare_operator_before_claim"],base.prepare_operator_before_claim)
        self.assertIn("capture_metadata_review(panel,key,envelope,a,request,attempt)",measured_source)
        measured_tree=definitions(measured_source,measured_ns)
        dynamic=late_hooks(clone_tree)
        self.assertTrue({"connect","ROLES","secrets_material","open_roles","prospective_profiles"}.issubset(dynamic))
        # No later hook is considered bound unless the exact outer clone
        # statically assigns it. No synthetic values/role invocation.
        counts=[]
        for ns,late in ((helper_ns,()),(clone_ns,()),(measured_ns,dynamic)):
            n,missing=unresolved(ns,late);counts.append(n)
            self.assertGreater(n,0)
            self.assertEqual(missing,[],(ns["__name__"],missing))
        print("ACTUAL_GENERATED_NAMESPACE_PREFLIGHT_CALLBACK_IDENTITY_AND_GLOBALS",counts,sorted(dynamic),flush=True)
    def test_previous_alias_would_be_rejected(self):
        helper_ns=actual_outer_namespace();helper_tree=definitions(base.launch_helper_source(),helper_ns)
        clone_source,clone_ns=build_text_and_namespace(helper_tree,"bridge",helper_ns,"code",skip_first=True)
        clone_ns["capture_launch_context"]=clone_ns.pop("capture_metadata_review")
        tree=definitions(clone_source,clone_ns)
        with self.assertRaises(NameError):
            build_text_and_namespace(tree,"measured_claim",clone_ns,"source")
if __name__=="__main__":unittest.main(verbosity=2)
