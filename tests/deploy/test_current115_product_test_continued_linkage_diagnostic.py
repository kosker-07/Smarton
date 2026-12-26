"""Exact continued linkage predicate diagnostics, pure local SQLite only."""
import ast,sqlite3,tempfile,time,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from internal.contracts.service import Context
from internal.runtime.current115_product_test_canonical_customer import OneShotRequest
from tests.deploy import current115_product_test_continued_session_witness as w
from tests.deploy import current115_product_test_continued_diagnostic as shared
from test_current115_product_test_canonical_customer_source import fixture
ROOT=Path(__file__).resolve().parents[2]
class Cases(unittest.TestCase):
    def test_exact_original_linkage_predicates_and_calls_normalized(self):
        a=(ROOT/"tests/deploy/current115_product_test_canonical_session_witness.py").read_text()
        b=(ROOT/"tests/deploy/current115_product_test_continued_session_witness.py").read_text()
        def get(src):return next(n for n in ast.parse(src).body if isinstance(n,ast.FunctionDef) and n.name=="read_current_request_session")
        class Strip(ast.NodeTransformer):
            def visit_Expr(self,n):
                if isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=="_trace":return None
                return self.generic_visit(n)
        new=Strip().visit(get(b));old=get(a)
        def is_need(n):return isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=="need"
        # The former compound row need is now a sequence of strict needs in
        # exactly the same short-circuit order. Normalize only that sequence.
        i=next(i for i,n in enumerate(new.body) if is_need(n) and ast.unparse(n)=="need(row is not None)")
        j=i
        while j<len(new.body) and is_need(new.body[j]):j+=1
        self.assertEqual(j-i,5)
        args=[]
        for n in new.body[i:j]:
            x=n.value.args[0]
            args.extend(x.values if isinstance(x,ast.BoolOp) and isinstance(x.op,ast.And) else [x])
        new.body[i:j]=[ast.Expr(value=ast.Call(func=ast.Name(id="need",ctx=ast.Load()),args=[ast.BoolOp(op=ast.And(),values=args)],keywords=[]))]
        self.assertEqual(ast.dump(old,include_attributes=False),ast.dump(new,include_attributes=False))
        for stage in w.WITNESS_STAGES:
            if stage.startswith("linkage_"):self.assertIn("customer_witness_"+stage,shared.STAGES)
    def test_finite_actual_local_and_resolver_categories_no_raw(self):
        v,_,binding,_,_=fixture();session="s"*43;now=int(time.time());expected=Context(v["tenant"],v["actors"]["customer_subject"],True,True)
        authority=SimpleNamespace(verify_digest=lambda _:expected)
        def reject(path,stage,auth=authority,clock=None):
            if clock is None:
                with self.assertRaises(Exception) as err:w.read_context(path,binding,auth)
            else:
                with patch.object(w.time,"time",return_value=clock):
                    with self.assertRaises(Exception) as err:w.read_context(path,binding,auth)
            raw=w.witness_failure(err.exception);d=w.parse_witness_diagnostic(raw);self.assertEqual(d["stage"],stage)
            self.assertNotIn(session.encode(),raw);self.assertNotIn(v["tenant"].encode(),raw);self.assertNotIn(v["actors"]["customer_subject"].encode(),raw)
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"marker.sqlite";m=OneShotRequest(path);state,csrf=m.open(session,v["request_key"],now+30)
            reject(path,"linkage_phase")
            m.claim(session,v["request_key"],state,csrf);m.queued(session,v["request_key"])
            seen=[];self.assertEqual(w.read_context(path,binding,SimpleNamespace(verify_digest=lambda d:seen.append(d) or expected))[1],expected);self.assertEqual(len(seen),2)
            reject(path,"linkage_binding_expiry",clock=v["expires_at"]);reject(path,"linkage_row_expiry",clock=now+31)
            reject(path,"linkage_context",auth=SimpleNamespace(verify_digest=lambda _:None))
            def resolver(_):raise ValueError("private resolver sentinel")
            reject(path,"linkage_resolver",auth=SimpleNamespace(verify_digest=resolver))
            path.chmod(0o644);reject(path,"linkage_file");path.chmod(0o600)
            with sqlite3.connect(path) as c:c.execute("CREATE TABLE unexpected(x TEXT)")
            reject(path,"linkage_schema")
            with sqlite3.connect(path) as c:c.execute("DROP TABLE unexpected");c.execute("UPDATE request_gate SET request_key_sha=? WHERE singleton=1",("a"*64,))
            reject(path,"linkage_request_hash")
            with sqlite3.connect(path) as c:c.execute("UPDATE request_gate SET session_sha='invalid' WHERE singleton=1")
            reject(path,"linkage_session_shape")
if __name__=="__main__":unittest.main(verbosity=2)
