"""Actual local linkage + exact can_submit Context contract, no PG authority."""
import ast,subprocess,tempfile,time,unittest
from pathlib import Path
from types import SimpleNamespace
from internal.contracts.service import Context
from internal.runtime.current115_product_test_canonical_customer import OneShotRequest
from internal.runtime.current115_product_test_native_identity import canonical
from tests.deploy import current115_product_test_continued_session_witness as w
from test_current115_product_test_canonical_customer_source import fixture
class Cases(unittest.TestCase):
    def test_same_queued_digest_and_current_full_context(self):
        v,_,binding,_,_=fixture();session="s"*43;seen=[]
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"marker.sqlite";m=OneShotRequest(path);state,csrf=m.open(session,v["request_key"],v["expires_at"]);m.claim(session,v["request_key"],state,csrf);m.queued(session,v["request_key"])
            expected=Context(v["tenant"],v["actors"]["customer_subject"],True,True)
            authority=SimpleNamespace(verify_digest=lambda x:seen.append(x) or expected)
            d,ctx=w.read_context(path,binding,authority);self.assertEqual(ctx,expected);self.assertEqual(seen,[d,d])
            raw=w.encode_witness(binding,d,ctx);self.assertNotIn(session.encode(),raw);self.assertEqual(w.parse_witness(raw,binding=binding,expected_digest=d,now=int(time.time())),(d,expected))
            for other in (Context(v["tenant"],v["actors"]["customer_subject"],True,False),Context(v["tenant"],"foreign",True,True),None):
                authority=SimpleNamespace(verify_digest=lambda _:other)
                with self.assertRaises(Exception):w.read_context(path,binding,authority)
            with self.assertRaises(Exception):w.parse_witness(raw,binding=binding,expected_digest=b"x"*32,now=int(time.time()))
            with self.assertRaises(Exception):w.parse_witness(raw,binding=binding,expected_digest=d,now=v["expires_at"])
            rec=__import__("json").loads(raw)
            with self.assertRaises(Exception):w.parse_witness(canonical(rec|{"can_submit":False}),binding=binding,expected_digest=d,now=int(time.time()))
    def test_finite_actual_context_refusal_and_original_calls_unchanged(self):
        v,_,binding,_,_=fixture();session="s"*43
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"marker.sqlite";m=OneShotRequest(path);state,csrf=m.open(session,v["request_key"],v["expires_at"]);m.claim(session,v["request_key"],state,csrf);m.queued(session,v["request_key"])
            authority=SimpleNamespace(verify_digest=lambda _:Context(v["tenant"],v["actors"]["customer_subject"],True,False))
            with self.assertRaises(Exception) as caught:w.read_context(path,binding,authority)
            raw=w.witness_failure(caught.exception);diagnostic=w.parse_witness_diagnostic(raw)
            self.assertEqual(diagnostic,{"stage":"context_exact","category":"guard_hold","context":{"type_context":True,"tenant_match":True,"subject_match":True,"mfa_true":True,"can_submit_true":False,"before_expiry":True}})
            self.assertNotIn(session.encode(),raw);self.assertNotIn(v["tenant"].encode(),raw);self.assertNotIn(v["actors"]["customer_subject"].encode(),raw)
            self.assertIsNone(w.parse_witness_diagnostic(raw.replace(b"context_exact",b"raw-secret")));self.assertIsNone(w.parse_witness_diagnostic(raw+raw))
        root=Path(__file__).resolve().parents[2];path="tests/deploy/current115_product_test_continued_session_witness.py"
        old=subprocess.run(["git","-c","safe.directory="+str(root),"-C",str(root),"show","c1f5f865933153a7de9f0c0cb7adfdb0b210f2fc:"+path],capture_output=True,check=True).stdout
        def read(tree):return next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=="read_context")
        class Strip(ast.NodeTransformer):
            def visit_Global(self,n):
                return None if n.names==["_context"] else n
            def visit_Assign(self,n):
                return None if ast.unparse(n)=="_context = None" else self.generic_visit(n)
            def visit_Expr(self,n):
                if isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id in ("_trace","_observe_context"):return None
                return self.generic_visit(n)
        self.assertEqual(ast.dump(read(ast.parse(old)),include_attributes=False),ast.dump(Strip().visit(read(ast.parse((root/path).read_text()))),include_attributes=False))
if __name__=="__main__":unittest.main(verbosity=2)
