"""Actual local linkage + exact can_submit Context contract, no PG authority."""
import tempfile,time,unittest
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
if __name__=="__main__":unittest.main(verbosity=2)
