"""Local source-only tests: real SQLite linkage, substituted PG response.
No actual START, canonical PG row, role, provider or accepted strategy.
"""
import json,tempfile,time,unittest
from pathlib import Path
from types import SimpleNamespace
from hashlib import sha256
from unittest.mock import patch
from internal.auth.session import _digest
from internal.contracts.service import Context,Response
from internal.runtime.current115_product_test_canonical_customer import OneShotRequest
from internal.runtime.current115_product_test_native_identity import canonical
from internal.runtime.customer_strategy_request import _STATES
from tests.deploy import current115_product_test_continued_status_witness as w
from test_current115_product_test_canonical_customer_source import fixture

class Cases(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"marker.sqlite"
        self.v,_,self.binding,_,_=fixture()
        self.session="s"*43;self.d=_digest(self.session)
        self.ctx=Context(self.v["tenant"],self.v["actors"]["customer_subject"],True,True)
        self.marker=OneShotRequest(self.path)
        state,csrf=self.marker.open(self.session,self.v["request_key"],self.v["expires_at"])
        self.marker.claim(self.session,self.v["request_key"],state,csrf)
        self.marker.queued(self.session,self.v["request_key"])
        self.calls=[];self.contexts=[]
        self.authority=SimpleNamespace(verify_digest=lambda d:self.contexts.append(d) or self.ctx)
    def observe(self,response,authority=None,binding=None):
        # Deliberately no ask() method: any duplicate request is a test error.
        requester=SimpleNamespace(status=lambda d:self.calls.append(d) or response)
        return w.read_status(self.path,binding or self.binding,authority or self.authority,requester)
    def parse(self,raw,d=None,now=None):
        return w.parse_status(raw,binding=self.binding,expected_digest=self.d if d is None else d,
                              now=int(time.time()) if now is None else now)
    def test_working_from_exact_session_and_unchanged_marker(self):
        before=self.path.read_bytes()
        raw=self.observe(Response(200,{"state":"WORKING"}))
        self.assertEqual(self.parse(raw),"WORKING")
        self.assertEqual(self.calls,[self.d]);self.assertEqual(self.contexts,[self.d]*3)
        self.assertEqual(self.path.read_bytes(),before)
        for sensitive in (self.session,self.d.hex(),self.v["request_key"],self.v["tenant"],self.v["actors"]["customer_subject"]):
            self.assertNotIn(sensitive.encode(),raw)
    def test_all_real_statuses_remain_truthful_not_claimed_ready(self):
        for s in sorted(_STATES):
            with self.subTest(state=s):
                self.assertEqual(self.parse(self.observe(Response(200,{"state":s}))),s)
    def test_bad_result_and_session_refused_no_false_working(self):
        bad=(Response(503,{}),Response(401,{}),Response(200,{"state":"RUNNING"}),
             Response(200,{"state":"WORKING","draft":"not-authorized"}),Response(200,{"state":[]}),
             SimpleNamespace(status=200,body={"state":"WORKING"}))
        for r in bad:
            with self.assertRaises(Exception):self.observe(r)
        n=len(self.calls)
        for context in (None,Context(self.v["tenant"],"not-the-customer",True,True),
                        Context(self.v["tenant"],self.ctx.subject,False,True),
                        Context(self.v["tenant"],self.ctx.subject,True,False)):
            with self.assertRaises(Exception):
                self.observe(Response(200,{"state":"WORKING"}),SimpleNamespace(verify_digest=lambda _:context))
        self.assertEqual(len(self.calls),n)
    def test_revoke_while_status_read_and_wrong_marker(self):
        seen=iter((self.ctx,self.ctx,None))
        with self.assertRaises(Exception):
            self.observe(Response(200,{"state":"WORKING"}),SimpleNamespace(verify_digest=lambda _:next(seen)))
        self.assertEqual(self.calls,[self.d])
        import sqlite3
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE request_gate SET request_key_sha=?",("b"*64,));db.commit()
        with self.assertRaises(Exception):self.observe(Response(200,{"state":"WORKING"}))
        self.assertEqual(self.calls,[self.d])
    def test_private_parser_exact_binding_expiry_and_canonical_encoding(self):
        raw=self.observe(Response(200,{"state":"WORKING"}));v=json.loads(raw)
        for changed in (dict(v,binding_sha="0"*64),dict(v,native_request_sha="0"*64),
                        dict(v,session_commitment=sha256(b"foreign").hexdigest()),
                        dict(v,state="INVENTED"),dict(v,execution_authorized=True)):
            with self.assertRaises(Exception):self.parse(canonical(changed))
        with self.assertRaises(Exception):self.parse(raw,b"z"*32)
        with self.assertRaises(Exception):self.parse(raw,now=self.v["expires_at"])
        with self.assertRaises(Exception):self.parse(raw+raw)
        with self.assertRaises(Exception):self.parse(raw.replace(b'{',b'{"state":"READY",',1))
    def test_entrypoint_closed_original_gate_before_authority(self):
        with patch.object(w,"protected_binding") as protected:
            with self.assertRaises(Exception):w.witness(*(["0"*64]*7))
            protected.assert_not_called()

if __name__=="__main__":unittest.main(verbosity=2)
