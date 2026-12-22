from datetime import date
from hashlib import sha256
import unittest
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request,Decision,StorageError
from internal.contracts.service import Context

class BudgetAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.calls=[]
        def fail():self.calls.append("called");raise ValueError("private-text")
        self.authority=BudgetAuthority(fail,fail,fail,expected_database="fixture")
        self.ctx=Context("tenant","subject",True,True)
        self.r=Request("id","operating",date(2026,12,1),"USD",3)
    def test_unverified_receipt_never_opens_connection(self):
        self.assertEqual(self.authority.record_verified_receipt(self.ctx,self.r,sha256(b"receipt").digest(),3,verified=False),
                         Decision("receipt_required"))
        self.assertEqual(self.calls,[])
    def test_malformed_request_including_float_never_opens_connection(self):
        for amount in (-1,0,True,1.0,2**63):
            self.assertEqual(self.authority.reserve(self.ctx,Request("id","operating",self.r.period,"USD",amount),enabled=True),Decision("invalid"))
        self.assertEqual(self.authority.reserve(self.ctx,Request("bad secret","operating",self.r.period,"USD",3),enabled=True),Decision("invalid"))
        self.assertEqual(self.calls,[])
    def test_unverified_context(self):
        self.assertEqual(self.authority.reserve(Context("tenant","subject",False,False),self.r,enabled=True),Decision("invalid"))
        self.assertEqual(self.calls,[])
    def test_no_unconfirmed_result_or_private_error(self):
        with self.assertRaisesRegex(StorageError,"^transaction unconfirmed$"):
            self.authority.reserve(self.ctx,self.r,enabled=True)
        self.assertEqual(self.calls,["called"])
    def test_receipt_digest_and_actual_validate(self):
        for d,a in ((b"secret",0),(b"0"*32,-1),(b"0"*32,False),(b"0"*32,2**63)):
            self.assertEqual(self.authority.record_verified_receipt(self.ctx,self.r,d,a,verified=True),Decision("invalid"))
        self.assertEqual(self.calls,[])
