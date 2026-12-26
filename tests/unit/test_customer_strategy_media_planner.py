import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from internal.runtime.customer_strategy_media_planner import CustomerStrategyMediaPlanner,_RPC

ROLE="customer_strategy_specialist_planner";KEY="a"*48
class Rows:
    def __init__(self,value):self.value=value
    def fetchone(self):return self.value
    def fetchall(self):return self.value
class DB:
    autocommit=False
    info=SimpleNamespace(transaction_status=SimpleNamespace(name="IDLE"))
    def __init__(self,*,ident=None,bad_pin=False,acl=True,result="PLANNED"):
        self.ident=ident or ("db",ROLE,ROLE,True,True,True,True)
        self.bad_pin=bad_pin;self.acl=acl;self.result=result;self.calls=[];self.closed=False
    def transaction(self):return nullcontext()
    def close(self):self.closed=True
    def execute(self,sql,args=()):
        if "current_database()" in sql:return Rows(self.ident)
        if "pg_get_userbyid(p.proowner)" in sql:return Rows((not self.bad_pin,))
        if "has_any_column_privilege" in sql:return Rows((self.acl,self.acl,self.acl))
        if sql.startswith("SELECT snapshot_v1.plan_customer_strategy_media"):
            self.calls.append(args);return Rows([(self.result,)])
        if sql.startswith("SET LOCAL"):return Rows(None)
        raise AssertionError("unexpected DB action")
class MediaPlannerTest(unittest.TestCase):
    def planner(self,d,enabled=True):
        return CustomerStrategyMediaPlanner(lambda:d,expected_database="db",subject="subject",enabled=enabled)
    def test_exact_four_rpc_only(self):
        self.assertEqual(set(_RPC),{"snapshot_v1.plan_customer_strategy_specialists(text,text)","snapshot_v1.plan_customer_strategy_media(text,text)","snapshot_v1.media_job_current(text,text,text,text)","snapshot_v1.plan_specialist_copy_child(text,text)"})
    def test_default_off_no_connect(self):
        p=CustomerStrategyMediaPlanner(lambda:self.fail("connected"),expected_database="db",subject="subject")
        self.assertEqual(p.plan(KEY),"REFUSED")
    def test_bad_key_no_rpc(self):
        d=DB();self.assertEqual(self.planner(d).plan("x"),"REFUSED");self.assertEqual(d.calls,[])
    def test_wrong_identity(self):
        d=DB(ident=("db","wrong",ROLE,True,True,True,True))
        self.assertEqual(self.planner(d).plan(KEY),"REFUSED");self.assertEqual(d.calls,[])
    def test_private_body_drift(self):
        d=DB(bad_pin=True);self.assertEqual(self.planner(d).plan(KEY),"REFUSED");self.assertEqual(d.calls,[])
    def test_partial_or_extra_profile_denied(self):
        d=DB(acl=False);self.assertEqual(self.planner(d).plan(KEY),"REFUSED");self.assertEqual(d.calls,[])
    def test_atomic_server_result_only(self):
        for result in ("REFUSED","PLANNED","ALREADY"):
            d=DB(result=result);self.assertEqual(self.planner(d).plan(KEY),result)
            self.assertEqual(d.calls,[("subject",KEY)]);self.assertTrue(d.closed)
    def test_unknown_no_retry(self):
        d=DB(result="unexpected");self.assertEqual(self.planner(d).plan(KEY),"UNCLEAR");self.assertEqual(d.calls,[("subject",KEY)])
    def test_exception_no_retry(self):
        calls=[]
        def connect():calls.append(1);raise OSError()
        p=CustomerStrategyMediaPlanner(connect,expected_database="db",subject="subject",enabled=True)
        self.assertEqual(p.plan(KEY),"UNCLEAR");self.assertEqual(calls,[1])
