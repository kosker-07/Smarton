import unittest
from internal.contracts.service import Context,Submission
from internal.queue.postgres import PostgresQueue

class QueueInputTests(unittest.TestCase):
    def setUp(self):
        def never(): self.fail("invalid input accessed DB")
        self.queue=PostgresQueue(never,never)
    def test_unverified_requests_denied(self):
        self.assertIs(self.queue.submit(None,"a"),Submission.DENIED)
        self.assertIs(self.queue.submit(Context("t","s",False,True),"a"),Submission.DENIED)
        self.assertIs(self.queue.submit(Context("t","s",True,False),"a"),Submission.DENIED)
        self.assertIs(self.queue.submit(Context("t","s",True,True),"a",predecessor="a"),Submission.DENIED)
    def test_fencing_types(self):
        with self.assertRaises(ValueError):self.queue.finish("t","s","a","w",True,"a"*64)
        with self.assertRaises(ValueError):self.queue.claim("t","s","a","w",True)
        with self.assertRaises(ValueError):self.queue.reconcile("t","s","a",1,"maybe")
    def test_digest_types(self):
        with self.assertRaises(ValueError):self.queue.accept("t","s","a","r","invalid")

class QueueConnectionTests(unittest.TestCase):
    def test_explicit_policy_precedes_identity(self):
        from types import SimpleNamespace
        class FakeConnection:
            autocommit=False
            info=SimpleNamespace(transaction_status=SimpleNamespace(name="IDLE"))
            def __init__(self):
                self.calls=[]
            def __enter__(self):return self
            def __exit__(self,*exc):pass
            def execute(self,query,params=None):
                self.calls.append(query)
                return self
            def fetchone(self):
                return ("queue_runtime","queue_runtime",None,False,False,False,False,False,False,True,True,"read committed","off")
        conn=FakeConnection()
        queue=PostgresQueue(lambda:conn,lambda:conn)
        with queue._tx("tenant"):pass
        self.assertEqual(conn.calls[0],"SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
        self.assertEqual(conn.calls[1],"SET LOCAL search_path=pg_catalog,snapshot_v1")
        self.assertIn("SELECT current_user",conn.calls[2])
    def test_missing_review_role_is_not_ready(self):
        from contextlib import contextmanager
        from internal.queue.postgres import QueueStorageError
        queue=PostgresQueue(None,None)
        calls=[]
        @contextmanager
        def tx(tenant,review=False):
            calls.append(review)
            if review:raise QueueStorageError("connection")
            yield None
        queue._tx=tx
        queue._ready_role=lambda *_:True
        self.assertFalse(queue.ready())
        self.assertEqual(calls,[False,True])

class QueueSchedulerInputTests(unittest.TestCase):
    def setUp(self):
        def never():self.fail("invalid scheduler scope accessed database")
        self.queue=PostgresQueue(never,never)
    def test_dispatch_rejects_bad_scope_or_batch(self):
        for args,kw in ((("", "s","w"),{}),(("t","","w"),{}),(("t","s",""),{}),
                        (("t","s","w"),{"limit":True}),(("t","s","w"),{"limit":9}),
                        (("t","s","w"),{"seconds":0}),(("t","s","w"),{"seconds":61})):
            with self.assertRaises(ValueError):self.queue.dispatch(*args,**kw)
    def test_sweep_rejects_bad_scope_or_batch(self):
        for args,kw in ((("","s"),{}),(("t",""),{}),(("t","s"),{"limit":True}),
                        (("t","s"),{"limit":33}),(("t","s"),{"limit":0})):
            with self.assertRaises(ValueError):self.queue.sweep(*args,**kw)

class QueueStatusStorageTests(unittest.TestCase):
    def test_total_must_match_exact_states(self):
        from contextlib import contextmanager
        from internal.contracts.service import Response,JOB_STATES
        queue=PostgresQueue(None,None)
        class Conn:
            row=(True,1,1,0,0,0,0,0,0)
            gate_open=True
            def execute(self,query,params=None):
                self.result=(True,) if "row_security_active" in query else (self.gate_open,*self.row)
                return self
            def fetchone(self):return self.result
        conn=Conn()
        @contextmanager
        def tx(tenant,*,read_only=False):
            self.assertEqual(tenant,"tenant")
            self.assertFalse(read_only)
            yield conn
        queue._tx=tx
        ctx=Context("tenant","subject",True,True)
        self.assertEqual(queue.status(ctx).body,{"counts":{state:int(state=="planned") for state in JOB_STATES}})
        for bad in ((True,2,1,0,0,0,0,0,0),(True,0,1,0,0,0,0,0,0),
                    (True,False,0,0,0,0,0,0,0),(True,2**53,0,0,0,0,0,0,0)):
            conn.row=bad
            self.assertEqual(queue.status(ctx),Response(503))

        conn.gate_open=False
        conn.row=(True,1,1,0,0,0,0,0,0)
        self.assertEqual(queue.status(ctx),Response(503))
