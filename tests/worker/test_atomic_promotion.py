import unittest
from unittest.mock import patch
from internal.queue.postgres import PostgresQueue
from internal.runtime.worker import QueueWorker,WorkerScope,Tick
from internal.skills.role_execution import RoleExecutionCoordinator,ExecutionResult,State
from internal.runtime.a13_promotion import A13Promotion

class AtomicPromotionTests(unittest.TestCase):
    def test_requires_exactly_one_completion_method(self):
        q=PostgresQueue(lambda:None,lambda:None)
        args=dict(ready=lambda:True,coordinator_for=lambda _:None)
        s=WorkerScope("tenant","subject","worker")
        with self.assertRaises(ValueError):QueueWorker(q,s,**args)
        with self.assertRaises(ValueError):QueueWorker(q,s,**args,receipt_confirmed=lambda *_:True,atomic_promote=lambda *_:True)
    def test_missing_role_or_connection_fails_closed(self):
        class Store:
            def contains(self,*_):return True
        def fail():raise RuntimeError("no authority")
        p=A13Promotion(fail,expected_database="db",private_store=Store(),authority_current=lambda _:True,ga4_account="ga4",ga4_receipt_sha="b"*64)
        self.assertFalse(p.ready())
        from internal.skills.role_execution import ExecutionKey
        self.assertFalse(p.promote(ExecutionKey("tenant","subject","job","worker",1),"a"*64))
    def test_missing_private_content_never_connects(self):
        class Store:
            def contains(self,*_):return False
        seen=[]
        p=A13Promotion(lambda:seen.append(1),expected_database="db",private_store=Store(),authority_current=lambda _:True,ga4_account="ga4",ga4_receipt_sha="b"*64)
        from internal.skills.role_execution import ExecutionKey
        self.assertFalse(p.promote(ExecutionKey("tenant","subject","job","worker",1),"a"*64))
        self.assertEqual(seen,[])
if __name__=="__main__":unittest.main()
