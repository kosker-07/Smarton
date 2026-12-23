import unittest
from threading import Event
from unittest.mock import patch
from internal.queue.postgres import PostgresQueue
from internal.runtime.worker import QueueWorker,WorkerScope,Tick
from internal.runtime.worker_launch import create_worker,WorkerUnavailable

class WorkerTests(unittest.TestCase):
    def test_default_start_is_hold(self):
        with patch.dict("os.environ",{},clear=True):
            with self.assertRaises(WorkerUnavailable):create_worker()
    def test_disabled_no_database(self):
        def never():self.fail("unexpected connection")
        q=PostgresQueue(never,never)
        w=QueueWorker(q,WorkerScope("tenant","subject","worker"),ready=lambda:False,
                      coordinator_for=never,receipt_confirmed=never)
        self.assertEqual(w.run(Event()),Tick.HOLD)
    def test_scope_validation(self):
        for s in ("","bad space","a"*65):
            with self.assertRaises(ValueError):WorkerScope("tenant",s,"worker")
