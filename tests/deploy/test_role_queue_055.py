import unittest
from internal.queue.postgres import PostgresQueue,QueueStorageError
from internal.runtime.role_process_preflight import PROCESS_ROLES
class ScopedQueueTest(unittest.TestCase):
    def test_worker_never_borrows_reviewer(self):
        def unavailable():raise AssertionError('unexpected connection')
        q=PostgresQueue.for_worker(unavailable)
        with self.assertRaisesRegex(QueueStorageError,'review_unavailable'):
            with q._tx('tenant',review=True):pass
    def test_reviewer_never_borrows_worker(self):
        def unavailable():raise AssertionError('unexpected connection')
        q=PostgresQueue.for_reviewer(unavailable)
        with self.assertRaisesRegex(QueueStorageError,'runtime_unavailable'):
            with q._tx('tenant'):pass
    def test_role_sets_disjoint(self):
        for role in ('A01','A02','A14','GM'):
            p=set(PROCESS_ROLES[role+'_WORKER'])
            self.assertFalse({'queue_reviewer','artifact_reviewer','artifact_evidence_writer'} & p)
            self.assertFalse(any('hold_writer' in r or 'approver' in r for r in p))
        self.assertNotIn('queue_runtime',PROCESS_ROLES['A01_INDEPENDENT_REVIEW'])
        self.assertIn('queue_reviewer',PROCESS_ROLES['A02_A14_INDEPENDENT_REVIEW'])
if __name__=='__main__':unittest.main()
