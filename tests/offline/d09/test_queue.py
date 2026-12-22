from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from threading import Barrier
import unittest

from internal.queue.fixture import Queue


class QueueTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'fixture.sqlite'
        self.q = Queue(self.path)
        self.addCleanup(lambda: self.q.db.close())

    def test_t01_dependency_and_replay_keys_must_be_text(self):
        q = self.q
        q.submit('1', 'draft', {'2': 1})
        for key in (2, True, None, ' ', b'2'):
            with self.assertRaises(ValueError):
                q.submit('B', 'draft', {key: 1})
            with self.assertRaises(ValueError):
                q.seed_accepted(key, 1)
        with self.assertRaises(ValueError):
            q.submit(1, 'draft', {'2': 1})
        self.assertIsNone(q.get('B'))
        self.assertIsNone(q.claim('1', 'worker', 0))
        q.seed_accepted('2', 1)
        self.assertEqual(q.claim('1', 'worker', 1), 1)

    def test_t33_numeric_alias_cannot_consume_or_end_final_retry(self):
        q = self.q
        q.submit('1', 'draft', {})
        q.claim('1', 'first', 0)
        q.reconcile('1', 1, 10, 'not_sent')
        with self.assertRaises(ValueError):
            q.claim(1, 'second', 12)
        self.assertEqual(q.claim('1', 'second', 12), 2)
        with self.assertRaises(ValueError):
            q.finish(1, 'second', 2, 13, 'invalid')
        with self.assertRaises(ValueError):
            q.cancel(True)
        with self.assertRaises(ValueError):
            q.reconcile(1, 2, 22, 'not_sent')
        q.db.close()
        self.q = Queue(self.path)
        self.assertEqual(self.q.get('1')['state'], 'RUNNING')
        self.q.reconcile('1', 2, 22, 'not_sent')
        self.assertEqual(self.q.get('1')['state'], 'FAILED')

    def test_t01_only_exact_dependency_version_unlocks_after_restart(self):
        self.q.submit('B', 'draft', {'A': 1})
        for version in (True, '1', 1.0, None, 0, -1, 2**63):
            with self.subTest(version=version):
                with self.assertRaises(ValueError):
                    self.q.seed_accepted('A', version)
                with self.assertRaises(ValueError):
                    self.q.submit('C', 'draft', {'A': version})
        self.q.db.close()
        self.q = Queue(self.path)
        self.assertIsNone(self.q.get('C'))
        self.assertIsNone(self.q.claim('B', 'worker', 0))
        self.q.seed_accepted('A', 1)
        self.assertEqual(self.q.claim('B', 'worker', 1), 1)

    def test_t33_malformed_lease_cannot_consume_attempt_or_schedule_retry(self):
        q = self.q
        q.submit('B', 'draft', {})
        for owner in (None, ' ', 1):
            with self.assertRaises(ValueError):
                q.claim('B', owner, 0)
        self.assertEqual(q.claim('B', '1', 1), 1)
        with self.assertRaises(ValueError):
            q.finish('B', 1, 1, 2, 'invalid')
        for generation in (True, 1.0, '1'):
            with self.assertRaises(ValueError):
                q.finish('B', '1', generation, 2, 'invalid')
            with self.assertRaises(ValueError):
                q.reconcile('B', generation, 11, 'not_sent')
        self.assertEqual(q.get('B')['state'], 'RUNNING')
        q.reconcile('B', 1, 11, 'not_sent')
        self.assertEqual(q.claim('B', 'second', 13), 2)

    def test_t33_terminal_jobs_drop_pending_retry_across_restart(self):
        q = self.q
        for name in ('cancel', 'timeout'):
            q.submit(name, 'draft', {})
            self.assertEqual(q.claim(name, 'first', 1), 1)
            q.reconcile(name, 1, 11, 'not_sent')
            self.assertEqual(q.get(name)['retry_at'], 13)
        q.cancel('cancel')
        self.assertIsNone(q.claim('timeout', 'second', 30))
        q.db.close()
        self.q = Queue(self.path)
        for name, state in [('cancel', 'CANCELLED'), ('timeout', 'FAILED')]:
            job = self.q.get(name)
            self.assertEqual(job['state'], state)
            self.assertIsNone(job['retry_at'])
            self.assertIsNone(self.q.claim(name, 'second', 31))
            self.assertEqual(self.q.get(name)['generation'], 1)

    def test_t33_invalid_clock_cannot_expire_or_replace_live_lease(self):
        q = self.q
        q.submit('B', 'draft', {})
        invalid = (float('nan'), float('inf'), -1, False)
        for now in invalid:
            with self.assertRaises(ValueError):
                q.claim('B', 'first', now)
        self.assertEqual(q.claim('B', 'first', 1), 1)
        for now in invalid:
            with self.assertRaises(ValueError):
                q.reconcile('B', 1, now, 'not_sent')
            with self.assertRaises(ValueError):
                q.finish('B', 'first', 1, now, 'invalid')
        self.assertIsNone(q.claim('B', 'second', 10))
        self.assertTrue(q.finish('B', 'first', 1, 10, 'valid'))

    def test_t33_restart_replay_and_fencing(self):
        q = self.q
        q.seed_accepted('A', 1)
        for _ in range(2):
            q.submit('B', 'draft', {'A': 2})
        self.assertIsNone(q.claim('B', 'first', 0))
        q.seed_accepted('A', 2)
        self.assertEqual(q.claim('B', 'first', 1), 1)
        self.assertEqual(q.get('B')['expiry'], 11)
        q.db.close()
        self.q = q = Queue(self.path)
        self.assertEqual(q.submit('B', 'draft', {'A': 2})['generation'], 1)
        self.assertIsNone(q.claim('B', 'second', 6))
        self.assertFalse(q.finish('B', 'second', 1, 6, 'wrong owner'))
        self.assertFalse(q.finish('B', 'first', 1, 11, 'late'))
        q.reconcile('B', 1, 11, 'not_sent')
        self.assertIsNone(q.claim('B', 'second', 12))
        self.assertEqual(q.claim('B', 'second', 13), 2)
        self.assertFalse(q.finish('B', 'first', 1, 13, 'late'))
        self.assertFalse(q.finish('B', 'second', 1, 13, 'wrong generation'))
        self.assertTrue(q.finish('B', 'second', 2, 14, 'valid'))
        self.assertFalse(q.finish('B', 'second', 2, 14, 'duplicate'))
        self.assertEqual(q.get('B')['draft'], 'valid')
        states = [row[0] for row in q.db.execute('SELECT state FROM outbox ORDER BY seq')]
        self.assertEqual(states, ['PLANNED', 'READY', 'LEASED', 'RUNNING', 'RETRY_WAIT',
                                  'READY', 'LEASED', 'RUNNING', 'REVIEW_PENDING'])

    def test_t01_competing_workers(self):
        self.assertCountEqual(self._race_claims(1), [1, None])

    def test_t33_restart_during_backoff_preserves_retry_limit(self):
        self.q.submit('B', 'draft', {})
        self.assertEqual(self.q.claim('B', 'first', 1), 1)
        self.q.reconcile('B', 1, 11, 'not_sent')
        self.q.db.close()

        self.assertEqual(self._race_claims(12), [None, None])
        self.assertCountEqual(self._race_claims(13), [2, None])
        self.q = Queue(self.path)
        self.q.reconcile('B', 2, 23, 'not_sent')
        self.q.db.close()

        self.assertEqual(self._race_claims(25), [None, None])
        self.q = Queue(self.path)
        job = self.q.get('B')
        self.assertEqual((job['state'], job['generation']), ('FAILED', 2))
        self.assertEqual(self.q.db.execute(
            "SELECT count(*) FROM outbox WHERE state='LEASED'").fetchone()[0], 2)

    def _race_claims(self, now):
        barrier = Barrier(2)

        def compete(worker):
            q = Queue(self.path)
            try:
                q.submit('B', 'draft', {})
                barrier.wait(timeout=10)
                return q.claim('B', worker, now)
            finally:
                q.db.close()

        with ThreadPoolExecutor(2) as pool:
            return list(pool.map(compete, ['first', 'second']))

    def test_t01_conflicting_input_and_cycle(self):
        self.q.submit('A', 'draft', {'B': 1})
        with self.assertRaises(ValueError):
            self.q.submit('A', 'draft', {})
        self.q.submit('B', 'draft', {'A': 1})
        for job in ('A', 'B'):
            self.assertEqual(self.q.get(job)['state'], 'BLOCKED')
            self.assertIsNone(self.q.claim(job, 'first', 1))

    def test_t33_retry_window_ends_at_deadline_even_for_fractional_leases(self):
        for name, start in [('before', 17.5), ('at', 18)]:
            self.q.submit(name, 'draft', {})
            self.assertEqual(self.q.claim(name, 'first', start), 1)
            self.q.reconcile(name, 1, start + 10, 'not_sent')

        self.assertEqual(self.q.get('at')['state'], 'FAILED')
        self.assertIsNone(self.q.get('at')['retry_at'])
        self.assertIsNone(self.q.claim('before', 'second', 29.25))
        self.assertEqual(self.q.claim('before', 'second', 29.5), 2)
        self.assertFalse(self.q.finish('before', 'second', 2, 30, 'late'))
        self.q.reconcile('before', 2, 30, 'not_sent')
        self.assertEqual(self.q.get('before')['state'], 'FAILED')
        self.assertIsNone(self.q.get('before')['draft'])

    def test_t01_exhaustion_and_deadline(self):
        self.q.submit('B', 'draft', {})
        for gen, now in [(1, 1), (2, 13)]:
            self.assertEqual(self.q.claim('B', 'first', now), gen)
            self.q.reconcile('B', gen, now + 10, 'not_sent')
        self.assertIsNone(self.q.claim('B', 'first', 25))
        self.assertEqual(self.q.get('B')['state'], 'FAILED')
        self.q.submit('C', 'draft', {})
        self.assertIsNone(self.q.claim('C', 'first', 30))
        self.assertEqual(self.q.get('C')['state'], 'FAILED')

    def test_t01_overlapping_cycles_leave_independent_work_runnable(self):
        for name in ('left', 'right'):
            self.q.submit(name, 'draft', {'join': 1})
        self.q.submit('root', 'draft', {})
        self.q.submit('join', 'draft', {'left': 1, 'right': 1, 'root': 1})
        for name in ('join', 'left', 'right'):
            self.assertEqual(self.q.get(name)['state'], 'BLOCKED')
        self.assertEqual(self.q.claim('root', 'first', 1), 1)

    def test_t33_late_cycle_preserves_cancelled_and_failed_history(self):
        self.q.submit('A', 'draft', {'join': 1})
        self.q.submit('B', 'draft', {'join': 1})
        self.q.cancel('A')
        self.assertIsNone(self.q.claim('B', 'first', 30))
        self.q.db.close()
        self.q = Queue(self.path)
        join = self.q.submit('join', 'draft', {'A': 1, 'B': 1})
        self.assertEqual(join['state'], 'BLOCKED')
        for name, outcome in [('A', 'CANCELLED'), ('B', 'FAILED')]:
            replay = self.q.submit(name, 'draft', {'join': 1})
            self.assertEqual(replay['state'], outcome)
            events = self.q.db.execute('SELECT state FROM outbox WHERE name=? ORDER BY seq',
                                       (name,))
            self.assertEqual([row[0] for row in events], ['PLANNED', outcome])

    def test_t33_late_cycle_does_not_erase_unknown_external(self):
        self.q.seed_accepted('A', 1)
        self.q.submit('B', 'draft', {'A': 1})
        self.assertEqual(self.q.claim('B', 'first', 1), 1)
        self.q.reconcile('B', 1, 11, 'outage')
        self.assertEqual(self.q.submit('A', 'next', {'B': 1})['state'], 'BLOCKED')
        self.assertEqual(self.q.get('B')['state'], 'UNKNOWN_EXTERNAL')
        self.assertIsNone(self.q.claim('B', 'second', 13))

    def test_t33_process_exit_after_committed_claim(self):
        self.q.db.close()
        subprocess.run([sys.executable, '-B', '-c', '''
import os, sys
from internal.queue.fixture import Queue
q = Queue(sys.argv[1])
q.submit('B', 'draft', {})
q.claim('B', 'first', 1)
os._exit(0)
''', str(self.path)], check=True)
        self.q = q = Queue(self.path)
        self.assertEqual(q.submit('B', 'draft', {})['state'], 'RUNNING')
        self.assertIsNone(q.claim('B', 'second', 6))
        q.reconcile('B', 1, 11, 'not_sent')
        self.assertEqual(q.claim('B', 'second', 13), 2)
        self.assertFalse(q.finish('B', 'first', 1, 14, 'late'))
        self.assertTrue(q.finish('B', 'second', 2, 14, 'valid'))

    def test_t33_uncertain_final_attempt_survives_deadline_and_replay(self):
        self.q.submit('B', 'draft', {})
        self.assertEqual(self.q.claim('B', 'first', 8), 1)
        self.q.reconcile('B', 1, 18, 'not_sent')
        self.assertEqual(self.q.claim('B', 'second', 20), 2)
        self.q.reconcile('B', 2, 30, 'unknown')
        self.q.db.close()

        self.q = Queue(self.path)
        self.q.submit('B', 'draft', {})
        self.q.reconcile('B', 1, 31, 'not_sent')
        self.assertFalse(self.q.finish('B', 'second', 2, 31, 'late'))
        self.assertIsNone(self.q.claim('B', 'third', 32))
        job = self.q.get('B')
        self.assertEqual((job['state'], job['generation'], job['retry_at'], job['draft']),
                         ('UNKNOWN_EXTERNAL', 2, None, None))

    def test_t33_outage_no_retry(self):
        self.q.submit('B', 'draft', {})
        self.q.claim('B', 'first', 1)
        self.q.reconcile('B', 1, 11, 'outage')
        self.assertIsNone(self.q.claim('B', 'second', 13))
        self.assertEqual(self.q.get('B')['state'], 'UNKNOWN_EXTERNAL')

    def test_t33_cancel_invalidates_lease(self):
        self.q.submit('B', 'draft', {})
        self.q.claim('B', 'first', 1)
        self.q.cancel('B')
        self.assertFalse(self.q.finish('B', 'first', 1, 2, 'late'))
        self.assertEqual(self.q.submit('B', 'draft', {})['state'], 'CANCELLED')
        self.assertIsNone(self.q.claim('B', 'first', 3))

    def test_t33_outbox_failure_preserves_final_retry_across_restart(self):
        self.q.submit('B', 'draft', {})
        self.assertEqual(self.q.claim('B', 'first', 1), 1)
        self.q.reconcile('B', 1, 11, 'not_sent')
        waiting = dict(self.q.get('B'))
        # The fault disappears with this connection, like a transient outage.
        self.q.db.execute('''CREATE TEMP TRIGGER fail BEFORE INSERT ON outbox
            WHEN NEW.state='RUNNING' BEGIN SELECT RAISE(ABORT,'outage'); END''')
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'outage'):
            self.q.claim('B', 'second', 13)
        self.q.db.close()
        self.q = Queue(self.path)
        self.assertEqual(dict(self.q.get('B')), waiting)
        self.assertEqual(self.q.claim('B', 'replacement', 14), 2)
        self.assertFalse(self.q.finish('B', 'second', 2, 15, 'uncommitted'))
        self.q.reconcile('B', 2, 24, 'not_sent')
        self.assertIsNone(self.q.claim('B', 'third', 26))
        events = self.q.db.execute('SELECT state FROM outbox ORDER BY seq')
        self.assertEqual([row['state'] for row in events], [
            'PLANNED', 'READY', 'LEASED', 'RUNNING', 'RETRY_WAIT',
            'READY', 'LEASED', 'RUNNING', 'FAILED'])

    def test_t33_final_draft_recovers_once_after_review_event_failure(self):
        self.q.submit('B', 'draft', {})
        self.assertEqual(self.q.claim('B', 'first', 1), 1)
        self.q.reconcile('B', 1, 11, 'not_sent')
        self.assertEqual(self.q.claim('B', 'second', 13), 2)
        running = dict(self.q.get('B'))
        self.q.db.execute('''CREATE TEMP TRIGGER fail BEFORE INSERT ON outbox
            WHEN NEW.state='REVIEW_PENDING' BEGIN SELECT RAISE(ABORT,'outage'); END''')
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'outage'):
            self.q.finish('B', 'second', 2, 14, 'result')
        self.q.db.close()
        self.q = Queue(self.path)
        self.assertEqual(dict(self.q.get('B')), running)
        self.assertIsNone(self.q.claim('B', 'third', 15))
        self.assertTrue(self.q.finish('B', 'second', 2, 16, 'result'))
        self.assertFalse(self.q.finish('B', 'second', 2, 17, 'duplicate'))
        self.assertEqual(self.q.get('B')['draft'], 'result')
        events = self.q.db.execute("SELECT generation FROM outbox WHERE state='REVIEW_PENDING'")
        self.assertEqual([row['generation'] for row in events], [2])

    def test_t33_outbox_failure_rolls_back_lease(self):
        self.q.submit('B', 'draft', {})
        self.q.db.execute('''CREATE TRIGGER fail BEFORE INSERT ON outbox
            WHEN NEW.state='RUNNING' BEGIN SELECT RAISE(ABORT,'outage'); END''')
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'outage'):
            self.q.claim('B', 'first', 1)
        self.assertEqual(self.q.get('B')['generation'], 0)
        self.assertEqual(self.q.get('B')['state'], 'PLANNED')
        self.assertEqual(self.q.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 1)
