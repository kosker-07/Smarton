"""MVP-D09-01: Tests for A13 restricted worker + customer API mode (014+015+017)."""
import unittest
from unittest.mock import MagicMock

from internal.queue.postgres import Queue, DraftAdmission, Lease
from internal.queue.a13_integration import (
    AdmissionResult,
    A13LeaseReceipt,
    VaultKeyRef,
    A13WorkerPolicy,
    A13CustomerAPIPolicy,
    A13QueueIntegration,
    MockVaultClient,
    A13WorkerContext,
    A13CustomerContext,
)


class MockConnect:
    """Mock database connection for offline testing."""
    
    def __init__(self):
        self._tx_called = False
    
    def __call__(self):
        return self
    
    def __enter__(self):
        return self
    
    def __exit__(self, *args):
        pass
    
    def transaction(self):
        return self
    
    def cursor(self):
        cursor = MagicMock()
        cursor.fetchone = MagicMock(return_value=None)
        cursor.fetchall = MagicMock(return_value=[])
        cursor.execute = MagicMock()
        return cursor
    
    def commit(self):
        pass
    
    def rollback(self):
        pass


class MockContext:
    def __init__(self, tenant, subject, mfa=True, can_submit=True):
        self.tenant = tenant
        self.subject = subject
        self.mfa = mfa
        self.can_submit = can_submit


class A13WorkerPolicyTests(unittest.TestCase):
    """014: Test A13 worker policy with draft_grant FOR SHARE lock."""
    
    def setUp(self):
        self.connect = MockConnect()
        self.policy = A13WorkerPolicy(self.connect)
    
    def test_ready_probes_draft_grant_schema(self):
        cur = MagicMock()
        cur.fetchone = MagicMock(return_value=(True,))
        cur.fetchall = MagicMock(return_value=[(1,)] * 6)
        self.assertTrue(self.policy.ready(cur))
    
    def test_ready_fails_on_missing_columns(self):
        cur = MagicMock()
        cur.fetchall = MagicMock(return_value=[(1,)] * 3)
        self.assertFalse(self.policy.ready(cur))
    
    def test_ready_fails_on_no_rls(self):
        cur = MagicMock()
        cur.fetchall = MagicMock(return_value=[(1,)] * 6)
        cur.fetchone = MagicMock(return_value=(False,))
        self.assertFalse(self.policy.ready(cur))
    
    def test_resolve_returns_none_for_invalid_subject(self):
        cur = MagicMock()
        result = self.policy.resolve(cur, 'tenant', 'INVALID_SUBJECT')
        self.assertIsNone(result)
    
    def test_resolve_returns_none_for_missing_grant(self):
        cur = MagicMock()
        cur.fetchone = MagicMock(return_value=None)
        result = self.policy.resolve(cur, 'tenant', 'valid_subject')
        self.assertIsNone(result)
    
    def test_resolve_returns_none_for_invalid_scope(self):
        cur = MagicMock()
        cur.fetchone = MagicMock(return_value=('input_ref', 'invalid_scope', 0, 
            __import__('datetime').datetime.now(__import__('datetime').timezone.utc) + 
            __import__('datetime').timedelta(hours=1)))
        result = self.policy.resolve(cur, 'tenant', 'valid_subject')
        self.assertIsNone(result)
    
    def test_resolve_returns_none_for_expired_grant(self):
        cur = MagicMock()
        cur.fetchone = MagicMock(return_value=('input_ref', 'budget:evidence', 0,
            __import__('datetime').datetime.now(__import__('datetime').timezone.utc) - 
            __import__('datetime').timedelta(hours=1)))
        result = self.policy.resolve(cur, 'tenant', 'valid_subject')
        self.assertIsNone(result)
    
    def test_resolve_returns_input_ref_and_increments_lock_marker(self):
        cur = MagicMock()
        future = __import__('datetime').datetime.now(__import__('datetime').timezone.utc) + \
            __import__('datetime').timedelta(hours=1)
        cur.fetchone = MagicMock(return_value=('input_ref', 'budget:evidence', 5, future))
        result = self.policy.resolve(cur, 'tenant', 'valid_subject')
        self.assertEqual(result, 'a13_worker:input_ref')
        self.assertEqual(cur.execute.call_count, 2)


class A13CustomerAPIPolicyTests(unittest.TestCase):
    """017: Test customer API policy - vault only, no plaintext."""
    
    def setUp(self):
        self.connect = MockConnect()
        self.vault = MockVaultClient({
            ('tenant', 'customer1'): {'key_id': 'key-123', 'scope': 'customer:ads', 'version': 1}
        })
        self.policy = A13CustomerAPIPolicy(self.connect, self.vault)
    
    def test_ready_verifies_vault_health(self):
        cur = MagicMock()
        self.assertTrue(self.policy.ready(cur))
    
    def test_resolve_returns_vault_key_ref(self):
        cur = MagicMock()
        result = self.policy.resolve(cur, 'tenant', 'customer1')
        self.assertIsInstance(result, VaultKeyRef)
        self.assertEqual(result.key_id, 'key-123')
        self.assertEqual(result.scope, 'customer:ads')
        self.assertEqual(result.version, 1)
    
    def test_resolve_raises_for_missing_key(self):
        cur = MagicMock()
        with self.assertRaises(ValueError) as cm:
            self.policy.resolve(cur, 'tenant', 'nonexistent')
        self.assertIn('vault key not found', str(cm.exception))
    
    def test_resolve_raises_for_invalid_scope(self):
        self.vault._keys[('tenant', 'bad_scope')] = {'key_id': 'key-456', 'scope': 'invalid', 'version': 1}
        cur = MagicMock()
        with self.assertRaises(ValueError) as cm:
            self.policy.resolve(cur, 'tenant', 'bad_scope')
        self.assertIn('invalid vault scope', str(cm.exception))


class A13QueueIntegrationTests(unittest.TestCase):
    """MVP-D09-01: Test combined A13 worker + customer API integration."""
    
    def setUp(self):
        self.connect = MockConnect()
        self.vault = MockVaultClient({
            ('tenant', 'customer1'): {'key_id': 'key-123', 'scope': 'customer:ads', 'version': 1}
        })
        self.integration = A13QueueIntegration(self.connect, self.vault)
        self.context_worker = MockContext('tenant', 'worker1')
        self.context_customer = MockContext('tenant', 'customer1')
    
    def test_submit_a13_worker_requires_draft_grant(self):
        """014: A13 worker submission requires valid draft_grant."""
        result = self.integration.submit_a13_worker(self.context_worker, 'req-key-1')
        self.assertIsNone(result)
    
    def test_submit_customer_api_requires_vault_key_ref(self):
        """017: Customer API rejects plaintext, requires VaultKeyRef."""
        with self.assertRaises(ValueError) as cm:
            self.integration.submit_customer_api(self.context_customer, 'req-key-2', 'plaintext-key')
        self.assertIn('VaultKeyRef', str(cm.exception))
    
    def test_submit_customer_api_accepts_valid_vault_key_ref(self):
        """017: Customer API accepts valid VaultKeyRef."""
        vault_ref = VaultKeyRef(key_id='key-123', scope='customer:ads', version=1)
        result = self.integration.submit_customer_api(self.context_customer, 'req-key-3', vault_ref)
        self.assertIsNone(result)
    
    def test_submit_customer_api_rejects_invalid_scope(self):
        """017: Customer API rejects invalid vault scope."""
        vault_ref = VaultKeyRef(key_id='key-123', scope='invalid', version=1)
        with self.assertRaises(ValueError) as cm:
            self.integration.submit_customer_api(self.context_customer, 'req-key-4', vault_ref)
        self.assertIn('invalid vault scope', str(cm.exception))
    
    def test_vault_key_ref_never_contains_plaintext(self):
        """017: VaultKeyRef only contains reference, never plaintext."""
        vault_ref = VaultKeyRef(key_id='key-123', scope='customer:ads', version=1)
        self.assertNotIn('plaintext', str(vault_ref).lower())
        self.assertNotIn('secret', str(vault_ref).lower())
        self.assertNotIn('password', str(vault_ref).lower())
        self.assertEqual(vault_ref.key_id, 'key-123')
        self.assertEqual(vault_ref.scope, 'customer:ads')
        self.assertEqual(vault_ref.version, 1)
    
    def test_a13_lease_receipt_contains_generation_lock_proof(self):
        """015: Lease receipt includes generation for replacement lock proof."""
        receipt = A13LeaseReceipt(
            tenant='tenant',
            job_name='job-1',
            worker='worker1',
            generation=2,
            preauth_ref='preauth-123',
            vault_key_ref='key-123:v1',
            issued_at='2026-12-23T00:00:00Z'
        )
        self.assertEqual(receipt.generation, 2)
        self.assertEqual(receipt.preauth_ref, 'preauth-123')
        self.assertEqual(receipt.vault_key_ref, 'key-123:v1')


class MockVaultClientTests(unittest.TestCase):
    """017: Test mock vault client behavior."""
    
    def test_health_check_returns_true(self):
        vault = MockVaultClient()
        self.assertTrue(vault.health_check())
    
    def test_get_key_ref_returns_vault_key_ref(self):
        vault = MockVaultClient({
            ('tenant', 'sub'): {'key_id': 'k1', 'scope': 'customer:ads', 'version': 2}
        })
        ref = vault.get_key_ref('tenant', 'sub')
        self.assertIsInstance(ref, VaultKeyRef)
        self.assertEqual(ref.key_id, 'k1')
        self.assertEqual(ref.version, 2)
    
    def test_get_key_ref_returns_none_for_missing(self):
        vault = MockVaultClient()
        ref = vault.get_key_ref('tenant', 'missing')
        self.assertIsNone(ref)
    
    def test_store_key_adds_key(self):
        vault = MockVaultClient()
        vault.store_key('tenant', 'sub', 'k2', 'customer:analytics', 3)
        ref = vault.get_key_ref('tenant', 'sub')
        self.assertEqual(ref.key_id, 'k2')
        self.assertEqual(ref.scope, 'customer:analytics')
        self.assertEqual(ref.version, 3)


class DraftAdmissionSubmitTests(unittest.TestCase):
    """DraftAdmission.submit context type check.

    Old code: DraftAdmission(connect, object, object, policy) →
    type(context) is not object is always True → always DENIED.
    New code: context_type=A13WorkerContext → valid context passes type check.
    """

    def _make_connect(self):
        """MockConnect whose cursor yields values for a successful submit."""
        import datetime
        connect = MockConnect()
        cursor = MagicMock()
        future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
        cursor.fetchone = MagicMock(side_effect=[
            ('queue_service', True),   # _transaction admission role check
            (None,),                    # _transaction current_setting (no prior tenant)
            ('tenant',),                # _transaction set_config tenant binding
            ('input_ref', 'budget:evidence', 5, future),  # policy.resolve draft_grant
            ('name',),                  # queue._insert RETURNING name → inserted=True
        ])
        cursor.__enter__.return_value = cursor
        connect.cursor = lambda: cursor
        return connect

    def test_submit_a13worker_context_commits_not_denied(self):
        """Valid A13WorkerContext passes type check → COMMITTED.

        On old code (context_type=object): type(context) is not object → True → DENIED.
        This test fails on old code if DraftAdmission is constructed with object.
        """
        connect = self._make_connect()
        policy = A13WorkerPolicy(connect)
        admission = DraftAdmission(connect, A13WorkerContext, object, policy)
        admission._result = AdmissionResult

        context = A13WorkerContext(tenant='tenant', subject='worker1', mfa=True, can_submit=True)
        result = admission.submit(context, 'req-key-1')
        self.assertEqual(result, AdmissionResult.COMMITTED)

    def test_submit_wrong_context_type_denied(self):
        """Wrong context type is still DENIED (exact type check enforced)."""
        connect = self._make_connect()
        policy = A13WorkerPolicy(connect)
        admission = DraftAdmission(connect, A13WorkerContext, object, policy)
        admission._result = AdmissionResult

        result = admission.submit(
            A13CustomerContext(tenant='tenant', subject='customer1', mfa=True, can_submit=True),
            'req-key-1',
        )
        self.assertEqual(result, AdmissionResult.DENIED)

    def test_submit_object_context_type_always_denied(self):
        """context_type=object: valid context is always DENIED (the bug, documented)."""
        connect = self._make_connect()
        policy = A13WorkerPolicy(connect)
        admission = DraftAdmission(connect, object, object, policy)
        admission._result = AdmissionResult

        context = A13WorkerContext(tenant='tenant', subject='worker1', mfa=True, can_submit=True)
        result = admission.submit(context, 'req-key-1')
        self.assertEqual(result, AdmissionResult.DENIED)


if __name__ == '__main__':
    unittest.main()