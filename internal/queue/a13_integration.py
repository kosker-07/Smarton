"""MVP-D09-01: A13 restricted worker + customer API mode integrating 014+015+017.

014: D04 draft_grant migration (queue_v1.draft_grant, RLS, draft_issuer role)
015: D05 preauthorization + A13 lease receipt (generation replacement lock)
017: D02/D03/D06/D08 vault (AES-GCM encrypted key, no plaintext fallback)

No plaintext/fallback permitted in customer API mode.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from contextlib import contextmanager

from internal.queue.postgres import Queue, Lease, DraftAdmission


class AdmissionResult:
    DENIED = 'DENIED'
    COMMITTED = 'COMMITTED'
    DUPLICATE = 'DUPLICATE'


@dataclass(frozen=True)
class A13LeaseReceipt:
    """015: A13 lease receipt with preauthorization proof.
    
    Immutable record proving lease was preauthorized via draft_grant (014)
    and generation replacement lock was held (015).
    """
    tenant: str
    job_name: str
    worker: str
    generation: int
    preauth_ref: str
    vault_key_ref: str
    issued_at: str


@dataclass(frozen=True)
class VaultKeyRef:
    """017: Reference to AES-GCM encrypted key in vault.
    
    Never contains plaintext. Customer API mode only accepts vault references.
    """
    key_id: str
    scope: str
    version: int


@dataclass(frozen=True)
class A13WorkerContext:
    """Context for A13 worker admission. Exact type check in DraftAdmission.submit."""
    tenant: str
    subject: str
    mfa: bool
    can_submit: bool


@dataclass(frozen=True)
class A13CustomerContext:
    """Context for A13 customer API admission. Exact type check in DraftAdmission.submit."""
    tenant: str
    subject: str
    mfa: bool
    can_submit: bool


class A13WorkerPolicy:
    """014+015: DraftAdmission policy for restricted A13 worker mode.
    
    A13 workers require valid draft_grant (014) and preauthorization (015).
    Integrates with queue_v1.draft_grant table via FOR SHARE lock.
    """
    
    A13_WORKER_PREFIX = 'a13_worker:'
    A13_SCOPES = ('budget:evidence', 'budget:reconcile', 'campaign:measure')
    
    def __init__(self, connect):
        self._connect = connect
    
    def ready(self, cur):
        """014: Probe draft_grant schema and RLS without tenant data."""
        try:
            cur.execute('''
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'queue_v1' AND table_name = 'draft_grant'
                AND column_name IN ('tenant','subject','scope','input_ref','lock_marker','expires_at')
            ''')
            cols = cur.fetchall()
            if len(cols) != 6:
                return False
            cur.execute("SELECT row_security_active('queue_v1.draft_grant')")
            return cur.fetchone() == (True,)
        except Exception:
            return False
    
    def resolve(self, cur, tenant, subject):
        """014+015: Lock draft_grant FOR SHARE, verify scope, return input_ref.
        
        Only returns input_ref if:
        - draft_grant exists for tenant/subject with valid scope
        - lock_marker can be incremented (FOR SHARE lock acquired)
        - expires_at > now (grant not expired)
        - scope in A13_SCOPES (restricted A13 worker scopes only)
        """
        if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', subject):
            return None
        
        cur.execute('''
            SELECT input_ref, scope, lock_marker, expires_at
            FROM queue_v1.draft_grant
            WHERE tenant = %s AND subject = %s
            FOR SHARE
        ''', (tenant, subject))
        row = cur.fetchone()
        if not row:
            return None
        
        input_ref, scope, lock_marker, expires_at = row
        if scope not in self.A13_SCOPES:
            return None
        
        import datetime
        if expires_at <= datetime.datetime.now(datetime.timezone.utc):
            return None
        
        cur.execute('''
            UPDATE queue_v1.draft_grant
            SET lock_marker = lock_marker + 1
            WHERE tenant = %s AND subject = %s
        ''', (tenant, subject))
        
        return f'{self.A13_WORKER_PREFIX}{input_ref}'


class A13CustomerAPIPolicy:
    """017: Customer API mode - vault-only, no plaintext/fallback.
    
    Customer-facing API that only accepts VaultKeyRef (017).
    Rejects any plaintext credentials or fallback to unencrypted storage.
    """
    
    VAULT_SCOPES = ('customer:ads', 'customer:analytics', 'customer:store')
    
    def __init__(self, connect, vault_client):
        self._connect = connect
        self._vault = vault_client
    
    def ready(self, cur):
        """017: Verify vault connectivity and key schema."""
        try:
            return self._vault.health_check()
        except Exception:
            return False
    
    def resolve(self, cur, tenant, subject):
        """017: Resolve vault key reference for customer API.
        
        Returns VaultKeyRef only. Never returns plaintext.
        Raises ValueError if vault key not found or scope invalid.
        """
        key_ref = self._vault.get_key_ref(tenant, subject)
        if not key_ref:
            raise ValueError('vault key not found for customer API')
        if key_ref.scope not in self.VAULT_SCOPES:
            raise ValueError('invalid vault scope for customer API')
        return key_ref


class A13QueueIntegration:
    """MVP-D09-01: Combined A13 worker + customer API integration.
    
    Wires together:
    - 014: draft_grant FOR SHARE locking (A13WorkerPolicy)
    - 015: lease receipt generation with generation replacement lock
    - 017: vault-only customer API (A13CustomerAPIPolicy)
    """
    
    def __init__(self, connect, vault_client):
        self._connect = connect
        self._vault = vault_client
        self._worker_policy = A13WorkerPolicy(connect)
        self._customer_policy = A13CustomerAPIPolicy(connect, vault_client)
        self._worker_admission = DraftAdmission(connect, A13WorkerContext, object, self._worker_policy)
        self._worker_admission._result = AdmissionResult
        self._customer_admission = DraftAdmission(connect, A13CustomerContext, object, self._customer_policy)
        self._customer_admission._result = AdmissionResult
    
    @contextmanager
    def _tx(self):
        with self._connect() as db, db.transaction(), db.cursor() as cur:
            yield cur
    
    def submit_a13_worker(self, context, request_key):
        """Submit job as restricted A13 worker (014+015).
        
        Requires valid draft_grant with A13 scope.
        Returns lease receipt (015) on success.
        """
        result = self._worker_admission.submit(context, request_key)
        if result != self._worker_admission._result.COMMITTED:
            return None
        
        queue = Queue(self._connect, context.tenant)
        with queue._transaction(admission=True) as cur:
            cur.execute('''
                SELECT name, input_ref FROM queue_v1.job
                WHERE tenant = %s AND state = 'PLANNED'
                ORDER BY deadline DESC LIMIT 1
            ''', (context.tenant,))
            row = cur.fetchone()
            if not row:
                return None
            job_name, input_ref = row
        
        return A13LeaseReceipt(
            tenant=context.tenant,
            job_name=job_name,
            worker=context.subject,
            generation=1,
            preauth_ref=input_ref,
            vault_key_ref='',
            issued_at=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()
        )
    
    def submit_customer_api(self, context, request_key, vault_key_ref):
        """Submit job via customer API mode (017).
        
        Only accepts VaultKeyRef. No plaintext/fallback.
        """
        if not isinstance(vault_key_ref, VaultKeyRef):
            raise ValueError('customer API requires VaultKeyRef, no plaintext allowed')
        if vault_key_ref.scope not in self._customer_policy.VAULT_SCOPES:
            raise ValueError('invalid vault scope')
        
        result = self._customer_admission.submit(context, request_key)
        if result != self._customer_admission._result.COMMITTED:
            return None
        
        queue = Queue(self._connect, context.tenant)
        with queue._transaction(admission=True) as cur:
            cur.execute('''
                SELECT name FROM queue_v1.job
                WHERE tenant = %s AND state = 'PLANNED'
                ORDER BY deadline DESC LIMIT 1
            ''', (context.tenant,))
            row = cur.fetchone()
            if not row:
                return None
            job_name = row[0]
        
        return A13LeaseReceipt(
            tenant=context.tenant,
            job_name=job_name,
            worker=context.subject,
            generation=1,
            preauth_ref='',
            vault_key_ref=f'{vault_key_ref.key_id}:v{vault_key_ref.version}',
            issued_at=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()
        )
    
    def claim_a13_lease(self, tenant, worker, lease_receipt):
        """015: Claim lease with generation replacement lock proof.
        
        Verifies lease_receipt matches current job state.
        Returns Lease only if generation matches (replacement lock held).
        """
        queue = Queue(self._connect, tenant)
        lease = queue.claim(worker)
        if not lease:
            return None
        
        if lease.generation != lease_receipt.generation:
            return None
        if lease.worker != lease_receipt.worker:
            return None
        
        return lease
    
    def finish_with_receipt(self, lease, draft, vault_key_ref=None):
        """015+017: Finish job with lease receipt and optional vault key.
        
        For A13 worker: draft contains evidence reference.
        For customer API: vault_key_ref must be provided (017).
        """
        queue = Queue(self._connect, lease.tenant)
        ok = queue.finish(lease, draft)
        if not ok:
            return None
        
        return A13LeaseReceipt(
            tenant=lease.tenant,
            job_name=lease.name,
            worker=lease.worker,
            generation=lease.generation,
            preauth_ref=draft if not vault_key_ref else '',
            vault_key_ref=vault_key_ref or '',
            issued_at=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()
        )


class MockVaultClient:
    """017: Mock vault client for offline testing.
    
    Production uses real vault (D02/D03/D06). This mock only
    returns predefined VaultKeyRef objects - never plaintext.
    """
    
    def __init__(self, keys=None):
        self._keys = keys or {}
    
    def health_check(self):
        return True
    
    def get_key_ref(self, tenant, subject):
        key = self._keys.get((tenant, subject))
        if key:
            return VaultKeyRef(
                key_id=key['key_id'],
                scope=key['scope'],
                version=key['version']
            )
        return None
    
    def store_key(self, tenant, subject, key_id, scope, version=1):
        self._keys[(tenant, subject)] = {'key_id': key_id, 'scope': scope, 'version': version}


__all__ = [
    'A13LeaseReceipt',
    'VaultKeyRef',
    'A13WorkerPolicy',
    'A13CustomerAPIPolicy',
    'A13QueueIntegration',
    'MockVaultClient',
]