"""W11 storage boundary for W07 snapshot_v1 + 017 vault_v1 + combined cap. No result authorizes dispatch.

Supply an exclusive idle psycopg 3 connection (tuple rows, autocommit off)
and tenant from verified context. A storage error requires discarding the
connection and reconciling the original key: commit may have succeeded.
"""

from dataclasses import dataclass
from datetime import date
from typing import Literal
import re


@dataclass(frozen=True)
class Request:
    key: str
    kind: str
    period: date
    currency: str
    amount: int


@dataclass(frozen=True)
class Decision:
    reason: str
    state: str | None = None


@dataclass(frozen=True)
class CredentialRef:
    """Credential reference — no secret exposed."""
    tenant_id: str
    credential_name: str
    provider: str
    status: str
    key_version: int
    created_at: int
    updated_at: int
    expires_at: int | None


@dataclass(frozen=True)
class EncryptedCredential:
    """Encrypted credential blob for authorized runtime use."""
    ciphertext: bytes
    nonce: bytes
    associated_data: bytes | None
    key_version: int


class StorageError(Exception):
    """No confirmed outcome. Do not retry automatically."""


class VaultError(StorageError):
    """Vault operation failed."""


def _label(value):
    return type(value) is str and bool(value.strip()) and '\x00' not in value


def _row(cur, sql, params=()):
    cur.execute(sql, params)
    if cur.rowcount not in (0, 1):
        raise StorageError
    return cur.fetchone() if cur.rowcount else None


def _expect(cur, sql, params, expected):
    if _row(cur, sql, params) != expected:
        raise StorageError


def reserve(conn, tenant: str, request: Request, *, enabled: bool) -> Decision:
    """enabled must come from the trusted service stop/permission gate."""
    if enabled is not True:
        return Decision('stopped')
    return _transaction(conn, tenant, request, ambiguous=False)


def mark_unknown(conn, tenant: str, request: Request) -> Decision:
    """Record ambiguity even while stopped; never create or release a hold."""
    return _transaction(conn, tenant, request, ambiguous=True)


def _transaction(conn, tenant, req, *, ambiguous):
    if not (_label(tenant) and type(req) is Request and _label(req.key)
            and type(req.kind) is str and req.kind in ('operating', 'ads')
            and type(req.period) is date and type(req.currency) is str
            and re.fullmatch('[A-Z]{3}', req.currency)
            and type(req.amount) is int and 0 < req.amount < 2**63):
        return Decision('invalid')
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT current_setting('transaction_isolation'), "
                    "nullif(current_setting('smarton.tenant', true), '')",
                    (), ('read committed', None))
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)",
                    (tenant,), (tenant,))
            result = _locked(cur, tenant, req, ambiguous)
        if result.state is None:
            conn.rollback()
        else:
            conn.commit()
        return result
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def _locked(cur, tenant, req, ambiguous):
    scope = (tenant, req.kind, req.period, req.currency)
    pair = (tenant, req.key)
    budget = _row(cur, '''
        SELECT cap, settled, held FROM snapshot_v1.budget
        WHERE (tenant_id,kind,period_start,currency) = (%s,%s,%s,%s)
        FOR UPDATE''', scope)
    if budget is None:
        return Decision('missing_budget')
    cap, settled, held = budget
    # Separate statement: after a lock wait we need the winner's committed pair.
    previous = _row(cur, '''
        SELECT r.kind, r.period_start, r.currency, r.amount, o.state
        FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o
        USING (tenant_id,request_key) WHERE r.tenant_id = %s AND r.request_key = %s''', pair)
    if previous is not None:
        if previous[:4] != (*scope[1:], req.amount):
            return Decision('conflict')
        state = previous[4]
        if state not in ('HELD', 'UNKNOWN_EXTERNAL') or held < req.amount:
            raise StorageError
        if not ambiguous or state == 'UNKNOWN_EXTERNAL':
            return Decision('replay', state)
        _expect(cur, '''
            UPDATE snapshot_v1.outbox SET state = 'UNKNOWN_EXTERNAL'
            WHERE tenant_id = %s AND request_key = %s AND state = 'HELD'
            RETURNING request_key, state''', pair, (req.key, 'UNKNOWN_EXTERNAL'))
        return Decision('marked', 'UNKNOWN_EXTERNAL')
    if ambiguous:
        return Decision('missing_hold')
    # W07 has no owner approval or reconciled evidence records. A positive
    # stored ad cap alone cannot open the W28 gate.
    if req.kind == 'ads' and cap > 0:
        return Decision('approval_required')
    updated = _row(cur, '''
        UPDATE snapshot_v1.budget SET held = held + %s
        WHERE (tenant_id,kind,period_start,currency) = (%s,%s,%s,%s)
          AND %s > 0 AND %s <= cap - settled - held
        RETURNING cap, settled, held''', (req.amount, *scope, req.amount, req.amount))
    if updated is None and req.amount > cap - settled - held:
        return Decision('limit')
    if updated != (cap, settled, held + req.amount):
        raise StorageError
    _expect(cur, '''
        INSERT INTO snapshot_v1.reservation
        (tenant_id,request_key,kind,period_start,currency,amount)
        VALUES (%s,%s,%s,%s,%s,%s) RETURNING request_key, amount''',
        (*pair, *scope[1:], req.amount), (req.key, req.amount))
    _expect(cur, '''
        INSERT INTO snapshot_v1.outbox (tenant_id,request_key)
        VALUES (%s,%s) RETURNING request_key, state''', pair, (req.key, 'HELD'))
    return Decision('reserved', 'HELD')


# 017 Vault operations — tenant-bound, no plaintext retrieval

def _vault_label(value):
    return type(value) is str and bool(value.strip()) and '\x00' not in value


def store_credential(conn, tenant: str, credential_name: str, provider: str,
                     encrypted: EncryptedCredential, *, enabled: bool) -> Decision:
    """Store encrypted credential. enabled from trusted service gate."""
    if enabled is not True:
        return Decision('stopped')
    if not (_vault_label(tenant) and _vault_label(credential_name) and _vault_label(provider)
            and type(encrypted) is EncryptedCredential and encrypted.key_version > 0):
        return Decision('invalid')
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            now = int(__import__('time').time())
            _expect(cur, '''
                INSERT INTO vault_v1.credential
                (tenant_id, credential_name, provider, ciphertext, nonce, associated_data,
                 key_version, status, created_at, updated_at, expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,'active',%s,%s,NULL)
                ON CONFLICT (tenant_id, credential_name) DO UPDATE SET
                    provider = EXCLUDED.provider,
                    ciphertext = EXCLUDED.ciphertext,
                    nonce = EXCLUDED.nonce,
                    associated_data = EXCLUDED.associated_data,
                    key_version = EXCLUDED.key_version,
                    status = 'active',
                    updated_at = EXCLUDED.updated_at
                RETURNING tenant_id, credential_name''',
                (tenant, credential_name, provider, encrypted.ciphertext, encrypted.nonce,
                 encrypted.associated_data, encrypted.key_version, now, now),
                (tenant, credential_name))
        conn.commit()
        return Decision('stored')
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def get_credential_ref(conn, tenant: str, credential_name: str) -> CredentialRef | None:
    """Get credential reference (status only, no secret)."""
    if not (_vault_label(tenant) and _vault_label(credential_name)):
        return None
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            row = _row(cur, '''
                SELECT tenant_id, credential_name, provider, status, key_version,
                       created_at, updated_at, expires_at
                FROM vault_v1.credential
                WHERE tenant_id = %s AND credential_name = %s''', (tenant, credential_name))
        conn.commit()
        if row is None:
            return None
        return CredentialRef(*row)
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def get_encrypted_credential(conn, tenant: str, credential_name: str) -> EncryptedCredential | None:
    """Get encrypted credential blob for authorized runtime use.
    
    Caller must have verified permission. No plaintext returned.
    """
    if not (_vault_label(tenant) and _vault_label(credential_name)):
        return None
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            row = _row(cur, '''
                SELECT ciphertext, nonce, associated_data, key_version
                FROM vault_v1.credential
                WHERE tenant_id = %s AND credential_name = %s AND status = 'active'
                ''', (tenant, credential_name))
        conn.commit()
        if row is None:
            return None
        ciphertext, nonce, associated_data, key_version = row
        return EncryptedCredential(ciphertext, nonce, associated_data, key_version)
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def update_credential_status(conn, tenant: str, credential_name: str,
                             status: str, *, enabled: bool) -> Decision:
    """Update credential status (revoke, expire, rotate). enabled from trusted gate."""
    if enabled is not True:
        return Decision('stopped')
    if not (_vault_label(tenant) and _vault_label(credential_name)
            and status in ('revoked', 'expired', 'rotated')):
        return Decision('invalid')
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            now = int(__import__('time').time())
            updated = _row(cur, '''
                UPDATE vault_v1.credential
                SET status = %s, updated_at = %s
                WHERE tenant_id = %s AND credential_name = %s
                RETURNING credential_name''', (status, now, tenant, credential_name))
        if updated is None:
            conn.rollback()
            return Decision('not_found')
        conn.commit()
        return Decision('updated', status)
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


# Combined infrastructure+GPT cap operations — owner-editable, atomic tenant allocation

@dataclass(frozen=True)
class CapConfig:
    """Owner-editable combined cap configuration."""
    tenant_id: str
    kind: Literal['infrastructure_gpt']
    ceiling_cents: int
    currency: str
    period_start: date
    version: int
    updated_at: int
    updated_by: str


@dataclass(frozen=True)
class CapState:
    """Current state of the combined cap."""
    ceiling_cents: int
    total_allocated_cents: int
    total_settled_cents: int
    remaining_cents: int
    currency: str
    period_start: date


@dataclass(frozen=True)
class Allocation:
    """Single tenant allocation against the combined cap."""
    tenant_id: str
    kind: Literal['infrastructure_gpt']
    period_start: date
    currency: str
    allocated_cents: int
    request_key: str
    status: Literal['held', 'settled', 'released', 'rejected']
    created_at: int
    settled_at: int | None
    actual_cents: int | None


@dataclass(frozen=True)
class CapDecision:
    reason: str
    state: CapState | None = None
    allocation: Allocation | None = None


class CapError(StorageError):
    """Cap operation failed."""


def _cap_label(value):
    return type(value) is str and bool(value.strip()) and '\x00' not in value


def initialize_cap(conn, tenant: str, ceiling_cents: int, currency: str,
                   period_start: date, *, updated_by: str = 'owner', enabled: bool = True) -> Decision:
    """Initialize or update the combined cap for a tenant. Owner-only ceiling edits."""
    if enabled is not True:
        return Decision('stopped')
    if not (_cap_label(tenant) and type(currency) is str and re.fullmatch('[A-Z]{3}', currency)
            and type(period_start) is date and type(ceiling_cents) is int and ceiling_cents >= 0
            and _cap_label(updated_by)):
        return Decision('invalid')
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            now = int(__import__('time').time())
            existing = _row(cur, 'SELECT version FROM cap_config WHERE tenant_id = %s', (tenant,))
            if existing:
                version = existing[0] + 1
                _expect(cur, '''
                    UPDATE cap_config SET ceiling_cents = %s, currency = %s, period_start = %s,
                        version = %s, updated_at = %s, updated_by = %s
                    WHERE tenant_id = %s
                    RETURNING tenant_id''',
                    (ceiling_cents, currency, period_start, version, now, updated_by, tenant),
                    (tenant,))
            else:
                version = 1
                _expect(cur, '''
                    INSERT INTO cap_config (tenant_id, kind, ceiling_cents, currency,
                        period_start, version, updated_at, updated_by)
                    VALUES (%s, 'infrastructure_gpt', %s, %s, %s, %s, %s, %s)
                    RETURNING tenant_id''',
                    (tenant, ceiling_cents, currency, period_start, version, now, updated_by),
                    (tenant,))
        conn.commit()
        return Decision('initialized', f'v{version}')
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def get_cap_state(conn, tenant: str) -> CapState | None:
    """Get current combined cap state for a tenant."""
    if not _cap_label(tenant):
        return None
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            row = _row(cur, '''
                SELECT c.ceiling_cents, c.currency, c.period_start,
                       COALESCE(SUM(CASE WHEN a.status = 'held' THEN a.allocated_cents ELSE 0 END), 0),
                       COALESCE(SUM(CASE WHEN a.status = 'settled' THEN a.actual_cents ELSE 0 END), 0)
                FROM cap_config c
                LEFT JOIN cap_allocation a ON c.tenant_id = a.tenant_id AND c.kind = a.kind
                WHERE c.tenant_id = %s
                GROUP BY c.tenant_id''', (tenant,))
        conn.commit()
        if row is None:
            return None
        ceiling, currency, period, allocated, settled = row
        return CapState(ceiling, allocated, settled, ceiling - allocated, currency, period)
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def allocate_cap(conn, tenant: str, request_key: str, amount_cents: int, *, enabled: bool = True) -> CapDecision:
    """Atomically allocate against the combined cap. No external execution authorized."""
    if enabled is not True:
        return CapDecision('stopped')
    if not (_cap_label(tenant) and _cap_label(request_key)
            and type(amount_cents) is int and amount_cents > 0):
        return CapDecision('invalid')
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            config = _row(cur, '''
                SELECT ceiling_cents, currency, period_start FROM cap_config WHERE tenant_id = %s''', (tenant,))
            if config is None:
                return CapDecision('cap_not_configured')
            ceiling, currency, period = config

            existing = _row(cur, '''
                SELECT allocated_cents, status FROM cap_allocation
                WHERE tenant_id = %s AND request_key = %s''', (tenant, request_key))
            if existing is not None:
                if existing[1] == 'held':
                    state = _get_cap_state_internal(cur, tenant, ceiling, currency, period)
                    return CapDecision('replay', state=state)
                return CapDecision('conflict')

            held = _row(cur, '''
                SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
                WHERE tenant_id = %s AND status = 'held''', (tenant,))[0]

            if amount_cents > ceiling - held:
                state = _get_cap_state_internal(cur, tenant, ceiling, currency, period)
                _record_cap_audit(cur, tenant, request_key, amount_cents, 'limit',
                                  ceiling, held, 0, ceiling, held, 0)
                return CapDecision('limit', state=state)

            now = int(__import__('time').time())
            _expect(cur, '''
                INSERT INTO cap_allocation
                (tenant_id, kind, period_start, currency, allocated_cents, request_key,
                 status, created_at, settled_at, actual_cents)
                VALUES (%s, 'infrastructure_gpt', %s, %s, %s, %s, 'held', %s, NULL, NULL)
                RETURNING request_key''',
                (tenant, period, currency, amount_cents, request_key, now), (request_key,))

            new_held = held + amount_cents
            state = CapState(ceiling, new_held, 0, ceiling - new_held, currency, period)
            _record_cap_audit(cur, tenant, request_key, amount_cents, 'RESERVE',
                              ceiling, held, 0, ceiling, new_held, 0)
        conn.commit()
        allocation = Allocation(tenant, 'infrastructure_gpt', period, currency,
                                amount_cents, request_key, 'held', now, None, None)
        return CapDecision('RESERVE', state=state, allocation=allocation)
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def settle_cap(conn, tenant: str, request_key: str, actual_cents: int, *, enabled: bool = True) -> CapDecision:
    """Settle a held allocation with actual measured cost. No estimates accepted."""
    if enabled is not True:
        return CapDecision('stopped')
    if not (_cap_label(tenant) and _cap_label(request_key)
            and type(actual_cents) is int and actual_cents >= 0):
        return CapDecision('invalid')
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            config = _row(cur, '''
                SELECT ceiling_cents, currency, period_start FROM cap_config WHERE tenant_id = %s''', (tenant,))
            if config is None:
                return CapDecision('cap_not_configured')
            ceiling, currency, period = config

            held_row = _row(cur, '''
                SELECT allocated_cents, status FROM cap_allocation
                WHERE tenant_id = %s AND request_key = %s''', (tenant, request_key))
            if held_row is None or held_row[1] != 'held':
                return CapDecision('no_open_hold')
            allocated, _ = held_row

            held_total = _row(cur, '''
                SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
                WHERE tenant_id = %s AND status = 'held''', (tenant,))[0]
            settled_total = _row(cur, '''
                SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
                WHERE tenant_id = %s AND status = 'settled''', (tenant,))[0]

            now = int(__import__('time').time())
            _expect(cur, '''
                UPDATE cap_allocation
                SET status = 'settled', settled_at = %s, actual_cents = %s
                WHERE tenant_id = %s AND request_key = %s
                RETURNING request_key''',
                (now, actual_cents, tenant, request_key), (request_key,))

            new_held = held_total - allocated
            new_settled = settled_total + actual_cents
            state = CapState(ceiling, new_held, new_settled, ceiling - new_held, currency, period)
            _record_cap_audit(cur, tenant, request_key, actual_cents, 'SETTLE',
                              ceiling, held_total, settled_total,
                              ceiling, new_held, new_settled)
        conn.commit()
        allocation = Allocation(tenant, 'infrastructure_gpt', period, currency,
                                allocated, request_key, 'settled', now, now, actual_cents)
        return CapDecision('SETTLE', state=state, allocation=allocation)
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def release_cap(conn, tenant: str, request_key: str, *, enabled: bool = True) -> CapDecision:
    """Release a held allocation without settlement (e.g., job cancelled)."""
    if enabled is not True:
        return CapDecision('stopped')
    if not (_cap_label(tenant) and _cap_label(request_key)):
        return CapDecision('invalid')
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            config = _row(cur, '''
                SELECT ceiling_cents, currency, period_start FROM cap_config WHERE tenant_id = %s''', (tenant,))
            if config is None:
                return CapDecision('cap_not_configured')
            ceiling, currency, period = config

            held_row = _row(cur, '''
                SELECT allocated_cents, status FROM cap_allocation
                WHERE tenant_id = %s AND request_key = %s''', (tenant, request_key))
            if held_row is None or held_row[1] != 'held':
                return CapDecision('no_open_hold')
            allocated, _ = held_row

            held_total = _row(cur, '''
                SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
                WHERE tenant_id = %s AND status = 'held''', (tenant,))[0]
            settled_total = _row(cur, '''
                SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
                WHERE tenant_id = %s AND status = 'settled''', (tenant,))[0]

            now = int(__import__('time').time())
            _expect(cur, '''
                UPDATE cap_allocation SET status = 'released'
                WHERE tenant_id = %s AND request_key = %s
                RETURNING request_key''', (tenant, request_key), (request_key,))

            new_held = held_total - allocated
            state = CapState(ceiling, new_held, settled_total, ceiling - new_held, currency, period)
            _record_cap_audit(cur, tenant, request_key, allocated, 'RELEASE',
                              ceiling, held_total, settled_total,
                              ceiling, new_held, settled_total)
        conn.commit()
        return CapDecision('RELEASE', state=state)
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def reject_cap(conn, tenant: str, request_key: str, reason: str, *, enabled: bool = True) -> CapDecision:
    """Explicitly reject a pending allocation request."""
    if enabled is not True:
        return CapDecision('stopped')
    if not (_cap_label(tenant) and _cap_label(request_key) and _cap_label(reason)):
        return CapDecision('invalid')
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            config = _row(cur, '''
                SELECT ceiling_cents, currency, period_start FROM cap_config WHERE tenant_id = %s''', (tenant,))
            if config is None:
                return CapDecision('cap_not_configured')
            ceiling, currency, period = config

            existing = _row(cur, '''
                SELECT status FROM cap_allocation WHERE tenant_id = %s AND request_key = %s''', (tenant, request_key))
            if existing is not None:
                return CapDecision('conflict')

            now = int(__import__('time').time())
            _expect(cur, '''
                INSERT INTO cap_allocation
                (tenant_id, kind, period_start, currency, allocated_cents, request_key,
                 status, created_at, settled_at, actual_cents)
                VALUES (%s, 'infrastructure_gpt', %s, %s, 0, %s, 'rejected', %s, NULL, NULL)
                RETURNING request_key''',
                (tenant, period, currency, request_key, now), (request_key,))

            held_total = _row(cur, '''
                SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
                WHERE tenant_id = %s AND status = 'held''', (tenant,))[0]
            settled_total = _row(cur, '''
                SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
                WHERE tenant_id = %s AND status = 'settled''', (tenant,))[0]

            state = CapState(ceiling, held_total, settled_total, ceiling - held_total, currency, period)
            _record_cap_audit(cur, tenant, request_key, 0, reason,
                              ceiling, held_total, settled_total,
                              ceiling, held_total, settled_total)
        conn.commit()
        return CapDecision(reason, state=state)
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def update_ceiling(conn, tenant: str, new_ceiling_cents: int, *, updated_by: str = 'owner', enabled: bool = True) -> Decision:
    """Owner updates the combined cap ceiling. Cannot lower below held + settled."""
    if enabled is not True:
        return Decision('stopped')
    if not (_cap_label(tenant) and type(new_ceiling_cents) is int and new_ceiling_cents >= 0
            and _cap_label(updated_by)):
        return Decision('invalid')
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)", (tenant,), (tenant,))
            config = _row(cur, '''
                SELECT ceiling_cents, currency, period_start, version FROM cap_config WHERE tenant_id = %s''', (tenant,))
            if config is None:
                return Decision('cap_not_configured')
            old_ceiling, currency, period, version = config

            held = _row(cur, '''
                SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
                WHERE tenant_id = %s AND status = 'held''', (tenant,))[0]
            settled = _row(cur, '''
                SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
                WHERE tenant_id = %s AND status = 'settled''', (tenant,))[0]

            if new_ceiling_cents < held + settled:
                return Decision('cannot_lower_below_committed')

            now = int(__import__('time').time())
            new_version = version + 1
            _expect(cur, '''
                UPDATE cap_config SET ceiling_cents = %s, version = %s, updated_at = %s, updated_by = %s
                WHERE tenant_id = %s
                RETURNING tenant_id''',
                (new_ceiling_cents, new_version, now, updated_by, tenant), (tenant,))

            _record_cap_audit(cur, tenant, None, new_ceiling_cents - old_ceiling, 'CEILING_CHANGE',
                              old_ceiling, held, settled, new_ceiling_cents, held, settled)
        conn.commit()
        return Decision('ceiling_updated', f'v{new_version}')
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def _get_cap_state_internal(cur, tenant, ceiling, currency, period):
    held = _row(cur, '''
        SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
        WHERE tenant_id = %s AND status = 'held''', (tenant,))[0]
    settled = _row(cur, '''
        SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
        WHERE tenant_id = %s AND status = 'settled''', (tenant,))[0]
    return CapState(ceiling, held, settled, ceiling - held, currency, period)


def _record_cap_audit(cur, tenant, request_key, amount, reason,
                      ceiling_before, allocated_before, settled_before,
                      ceiling_after, allocated_after, settled_after):
    now = int(__import__('time').time())
    _expect(cur, '''
        INSERT INTO cap_audit
        (tenant_id, kind, request_key, amount_cents, reason,
         ceiling_before, allocated_before, settled_before,
         ceiling_after, allocated_after, settled_after, timestamp)
        VALUES (%s, 'infrastructure_gpt', %s, %s, %s,
                %s, %s, %s, %s, %s, %s, %s)''',
        (tenant, request_key, amount, reason,
         ceiling_before, allocated_before, settled_before,
         ceiling_after, allocated_after, settled_after, now), (tenant,))
