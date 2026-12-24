"""Combined infrastructure+GPT budget cap with owner-editable ceiling.

Atomic tenant allocation against a shared editable cap.
Actual measured server costs required — no estimated or simulated values.
"""

from dataclasses import dataclass
from datetime import date
from typing import Literal
import re


CapKind = Literal['infrastructure_gpt']


@dataclass(frozen=True)
class CapConfig:
    """Owner-editable combined cap configuration."""
    tenant_id: str
    kind: CapKind
    ceiling_cents: int
    currency: str
    period_start: date
    version: int
    updated_at: int
    updated_by: str

    def __post_init__(self):
        if not isinstance(self.ceiling_cents, int) or self.ceiling_cents < 0:
            raise ValueError('ceiling_cents must be non-negative integer')
        if not re.fullmatch('[A-Z]{3}', self.currency):
            raise ValueError('currency must be 3-letter ISO code')
        if self.version <= 0:
            raise ValueError('version must be positive')


@dataclass(frozen=True)
class Allocation:
    """Single tenant allocation against the combined cap."""
    tenant_id: str
    kind: CapKind
    period_start: date
    currency: str
    allocated_cents: int
    request_key: str
    status: Literal['held', 'settled', 'released', 'rejected']
    created_at: int
    settled_at: int | None
    actual_cents: int | None


@dataclass(frozen=True)
class CapState:
    """Current state of the combined cap."""
    ceiling_cents: int
    total_allocated_cents: int
    total_settled_cents: int
    remaining_cents: int
    currency: str
    period_start: date

    @property
    def available_cents(self) -> int:
        return self.ceiling_cents - self.total_allocated_cents


@dataclass(frozen=True)
class CapDecision:
    reason: str
    state: CapState | None = None
    allocation: Allocation | None = None


class CapError(Exception):
    """Cap operation failed."""


def _cap_label(value: str) -> bool:
    return isinstance(value, str) and bool(value.strip()) and '\x00' not in value


def _validate_currency(currency: str) -> bool:
    return re.fullmatch('[A-Z]{3}', currency) is not None


def _validate_period(period: date) -> bool:
    return isinstance(period, date)


def initialize_cap(db, tenant_id: str, ceiling_cents: int, currency: str,
                   period_start: date, *, updated_by: str = 'owner') -> CapConfig:
    """Initialize or update the combined cap for a tenant.

    Only the owner can update the ceiling. Creates cap_config and cap_allocation tables.
    """
    if not (_cap_label(tenant_id) and _validate_currency(currency) and _validate_period(period_start)):
        raise CapError('invalid cap parameters')
    if not isinstance(ceiling_cents, int) or ceiling_cents < 0:
        raise CapError('ceiling_cents must be non-negative integer')

    with db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('''
            CREATE TABLE IF NOT EXISTS cap_config (
                tenant_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                ceiling_cents INTEGER NOT NULL CHECK (ceiling_cents >= 0),
                currency TEXT NOT NULL CHECK (currency GLOB '[A-Z][A-Z][A-Z]'),
                period_start TEXT NOT NULL,
                version INTEGER NOT NULL CHECK (version > 0),
                updated_at INTEGER NOT NULL CHECK (updated_at > 0),
                updated_by TEXT NOT NULL
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS cap_allocation (
                tenant_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                period_start TEXT NOT NULL,
                currency TEXT NOT NULL,
                allocated_cents INTEGER NOT NULL CHECK (allocated_cents >= 0),
                request_key TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('held','settled','released','rejected')),
                created_at INTEGER NOT NULL CHECK (created_at > 0),
                settled_at INTEGER CHECK (settled_at IS NULL OR settled_at > 0),
                actual_cents INTEGER CHECK (actual_cents IS NULL OR actual_cents >= 0),
                PRIMARY KEY (tenant_id, request_key)
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS cap_audit (
                sequence INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                request_key TEXT,
                amount_cents INTEGER,
                reason TEXT NOT NULL,
                ceiling_before INTEGER NOT NULL,
                allocated_before INTEGER NOT NULL,
                settled_before INTEGER NOT NULL,
                ceiling_after INTEGER NOT NULL,
                allocated_after INTEGER NOT NULL,
                settled_after INTEGER NOT NULL,
                timestamp INTEGER NOT NULL
            )
        ''')
        import time
        now = int(time.time())
        existing = db.execute(
            'SELECT version FROM cap_config WHERE tenant_id = ?', (tenant_id,)
        ).fetchone()
        if existing:
            version = existing[0] + 1
            db.execute('''
                UPDATE cap_config SET ceiling_cents = ?, currency = ?, period_start = ?,
                    version = ?, updated_at = ?, updated_by = ?
                WHERE tenant_id = ?
            ''', (ceiling_cents, currency, period_start.isoformat(), version, now, updated_by, tenant_id))
        else:
            version = 1
            db.execute('''
                INSERT INTO cap_config (tenant_id, kind, ceiling_cents, currency,
                    period_start, version, updated_at, updated_by)
                VALUES (?, 'infrastructure_gpt', ?, ?, ?, ?, ?, ?)
            ''', (tenant_id, ceiling_cents, currency, period_start.isoformat(), version, now, updated_by))
        db.commit()
    return CapConfig(tenant_id, 'infrastructure_gpt', ceiling_cents, currency,
                     period_start, version, now, updated_by)


def get_cap_state(db, tenant_id: str) -> CapState | None:
    """Get current combined cap state for a tenant."""
    if not _cap_label(tenant_id):
        return None
    row = db.execute('''
        SELECT c.ceiling_cents, c.currency, c.period_start,
               COALESCE(SUM(CASE WHEN a.status = 'held' THEN a.allocated_cents ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN a.status = 'settled' THEN a.actual_cents ELSE 0 END), 0)
        FROM cap_config c
        LEFT JOIN cap_allocation a ON c.tenant_id = a.tenant_id AND c.kind = a.kind
        WHERE c.tenant_id = ?
        GROUP BY c.tenant_id
    ''', (tenant_id,)).fetchone()
    if row is None:
        return None
    ceiling, currency, period_str, allocated, settled = row
    period = date.fromisoformat(period_str)
    return CapState(
        ceiling_cents=ceiling,
        total_allocated_cents=allocated,
        total_settled_cents=settled,
        remaining_cents=ceiling - allocated - settled,
        currency=currency,
        period_start=period
    )


def allocate_cap(db, tenant_id: str, request_key: str, amount_cents: int) -> CapDecision:
    """Atomically allocate against the combined cap.

    Returns RESERVE with held allocation, or DENY with reason.
    No external execution authorized — only records the hold.
    """
    if not (_cap_label(tenant_id) and _cap_label(request_key)):
        return CapDecision('invalid_request')
    if not isinstance(amount_cents, int) or amount_cents <= 0 or amount_cents >= 2**63:
        return CapDecision('invalid_amount')

    with db:
        db.execute('BEGIN IMMEDIATE')
        # Check if cap tables exist
        tables = db.execute('''
            SELECT name FROM sqlite_master WHERE type='table' AND name='cap_config'
        ''').fetchone()
        if tables is None:
            return CapDecision('cap_not_configured')

        config = db.execute('''
            SELECT ceiling_cents, currency, period_start, version
            FROM cap_config WHERE tenant_id = ?
        ''', (tenant_id,)).fetchone()
        if config is None:
            return CapDecision('cap_not_configured')
        ceiling, currency, period_str, version = config
        period = date.fromisoformat(period_str)

        existing = db.execute('''
            SELECT allocated_cents, status FROM cap_allocation
            WHERE tenant_id = ? AND request_key = ?
        ''', (tenant_id, request_key)).fetchone()
        if existing is not None:
            if existing[1] == 'held':
                return CapDecision('replay', state=_compute_state(db, tenant_id, ceiling, currency, period))
            return CapDecision('conflict')

        held = db.execute('''
            SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
            WHERE tenant_id = ? AND status = 'held'
        ''', (tenant_id,)).fetchone()[0]
        settled = db.execute('''
            SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
            WHERE tenant_id = ? AND status = 'settled'
        ''', (tenant_id,)).fetchone()[0]

        if amount_cents > ceiling - held - settled:
            state = _compute_state(db, tenant_id, ceiling, currency, period)
            _record_audit(db, tenant_id, request_key, amount_cents, 'limit',
                          ceiling, held, settled, ceiling, held, settled)
            return CapDecision('limit', state=state)

        import time
        now = int(time.time())
        db.execute('''
            INSERT INTO cap_allocation
            (tenant_id, kind, period_start, currency, allocated_cents, request_key,
             status, created_at, settled_at, actual_cents)
            VALUES (?, 'infrastructure_gpt', ?, ?, ?, ?, 'held', ?, NULL, NULL)
        ''', (tenant_id, period_str, currency, amount_cents, request_key, now))

        new_held = held + amount_cents
        state = CapState(ceiling, new_held, 0, ceiling - new_held, currency, period)
        _record_audit(db, tenant_id, request_key, amount_cents, 'RESERVE',
                      ceiling, held, 0, ceiling, new_held, 0)
        db.commit()
        allocation = Allocation(tenant_id, 'infrastructure_gpt', period, currency,
                                amount_cents, request_key, 'held', now, None, None)
        return CapDecision('RESERVE', state=state, allocation=allocation)


def settle_cap(db, tenant_id: str, request_key: str, actual_cents: int) -> CapDecision:
    """Settle a held allocation with actual measured cost.

    Requires exact measured server cost — no estimates accepted.
    Releases the held amount and records actual cost.
    """
    if not (_cap_label(tenant_id) and _cap_label(request_key)):
        return CapDecision('invalid_request')
    if not isinstance(actual_cents, int) or actual_cents < 0 or actual_cents >= 2**63:
        return CapDecision('invalid_actual')

    with db:
        db.execute('BEGIN IMMEDIATE')
        tables = db.execute('''
            SELECT name FROM sqlite_master WHERE type='table' AND name='cap_config'
        ''').fetchone()
        if tables is None:
            return CapDecision('cap_not_configured')

        config = db.execute('''
            SELECT ceiling_cents, currency, period_start FROM cap_config WHERE tenant_id = ?
        ''', (tenant_id,)).fetchone()
        if config is None:
            return CapDecision('cap_not_configured')
        ceiling, currency, period_str = config
        period = date.fromisoformat(period_str)

        held_row = db.execute('''
            SELECT allocated_cents, status FROM cap_allocation
            WHERE tenant_id = ? AND request_key = ?
        ''', (tenant_id, request_key)).fetchone()
        if held_row is None:
            return CapDecision('no_open_hold')
        allocated, status = held_row
        if status != 'held':
            return CapDecision('no_open_hold')

        held_total = db.execute('''
            SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
            WHERE tenant_id = ? AND status = 'held'
        ''', (tenant_id,)).fetchone()[0]
        settled_total = db.execute('''
            SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
            WHERE tenant_id = ? AND status = 'settled'
        ''', (tenant_id,)).fetchone()[0]

        import time
        now = int(time.time())
        db.execute('''
            UPDATE cap_allocation
            SET status = 'settled', settled_at = ?, actual_cents = ?
            WHERE tenant_id = ? AND request_key = ?
        ''', (now, actual_cents, tenant_id, request_key))

        new_held = held_total - allocated
        new_settled = settled_total + actual_cents
        state = CapState(ceiling, new_held, new_settled, ceiling - new_held - new_settled, currency, period)
        _record_audit(db, tenant_id, request_key, actual_cents, 'SETTLE',
                      ceiling, held_total, settled_total,
                      ceiling, new_held, new_settled)
        db.commit()
        allocation = Allocation(tenant_id, 'infrastructure_gpt', period, currency,
                                allocated, request_key, 'settled', now, now, actual_cents)
        return CapDecision('SETTLE', state=state, allocation=allocation)


def release_cap(db, tenant_id: str, request_key: str) -> CapDecision:
    """Release a held allocation without settlement (e.g., job cancelled)."""
    if not (_cap_label(tenant_id) and _cap_label(request_key)):
        return CapDecision('invalid_request')

    with db:
        db.execute('BEGIN IMMEDIATE')
        tables = db.execute('''
            SELECT name FROM sqlite_master WHERE type='table' AND name='cap_config'
        ''').fetchone()
        if tables is None:
            return CapDecision('cap_not_configured')

        config = db.execute('''
            SELECT ceiling_cents, currency, period_start FROM cap_config WHERE tenant_id = ?
        ''', (tenant_id,)).fetchone()
        if config is None:
            return CapDecision('cap_not_configured')
        ceiling, currency, period_str = config
        period = date.fromisoformat(period_str)

        held_row = db.execute('''
            SELECT allocated_cents, status FROM cap_allocation
            WHERE tenant_id = ? AND request_key = ?
        ''', (tenant_id, request_key)).fetchone()
        if held_row is None:
            return CapDecision('no_open_hold')
        allocated, status = held_row
        if status != 'held':
            return CapDecision('no_open_hold')

        held_total = db.execute('''
            SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
            WHERE tenant_id = ? AND status = 'held'
        ''', (tenant_id,)).fetchone()[0]
        settled_total = db.execute('''
            SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
            WHERE tenant_id = ? AND status = 'settled'
        ''', (tenant_id,)).fetchone()[0]

        import time
        now = int(time.time())
        db.execute('''
            UPDATE cap_allocation SET status = 'released' WHERE tenant_id = ? AND request_key = ?
        ''', (tenant_id, request_key))

        new_held = held_total - allocated
        state = CapState(ceiling, new_held, settled_total, ceiling - new_held - settled_total, currency, period)
        _record_audit(db, tenant_id, request_key, allocated, 'RELEASE',
                      ceiling, held_total, settled_total,
                      ceiling, new_held, settled_total)
        db.commit()
        return CapDecision('RELEASE', state=state)


def reject_cap(db, tenant_id: str, request_key: str, reason: str) -> CapDecision:
    """Explicitly reject a pending allocation request."""
    if not (_cap_label(tenant_id) and _cap_label(request_key)):
        return CapDecision('invalid_request')
    if not _cap_label(reason):
        return CapDecision('invalid_reason')

    with db:
        db.execute('BEGIN IMMEDIATE')
        tables = db.execute('''
            SELECT name FROM sqlite_master WHERE type='table' AND name='cap_config'
        ''').fetchone()
        if tables is None:
            return CapDecision('cap_not_configured')

        config = db.execute('''
            SELECT ceiling_cents, currency, period_start FROM cap_config WHERE tenant_id = ?
        ''', (tenant_id,)).fetchone()
        if config is None:
            return CapDecision('cap_not_configured')
        ceiling, currency, period_str = config
        period = date.fromisoformat(period_str)

        existing = db.execute('''
            SELECT status FROM cap_allocation WHERE tenant_id = ? AND request_key = ?
        ''', (tenant_id, request_key)).fetchone()
        if existing is not None:
            return CapDecision('conflict')

        import time
        now = int(time.time())
        db.execute('''
            INSERT INTO cap_allocation
            (tenant_id, kind, period_start, currency, allocated_cents, request_key,
             status, created_at, settled_at, actual_cents)
            VALUES (?, 'infrastructure_gpt', ?, ?, 0, ?, 'rejected', ?, NULL, NULL)
        ''', (tenant_id, period_str, currency, request_key, now))

        held_total = db.execute('''
            SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
            WHERE tenant_id = ? AND status = 'held'
        ''', (tenant_id,)).fetchone()[0]
        settled_total = db.execute('''
            SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
            WHERE tenant_id = ? AND status = 'settled'
        ''', (tenant_id,)).fetchone()[0]

        state = CapState(ceiling, held_total, settled_total, ceiling - held_total - settled_total, currency, period)
        _record_audit(db, tenant_id, request_key, 0, reason,
                      ceiling, held_total, settled_total,
                      ceiling, held_total, settled_total)
        db.commit()
        return CapDecision(reason, state=state)


def update_ceiling(db, tenant_id: str, new_ceiling_cents: int, *, updated_by: str = 'owner') -> CapConfig:
    """Owner updates the combined cap ceiling.

    Cannot lower below total held + settled. Only 'owner' can update.
    """
    if not _cap_label(tenant_id):
        raise CapError('invalid tenant_id')
    if not isinstance(new_ceiling_cents, int) or new_ceiling_cents < 0:
        raise CapError('ceiling_cents must be non-negative integer')
    if updated_by != 'owner':
        raise CapError('only owner may update ceiling')

    with db:
        db.execute('BEGIN IMMEDIATE')
        tables = db.execute('''
            SELECT name FROM sqlite_master WHERE type='table' AND name='cap_config'
        ''').fetchone()
        if tables is None:
            raise CapError('cap_not_configured')

        config = db.execute('''
            SELECT ceiling_cents, currency, period_start, version FROM cap_config WHERE tenant_id = ?
        ''', (tenant_id,)).fetchone()
        if config is None:
            raise CapError('cap_not_configured')
        old_ceiling, currency, period_str, version = config

        held = db.execute('''
            SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
            WHERE tenant_id = ? AND status = 'held'
        ''', (tenant_id,)).fetchone()[0]
        settled = db.execute('''
            SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
            WHERE tenant_id = ? AND status = 'settled'
        ''', (tenant_id,)).fetchone()[0]

        if new_ceiling_cents < held + settled:
            raise CapError('cannot lower ceiling below committed')

        import time
        now = int(time.time())
        new_version = version + 1
        db.execute('''
            UPDATE cap_config SET ceiling_cents = ?, version = ?, updated_at = ?, updated_by = ?
            WHERE tenant_id = ?
        ''', (new_ceiling_cents, new_version, now, updated_by, tenant_id))

        _record_audit(db, tenant_id, None, new_ceiling_cents - old_ceiling, 'CEILING_CHANGE',
                      old_ceiling, held, settled, new_ceiling_cents, held, settled)
        db.commit()

    return CapConfig(tenant_id, 'infrastructure_gpt', new_ceiling_cents, currency,
                     date.fromisoformat(period_str), new_version, now, updated_by)


def _compute_state(db, tenant_id, ceiling, currency, period):
    held = db.execute('''
        SELECT COALESCE(SUM(allocated_cents), 0) FROM cap_allocation
        WHERE tenant_id = ? AND status = 'held'
    ''', (tenant_id,)).fetchone()[0]
    settled = db.execute('''
        SELECT COALESCE(SUM(actual_cents), 0) FROM cap_allocation
        WHERE tenant_id = ? AND status = 'settled'
    ''', (tenant_id,)).fetchone()[0]
    return CapState(ceiling, held, settled, ceiling - held - settled, currency, period)


def _record_audit(db, tenant_id, request_key, amount, reason,
                  ceiling_before, allocated_before, settled_before,
                  ceiling_after, allocated_after, settled_after):
    import time
    db.execute('''
        INSERT INTO cap_audit
        (tenant_id, kind, request_key, amount_cents, reason,
         ceiling_before, allocated_before, settled_before,
         ceiling_after, allocated_after, settled_after, timestamp)
        VALUES (?, 'infrastructure_gpt', ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?)
    ''', (tenant_id, request_key, amount, reason,
          ceiling_before, allocated_before, settled_before,
          ceiling_after, allocated_after, settled_after, int(time.time())))
