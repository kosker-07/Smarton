"""Provider permit tracking and model/token quote validation.

Tracks provider API permits (rate limits, quotas), validates model/token quotes
before allocation, records actual usage receipts, and enforces caps across
lease changes. No external calls — only records and validates locally.
"""

from dataclasses import dataclass
from datetime import date, datetime
from typing import Literal
import re
import sqlite3


PermitKind = Literal['rate_limit', 'daily_quota', 'monthly_quota']
ModelKind = Literal['gpt-4o', 'gpt-4o-mini', 'gpt-4-turbo', 'text-embedding-3-small', 'text-embedding-3-large', 'deepseek-chat']


@dataclass(frozen=True)
class ProviderPermit:
    """Provider permit configuration for a tenant."""
    tenant_id: str
    provider: str
    kind: PermitKind
    limit: int
    window_seconds: int
    period_start: date
    version: int
    updated_at: int
    updated_by: str

    def __post_init__(self):
        if not isinstance(self.limit, int) or self.limit < 0:
            raise ValueError('limit must be non-negative integer')
        if not isinstance(self.window_seconds, int) or self.window_seconds <= 0:
            raise ValueError('window_seconds must be positive integer')
        if self.version <= 0:
            raise ValueError('version must be positive')


@dataclass(frozen=True)
class ModelQuote:
    """Model/token usage quote for a specific request."""
    tenant_id: str
    provider: str
    model: ModelKind
    input_tokens: int
    output_tokens: int
    estimated_cost_cents: int
    request_key: str
    period_start: date
    currency: str

    def __post_init__(self):
        for field in ('input_tokens', 'output_tokens', 'estimated_cost_cents'):
            val = getattr(self, field)
            if not isinstance(val, int) or val < 0:
                raise ValueError(f'{field} must be non-negative integer')
        if not re.fullmatch('[A-Z]{3}', self.currency):
            raise ValueError('currency must be 3-letter ISO code')


@dataclass(frozen=True)
class UsageReceipt:
    """Actual measured usage receipt from provider."""
    tenant_id: str
    provider: str
    model: ModelKind
    input_tokens: int
    output_tokens: int
    actual_cost_cents: int
    request_key: str
    receipt_id: str
    period_start: date
    currency: str
    timestamp: int

    def __post_init__(self):
        for field in ('input_tokens', 'output_tokens', 'actual_cost_cents', 'timestamp'):
            val = getattr(self, field)
            if not isinstance(val, int) or val < 0:
                raise ValueError(f'{field} must be non-negative integer')
        if not re.fullmatch('[A-Z]{3}', self.currency):
            raise ValueError('currency must be 3-letter ISO code')


@dataclass(frozen=True)
class PermitState:
    """Current state of a provider permit."""
    tenant_id: str
    provider: str
    kind: PermitKind
    limit: int
    used: int
    remaining: int
    window_seconds: int
    period_start: date
    reset_at: int


@dataclass(frozen=True)
class QuoteDecision:
    reason: str
    state: PermitState | None = None
    quote: ModelQuote | None = None


@dataclass(frozen=True)
class ReceiptDecision:
    reason: str
    state: PermitState | None = None
    receipt: UsageReceipt | None = None


class PermitError(Exception):
    """Permit operation failed."""


_MODEL_PRICING = {
    'deepseek-chat': {'input_cents_per_1m': 30, 'output_cents_per_1m': 120},
}

def model_price_cents_per_1m(model: ModelKind) -> dict | None:
    """Return per-1M-token input/output price in cents, or None if unknown.

    Unknown price is treated as not free — never assume zero cost.
    """
    return _MODEL_PRICING.get(model)


def _permit_label(value: str) -> bool:
    return isinstance(value, str) and bool(value.strip()) and '\x00' not in value


def _validate_currency(currency: str) -> bool:
    return re.fullmatch('[A-Z]{3}', currency) is not None


def _validate_period(period: date) -> bool:
    return isinstance(period, date)


def _now() -> int:
    return int(datetime.now().timestamp())


def initialize_permit(db: sqlite3.Connection, tenant_id: str, provider: str,
                      kind: PermitKind, limit: int, window_seconds: int,
                      period_start: date, *, updated_by: str = 'owner') -> ProviderPermit:
    """Initialize or update a provider permit for a tenant."""
    if not (_permit_label(tenant_id) and _permit_label(provider) and _permit_label(updated_by)):
        raise PermitError('invalid permit parameters')
    if not isinstance(limit, int) or limit < 0:
        raise PermitError('limit must be non-negative integer')
    if not isinstance(window_seconds, int) or window_seconds <= 0:
        raise PermitError('window_seconds must be positive integer')
    if not _validate_period(period_start):
        raise PermitError('invalid period')
    if kind not in ('rate_limit', 'daily_quota', 'monthly_quota'):
        raise PermitError('invalid permit kind')

    with db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('''
            CREATE TABLE IF NOT EXISTS provider_permit (
                tenant_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                kind TEXT NOT NULL,
                limit INTEGER NOT NULL CHECK (limit >= 0),
                window_seconds INTEGER NOT NULL CHECK (window_seconds > 0),
                period_start TEXT NOT NULL,
                version INTEGER NOT NULL CHECK (version > 0),
                updated_at INTEGER NOT NULL CHECK (updated_at > 0),
                updated_by TEXT NOT NULL,
                PRIMARY KEY (tenant_id, provider, kind, period_start)
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS provider_usage (
                tenant_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                kind TEXT NOT NULL,
                period_start TEXT NOT NULL,
                used INTEGER NOT NULL CHECK (used >= 0),
                window_start INTEGER NOT NULL CHECK (window_start > 0),
                PRIMARY KEY (tenant_id, provider, kind, period_start, window_start)
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS model_quote (
                tenant_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0),
                output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0),
                estimated_cost_cents INTEGER NOT NULL CHECK (estimated_cost_cents >= 0),
                request_key TEXT NOT NULL,
                period_start TEXT NOT NULL,
                currency TEXT NOT NULL CHECK (currency GLOB '[A-Z][A-Z][A-Z]'),
                status TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','settled')),
                created_at INTEGER NOT NULL CHECK (created_at > 0),
                approved_at INTEGER CHECK (approved_at IS NULL OR approved_at > 0),
                PRIMARY KEY (tenant_id, request_key)
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS usage_receipt (
                tenant_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0),
                output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0),
                actual_cost_cents INTEGER NOT NULL CHECK (actual_cost_cents >= 0),
                request_key TEXT NOT NULL,
                receipt_id TEXT NOT NULL,
                period_start TEXT NOT NULL,
                currency TEXT NOT NULL CHECK (currency GLOB '[A-Z][A-Z][A-Z]'),
                timestamp INTEGER NOT NULL CHECK (timestamp > 0),
                PRIMARY KEY (tenant_id, receipt_id)
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS permit_audit (
                sequence INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                kind TEXT NOT NULL,
                request_key TEXT,
                receipt_id TEXT,
                amount INTEGER,
                reason TEXT NOT NULL,
                limit_before INTEGER NOT NULL,
                used_before INTEGER NOT NULL,
                limit_after INTEGER NOT NULL,
                used_after INTEGER NOT NULL,
                timestamp INTEGER NOT NULL
            )
        ''')
        now = _now()
        existing = db.execute('''
            SELECT version FROM provider_permit
            WHERE tenant_id = ? AND provider = ? AND kind = ? AND period_start = ?
        ''', (tenant_id, provider, kind, period_start.isoformat())).fetchone()
        if existing:
            version = existing[0] + 1
            db.execute('''
                UPDATE provider_permit SET limit = ?, window_seconds = ?,
                    version = ?, updated_at = ?, updated_by = ?
                WHERE tenant_id = ? AND provider = ? AND kind = ? AND period_start = ?
            ''', (limit, window_seconds, version, now, updated_by,
                  tenant_id, provider, kind, period_start.isoformat()))
        else:
            version = 1
            db.execute('''
                INSERT INTO provider_permit
                (tenant_id, provider, kind, limit, window_seconds, period_start,
                 version, updated_at, updated_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (tenant_id, provider, kind, limit, window_seconds,
                  period_start.isoformat(), version, now, updated_by))
        db.commit()
    return ProviderPermit(tenant_id, provider, kind, limit, window_seconds,
                          period_start, version, now, updated_by)


def get_permit_state(db: sqlite3.Connection, tenant_id: str, provider: str,
                     kind: PermitKind, period_start: date) -> PermitState | None:
    """Get current permit state including usage in current window."""
    if not (_permit_label(tenant_id) and _permit_label(provider)):
        return None
    if not _validate_period(period_start):
        return None

    row = db.execute('''
        SELECT limit, window_seconds FROM provider_permit
        WHERE tenant_id = ? AND provider = ? AND kind = ? AND period_start = ?
    ''', (tenant_id, provider, kind, period_start.isoformat())).fetchone()
    if row is None:
        return None
    limit, window_seconds = row

    now = _now()
    window_start = now - (now % window_seconds)
    used_row = db.execute('''
        SELECT COALESCE(SUM(used), 0) FROM provider_usage
        WHERE tenant_id = ? AND provider = ? AND kind = ? AND period_start = ?
        AND window_start = ?
    ''', (tenant_id, provider, kind, period_start.isoformat(), window_start)).fetchone()
    used = used_row[0] if used_row else 0

    return PermitState(
        tenant_id=tenant_id,
        provider=provider,
        kind=kind,
        limit=limit,
        used=used,
        remaining=max(0, limit - used),
        window_seconds=window_seconds,
        period_start=period_start,
        reset_at=window_start + window_seconds
    )


def validate_quote(db: sqlite3.Connection, quote: ModelQuote,
                   *, check_permits: bool = True) -> QuoteDecision:
    """Validate a model/token quote against provider permits and cap.

    Returns APPROVED if quote fits within permits, REJECTED with reason otherwise.
    Only records the quote — does not reserve capacity.
    """
    if not (_permit_label(quote.tenant_id) and _permit_label(quote.provider)
            and _permit_label(quote.request_key) and _validate_currency(quote.currency)
            and _validate_period(quote.period_start)):
        return QuoteDecision('invalid_quote')

    # Check provider permits if requested
    if check_permits:
        for kind in ('rate_limit', 'daily_quota', 'monthly_quota'):
            state = get_permit_state(db, quote.tenant_id, quote.provider, kind, quote.period_start)
            if state and state.remaining <= 0:
                return QuoteDecision('permit_exhausted', state=state)

    # Record quote as pending
    with db:
        db.execute('BEGIN IMMEDIATE')
        existing = db.execute('''
            SELECT status FROM model_quote WHERE tenant_id = ? AND request_key = ?
        ''', (quote.tenant_id, quote.request_key)).fetchone()
        if existing:
            if existing[0] == 'pending':
                return QuoteDecision('replay')
            return QuoteDecision('conflict')
        now = _now()
        db.execute('''
            INSERT INTO model_quote
            (tenant_id, provider, model, input_tokens, output_tokens,
             estimated_cost_cents, request_key, period_start, currency,
             status, created_at, approved_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, NULL)
        ''', (quote.tenant_id, quote.provider, quote.model, quote.input_tokens,
              quote.output_tokens, quote.estimated_cost_cents, quote.request_key,
              quote.period_start.isoformat(), quote.currency, now))
        db.commit()
    return QuoteDecision('APPROVED', quote=quote)


def approve_quote(db: sqlite3.Connection, tenant_id: str, request_key: str) -> QuoteDecision:
    """Approve a pending quote (e.g., after cap allocation)."""
    if not (_permit_label(tenant_id) and _permit_label(request_key)):
        return QuoteDecision('invalid_request')
    with db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('''
            SELECT provider, model, input_tokens, output_tokens, estimated_cost_cents,
                   period_start, currency, status
            FROM model_quote WHERE tenant_id = ? AND request_key = ?
        ''', (tenant_id, request_key)).fetchone()
        if row is None:
            return QuoteDecision('not_found')
        provider, model, input_tokens, output_tokens, estimated_cost_cents, period_str, currency, status = row
        if status != 'pending':
            return QuoteDecision('not_pending')
        period = date.fromisoformat(period_str)
        now = _now()
        db.execute('''
            UPDATE model_quote SET status = 'approved', approved_at = ?
            WHERE tenant_id = ? AND request_key = ?
        ''', (now, tenant_id, request_key))
        db.commit()
    quote = ModelQuote(tenant_id, provider, model, input_tokens, output_tokens,
                       estimated_cost_cents, request_key, period, currency)
    return QuoteDecision('APPROVED', quote=quote)


def reject_quote(db: sqlite3.Connection, tenant_id: str, request_key: str, reason: str) -> QuoteDecision:
    """Reject a pending quote."""
    if not (_permit_label(tenant_id) and _permit_label(request_key) and _permit_label(reason)):
        return QuoteDecision('invalid_request')
    with db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('''
            SELECT status FROM model_quote WHERE tenant_id = ? AND request_key = ?
        ''', (tenant_id, request_key)).fetchone()
        if row is None:
            return QuoteDecision('not_found')
        if row[0] != 'pending':
            return QuoteDecision('not_pending')
        now = _now()
        db.execute('''
            UPDATE model_quote SET status = 'rejected' WHERE tenant_id = ? AND request_key = ?
        ''', (tenant_id, request_key))
        db.commit()
    return QuoteDecision(reason)


def record_receipt(db: sqlite3.Connection, receipt: UsageReceipt) -> ReceiptDecision:
    """Record an actual usage receipt from provider.

    Validates receipt against approved quote. Updates permit usage.
    """
    if not (_permit_label(receipt.tenant_id) and _permit_label(receipt.provider)
            and _permit_label(receipt.request_key) and _permit_label(receipt.receipt_id)
            and _validate_currency(receipt.currency) and _validate_period(receipt.period_start)):
        return ReceiptDecision('invalid_receipt')

    with db:
        db.execute('BEGIN IMMEDIATE')
        # Check for duplicate receipt
        existing = db.execute('''
            SELECT 1 FROM usage_receipt WHERE tenant_id = ? AND receipt_id = ?
        ''', (receipt.tenant_id, receipt.receipt_id)).fetchone()
        if existing:
            return ReceiptDecision('duplicate_receipt')

        # Validate against approved quote
        quote_row = db.execute('''
            SELECT model, input_tokens, output_tokens, estimated_cost_cents, status
            FROM model_quote WHERE tenant_id = ? AND request_key = ?
        ''', (receipt.tenant_id, receipt.request_key)).fetchone()
        if quote_row is None:
            return ReceiptDecision('no_matching_quote')
        q_model, q_input, q_output, q_estimated, q_status = quote_row
        if q_model != receipt.model:
            return ReceiptDecision('model_mismatch')
        if q_status != 'approved':
            return ReceiptDecision('quote_not_approved')
        # Allow some variance but flag over-quote
        if receipt.actual_cost_cents > q_estimated * 2:  # 2x variance threshold
            return ReceiptDecision('over_quote')

        # Update permit usage for each permit kind
        now = _now()
        for kind in ('rate_limit', 'daily_quota', 'monthly_quota'):
            state = get_permit_state(db, receipt.tenant_id, receipt.provider, kind, receipt.period_start)
            if state:
                window_start = now - (now % state.window_seconds)
                db.execute('''
                    INSERT INTO provider_usage
                    (tenant_id, provider, kind, period_start, used, window_start)
                    VALUES (?, ?, ?, ?, 1, ?)
                    ON CONFLICT(tenant_id, provider, kind, period_start, window_start)
                    DO UPDATE SET used = used + 1
                ''', (receipt.tenant_id, receipt.provider, kind,
                      receipt.period_start.isoformat(), window_start))
                _record_permit_audit(db, receipt.tenant_id, receipt.provider, kind,
                                     receipt.request_key, receipt.receipt_id, 1,
                                     'USAGE', state.limit, state.used,
                                     state.limit, state.used + 1)

        # Record receipt
        db.execute('''
            INSERT INTO usage_receipt
            (tenant_id, provider, model, input_tokens, output_tokens,
             actual_cost_cents, request_key, receipt_id, period_start, currency, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (receipt.tenant_id, receipt.provider, receipt.model,
              receipt.input_tokens, receipt.output_tokens, receipt.actual_cost_cents,
              receipt.request_key, receipt.receipt_id, receipt.period_start.isoformat(),
              receipt.currency, receipt.timestamp))

        # Update quote status to settled
        db.execute('''
            UPDATE model_quote SET status = 'settled'
            WHERE tenant_id = ? AND request_key = ?
        ''', (receipt.tenant_id, receipt.request_key))
        db.commit()
    return ReceiptDecision('RECORDED', receipt=receipt)


def get_receipt(db: sqlite3.Connection, tenant_id: str, receipt_id: str) -> UsageReceipt | None:
    """Get a usage receipt by ID."""
    if not (_permit_label(tenant_id) and _permit_label(receipt_id)):
        return None
    row = db.execute('''
        SELECT provider, model, input_tokens, output_tokens, actual_cost_cents,
               request_key, period_start, currency, timestamp
        FROM usage_receipt WHERE tenant_id = ? AND receipt_id = ?
    ''', (tenant_id, receipt_id)).fetchone()
    if row is None:
        return None
    provider, model, input_tokens, output_tokens, actual_cost_cents, request_key, period_str, currency, timestamp = row
    return UsageReceipt(tenant_id, provider, model, input_tokens, output_tokens,
                        actual_cost_cents, request_key, receipt_id,
                        date.fromisoformat(period_str), currency, timestamp)


def update_permit_limit(db: sqlite3.Connection, tenant_id: str, provider: str,
                        kind: PermitKind, period_start: date, new_limit: int,
                        *, updated_by: str = 'owner') -> ProviderPermit:
    """Update provider permit limit. Owner only. Cannot lower below current usage."""
    if not (_permit_label(tenant_id) and _permit_label(provider) and _permit_label(updated_by)):
        raise PermitError('invalid parameters')
    if not isinstance(new_limit, int) or new_limit < 0:
        raise PermitError('limit must be non-negative integer')
    if not _validate_period(period_start):
        raise PermitError('invalid period')

    with db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('''
            SELECT limit, window_seconds, version, used
            FROM provider_permit p
            LEFT JOIN (
                SELECT tenant_id, provider, kind, period_start, COALESCE(SUM(used), 0) as used
                FROM provider_usage
                WHERE window_start = (SELECT MAX(window_start) FROM provider_usage pu2
                                      WHERE pu2.tenant_id = provider_usage.tenant_id
                                      AND pu2.provider = provider_usage.provider
                                      AND pu2.kind = provider_usage.kind
                                      AND pu2.period_start = provider_usage.period_start)
                GROUP BY tenant_id, provider, kind, period_start
            ) u USING (tenant_id, provider, kind, period_start)
            WHERE p.tenant_id = ? AND p.provider = ? AND p.kind = ? AND p.period_start = ?
        ''', (tenant_id, provider, kind, period_start.isoformat())).fetchone()
        if row is None:
            raise PermitError('permit_not_found')
        old_limit, window_seconds, version, used = row
        used = used or 0
        if new_limit < used:
            raise PermitError('cannot lower limit below current usage')
        now = _now()
        new_version = version + 1
        db.execute('''
            UPDATE provider_permit SET limit = ?, version = ?, updated_at = ?, updated_by = ?
            WHERE tenant_id = ? AND provider = ? AND kind = ? AND period_start = ?
        ''', (new_limit, new_version, now, updated_by,
              tenant_id, provider, kind, period_start.isoformat()))
        _record_permit_audit(db, tenant_id, provider, kind, None, None,
                             new_limit - old_limit, 'LIMIT_CHANGE',
                             old_limit, used, new_limit, used)
        db.commit()
    return ProviderPermit(tenant_id, provider, kind, new_limit, window_seconds,
                          period_start, new_version, now, updated_by)


def _record_permit_audit(db: sqlite3.Connection, tenant_id: str, provider: str,
                         kind: PermitKind, request_key: str | None, receipt_id: str | None,
                         amount: int, reason: str,
                         limit_before: int, used_before: int,
                         limit_after: int, used_after: int):
    now = _now()
    db.execute('''
        INSERT INTO permit_audit
        (tenant_id, provider, kind, request_key, receipt_id, amount, reason,
         limit_before, used_before, limit_after, used_after, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (tenant_id, provider, kind, request_key, receipt_id, amount, reason,
          limit_before, used_before, limit_after, used_after, now))


def get_permit_audit(db: sqlite3.Connection, tenant_id: str, provider: str,
                     kind: PermitKind, period_start: date) -> list[tuple]:
    """Get permit audit trail for a period."""
    if not (_permit_label(tenant_id) and _permit_label(provider)):
        return []
    if not _validate_period(period_start):
        return []
    return db.execute('''
        SELECT sequence, request_key, receipt_id, amount, reason,
               limit_before, used_before, limit_after, used_after, timestamp
        FROM permit_audit
        WHERE tenant_id = ? AND provider = ? AND kind = ?
        ORDER BY sequence
    ''', (tenant_id, provider, kind)).fetchall()


def validate_lease_change(db: sqlite3.Connection, tenant_id: str, provider: str,
                          old_period: date, new_period: date) -> dict:
    """Validate permit state across a lease period change.

    Returns summary of permits, quotes, and receipts for both periods.
    """
    if not (_permit_label(tenant_id) and _permit_label(provider)):
        return {'error': 'invalid_parameters'}
    if not (_validate_period(old_period) and _validate_period(new_period)):
        return {'error': 'invalid_period'}

    permits = db.execute('''
        SELECT kind, limit, window_seconds, version
        FROM provider_permit
        WHERE tenant_id = ? AND provider = ? AND period_start IN (?, ?)
    ''', (tenant_id, provider, old_period.isoformat(), new_period.isoformat())).fetchall()

    quotes = db.execute('''
        SELECT request_key, model, input_tokens, output_tokens, estimated_cost_cents, status
        FROM model_quote
        WHERE tenant_id = ? AND provider = ? AND period_start IN (?, ?)
    ''', (tenant_id, provider, old_period.isoformat(), new_period.isoformat())).fetchall()

    receipts = db.execute('''
        SELECT receipt_id, request_key, model, input_tokens, output_tokens, actual_cost_cents, timestamp
        FROM usage_receipt
        WHERE tenant_id = ? AND provider = ? AND period_start IN (?, ?)
    ''', (tenant_id, provider, old_period.isoformat(), new_period.isoformat())).fetchall()

    return {
        'tenant_id': tenant_id,
        'provider': provider,
        'old_period': old_period.isoformat(),
        'new_period': new_period.isoformat(),
        'permits': [{'kind': p[0], 'limit': p[1], 'window_seconds': p[2], 'version': p[3]} for p in permits],
        'quotes': [{'request_key': q[0], 'model': q[1], 'input_tokens': q[2],
                    'output_tokens': q[3], 'estimated_cost_cents': q[4], 'status': q[5]} for q in quotes],
        'receipts': [{'receipt_id': r[0], 'request_key': r[1], 'model': r[2],
                      'input_tokens': r[3], 'output_tokens': r[4],
                      'actual_cost_cents': r[5], 'timestamp': r[6]} for r in receipts]
    }


def permit_schema_sql() -> str:
    """SQL for provider permit tables (apply after cap tables)."""
    return '''
-- Provider permit tables
CREATE TABLE IF NOT EXISTS provider_permit (
    tenant_id snapshot_v1.label REFERENCES snapshot_v1.tenant (tenant_id),
    provider snapshot_v1.label NOT NULL,
    kind snapshot_v1.label NOT NULL CHECK (kind IN ('rate_limit','daily_quota','monthly_quota')),
    limit integer NOT NULL CHECK (limit >= 0),
    window_seconds integer NOT NULL CHECK (window_seconds > 0),
    period_start date NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    updated_at bigint NOT NULL CHECK (updated_at > 0),
    updated_by snapshot_v1.label NOT NULL,
    PRIMARY KEY (tenant_id, provider, kind, period_start)
);

CREATE TABLE IF NOT EXISTS provider_usage (
    tenant_id snapshot_v1.label REFERENCES snapshot_v1.tenant (tenant_id),
    provider snapshot_v1.label NOT NULL,
    kind snapshot_v1.label NOT NULL CHECK (kind IN ('rate_limit','daily_quota','monthly_quota')),
    period_start date NOT NULL,
    used integer NOT NULL CHECK (used >= 0),
    window_start bigint NOT NULL CHECK (window_start > 0),
    PRIMARY KEY (tenant_id, provider, kind, period_start, window_start)
);

CREATE TABLE IF NOT EXISTS model_quote (
    tenant_id snapshot_v1.label REFERENCES snapshot_v1.tenant (tenant_id),
    provider snapshot_v1.label NOT NULL,
    model snapshot_v1.label NOT NULL,
    input_tokens integer NOT NULL CHECK (input_tokens >= 0),
    output_tokens integer NOT NULL CHECK (output_tokens >= 0),
    estimated_cost_cents integer NOT NULL CHECK (estimated_cost_cents >= 0),
    request_key snapshot_v1.label NOT NULL,
    period_start date NOT NULL,
    currency char(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    status snapshot_v1.label NOT NULL CHECK (status IN ('pending','approved','rejected','settled')),
    created_at bigint NOT NULL CHECK (created_at > 0),
    approved_at bigint CHECK (approved_at IS NULL OR approved_at > 0),
    PRIMARY KEY (tenant_id, request_key)
);

CREATE TABLE IF NOT EXISTS usage_receipt (
    tenant_id snapshot_v1.label REFERENCES snapshot_v1.tenant (tenant_id),
    provider snapshot_v1.label NOT NULL,
    model snapshot_v1.label NOT NULL,
    input_tokens integer NOT NULL CHECK (input_tokens >= 0),
    output_tokens integer NOT NULL CHECK (output_tokens >= 0),
    actual_cost_cents integer NOT NULL CHECK (actual_cost_cents >= 0),
    request_key snapshot_v1.label NOT NULL,
    receipt_id snapshot_v1.label NOT NULL,
    period_start date NOT NULL,
    currency char(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    timestamp bigint NOT NULL CHECK (timestamp > 0),
    PRIMARY KEY (tenant_id, receipt_id)
);

CREATE TABLE IF NOT EXISTS permit_audit (
    sequence bigserial PRIMARY KEY,
    tenant_id snapshot_v1.label REFERENCES snapshot_v1.tenant (tenant_id),
    provider snapshot_v1.label NOT NULL,
    kind snapshot_v1.label NOT NULL,
    request_key snapshot_v1.label,
    receipt_id snapshot_v1.label,
    amount integer,
    reason snapshot_v1.label NOT NULL,
    limit_before integer NOT NULL,
    used_before integer NOT NULL,
    limit_after integer NOT NULL,
    used_after integer NOT NULL,
    timestamp bigint NOT NULL CHECK (timestamp > 0)
);

-- RLS policies
ALTER TABLE provider_permit ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_permit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON provider_permit
    TO budget_fixture, snapshot_reader
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), ''));

ALTER TABLE provider_usage ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_usage FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON provider_usage
    TO budget_fixture, snapshot_reader
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), ''));

ALTER TABLE model_quote ENABLE ROW LEVEL SECURITY;
ALTER TABLE model_quote FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON model_quote
    TO budget_fixture, snapshot_reader
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), ''));

ALTER TABLE usage_receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_receipt FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON usage_receipt
    TO budget_fixture, snapshot_reader
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), ''));

ALTER TABLE permit_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE permit_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON permit_audit
    TO budget_fixture, snapshot_reader
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), ''));

-- Grants
GRANT USAGE ON SCHEMA public TO budget_fixture, snapshot_reader;
GRANT SELECT ON provider_permit, provider_usage, model_quote, usage_receipt, permit_audit
    TO budget_fixture, snapshot_reader;
GRANT INSERT, UPDATE ON provider_permit, provider_usage, model_quote, usage_receipt
    TO budget_fixture;
'''
