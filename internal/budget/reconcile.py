"""Customer API usage reconciliation and measured invoice proof.

Matches provider receipts against cap allocations, validates actual costs
against estimates, generates owner-facing invoice proof. No external calls.
"""

from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal, ROUND_HALF_UP
from typing import Literal
import re
import sqlite3


ReconciliationStatus = Literal['matched', 'variance', 'orphan_receipt', 'orphan_allocation', 'missing_evidence']


@dataclass(frozen=True)
class ReconciliationEntry:
    """Single line in the reconciliation report."""
    tenant_id: str
    provider: str
    model: str
    request_key: str
    receipt_id: str | None
    period_start: date
    currency: str
    estimated_cost_cents: int
    actual_cost_cents: int
    allocated_cents: int
    settled_cents: int
    variance_cents: int
    variance_pct: Decimal
    status: ReconciliationStatus
    cap_request_key: str | None
    permit_kind: str | None


@dataclass(frozen=True)
class InvoiceProof:
    """Owner-facing invoice proof for a reconciliation period."""
    tenant_id: str
    period_start: date
    period_end: date
    currency: str
    generated_at: int
    total_estimated_cents: int
    total_actual_cents: int
    total_allocated_cents: int
    total_settled_cents: int
    total_variance_cents: int
    entry_count: int
    matched_count: int
    variance_count: int
    orphan_receipt_count: int
    orphan_allocation_count: int
    entries: list[ReconciliationEntry]


@dataclass(frozen=True)
class ReconciliationResult:
    """Result of a reconciliation run."""
    tenant_id: str
    period_start: date
    invoice: InvoiceProof | None
    entries: list[ReconciliationEntry]
    errors: list[str]


class ReconciliationError(Exception):
    """Reconciliation operation failed."""


def _validate_currency(currency: str) -> bool:
    return re.fullmatch('[A-Z]{3}', currency) is not None


def _validate_period(period: date) -> bool:
    return isinstance(period, date)


def _now() -> int:
    return int(datetime.now().timestamp())


def _pct(numerator: int, denominator: int) -> Decimal:
    if denominator == 0:
        return Decimal('0')
    return (Decimal(numerator) / Decimal(denominator) * Decimal('100')).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)


def reconcile_period(db: sqlite3.Connection, tenant_id: str, provider: str,
                     period_start: date) -> ReconciliationResult:
    """Reconcile provider receipts against cap allocations for a period.

    Matches by request_key across:
    - cap_allocation (held/settled allocations)
    - model_quote (estimated costs)
    - usage_receipt (actual measured costs)
    """
    if not (tenant_id and tenant_id.strip() and provider and provider.strip()):
        return ReconciliationResult(tenant_id, period_start, None, [], ['invalid_tenant_or_provider'])
    if not _validate_period(period_start):
        return ReconciliationResult(tenant_id, period_start, None, [], ['invalid_period'])

    errors = []

    # Get cap allocations for period
    cap_rows = db.execute('''
        SELECT request_key, allocated_cents, status, actual_cents, settled_at
        FROM cap_allocation
        WHERE tenant_id = ? AND period_start = ?
    ''', (tenant_id, period_start.isoformat())).fetchall()

    # Get model quotes for period
    quote_rows = db.execute('''
        SELECT request_key, model, input_tokens, output_tokens, estimated_cost_cents, status, currency
        FROM model_quote
        WHERE tenant_id = ? AND provider = ? AND period_start = ?
    ''', (tenant_id, provider, period_start.isoformat())).fetchall()

    # Get usage receipts for period
    receipt_rows = db.execute('''
        SELECT request_key, receipt_id, model, input_tokens, output_tokens,
               actual_cost_cents, currency, timestamp
        FROM usage_receipt
        WHERE tenant_id = ? AND provider = ? AND period_start = ?
    ''', (tenant_id, provider, period_start.isoformat())).fetchall()

    # Get permit usage for period
    permit_rows = db.execute('''
        SELECT kind, SUM(used) as total_used
        FROM provider_usage
        WHERE tenant_id = ? AND provider = ? AND period_start = ?
        GROUP BY kind
    ''', (tenant_id, provider, period_start.isoformat())).fetchall()

    # Build lookup maps
    cap_by_key = {r[0]: {'allocated': r[1], 'status': r[2], 'actual': r[3], 'settled_at': r[4]} for r in cap_rows}
    quote_by_key = {r[0]: {'model': r[1], 'input_tokens': r[2], 'output_tokens': r[3],
                           'estimated': r[4], 'status': r[5], 'currency': r[6]} for r in quote_rows}
    receipt_by_key = {}
    for r in receipt_rows:
        key = r[0]
        if key not in receipt_by_key:
            receipt_by_key[key] = []
        receipt_by_key[key].append({
            'receipt_id': r[1], 'model': r[2], 'input_tokens': r[3],
            'output_tokens': r[4], 'actual': r[5], 'currency': r[6], 'timestamp': r[7]
        })

    # Reconcile: iterate through all unique request_keys
    all_keys = set(cap_by_key.keys()) | set(quote_by_key.keys()) | set(receipt_by_key.keys())
    entries = []

    for key in sorted(all_keys):
        cap = cap_by_key.get(key)
        quote = quote_by_key.get(key)
        receipts = receipt_by_key.get(key, [])

        # Primary receipt (first one) - others flagged as variance
        primary_receipt = receipts[0] if receipts else None
        extra_receipts = receipts[1:] if len(receipts) > 1 else []

        estimated = quote['estimated'] if quote else 0
        allocated = cap['allocated'] if cap else 0
        settled = cap['actual'] if cap and cap['status'] == 'settled' and cap['actual'] is not None else 0
        actual = primary_receipt['actual'] if primary_receipt else 0
        variance = actual - estimated if quote and primary_receipt else 0
        variance_pct = _pct(variance, estimated) if estimated != 0 else Decimal('0')
        currency = quote['currency'] if quote else (primary_receipt['currency'] if primary_receipt else 'USD')

        # Determine status
        if quote and primary_receipt and cap:
            if cap['status'] == 'settled' and primary_receipt:
                if variance == 0:
                    status: ReconciliationStatus = 'matched'
                elif abs(variance) <= estimated * 0.1:  # 10% tolerance
                    status = 'variance'
                else:
                    status = 'variance'
            elif cap['status'] == 'held' and primary_receipt:
                status = 'variance'  # receipt before settlement
            elif cap['status'] == 'released':
                status = 'orphan_allocation'
            elif cap['status'] == 'rejected':
                status = 'orphan_allocation'
            else:
                status = 'matched'
        elif quote and primary_receipt and not cap:
            status = 'orphan_receipt'
        elif cap and not quote and not primary_receipt:
            status = 'orphan_allocation'
        elif quote and not primary_receipt and not cap:
            status = 'missing_evidence'
        else:
            status = 'missing_evidence'

        permit_kind = None
        if quote:
            # Determine which permit kind was relevant based on model
            if 'embedding' in quote['model']:
                permit_kind = 'rate_limit'
            else:
                permit_kind = 'daily_quota'

        entry = ReconciliationEntry(
            tenant_id=tenant_id,
            provider=provider,
            model=quote['model'] if quote else (primary_receipt['model'] if primary_receipt else 'unknown'),
            request_key=key,
            receipt_id=primary_receipt['receipt_id'] if primary_receipt else None,
            period_start=period_start,
            currency=currency,
            estimated_cost_cents=estimated,
            actual_cost_cents=actual,
            allocated_cents=allocated,
            settled_cents=settled,
            variance_cents=variance,
            variance_pct=variance_pct,
            status=status,
            cap_request_key=key if cap else None,
            permit_kind=permit_kind
        )
        entries.append(entry)

        # Flag extra receipts as orphan_receipt
        for extra in extra_receipts:
            extra_entry = ReconciliationEntry(
                tenant_id=tenant_id,
                provider=provider,
                model=extra['model'],
                request_key=key,
                receipt_id=extra['receipt_id'],
                period_start=period_start,
                currency=extra['currency'],
                estimated_cost_cents=estimated,
                actual_cost_cents=extra['actual'],
                allocated_cents=0,
                settled_cents=0,
                variance_cents=extra['actual'] - estimated,
                variance_pct=_pct(extra['actual'] - estimated, estimated) if estimated != 0 else Decimal('0'),
                status='orphan_receipt',
                cap_request_key=None,
                permit_kind=permit_kind
            )
            entries.append(extra_entry)

    # Build invoice proof
    total_estimated = sum(e.estimated_cost_cents for e in entries if e.status != 'orphan_receipt')
    total_actual = sum(e.actual_cost_cents for e in entries if e.status != 'orphan_receipt')
    total_allocated = sum(e.allocated_cents for e in entries)
    total_settled = sum(e.settled_cents for e in entries)
    total_variance = sum(e.variance_cents for e in entries if e.status != 'orphan_receipt')

    invoice = InvoiceProof(
        tenant_id=tenant_id,
        period_start=period_start,
        period_end=date(period_start.year, period_start.month + 1, 1) if period_start.month < 12 else date(period_start.year + 1, 1, 1),
        currency=currency if entries else 'USD',
        generated_at=_now(),
        total_estimated_cents=total_estimated,
        total_actual_cents=total_actual,
        total_allocated_cents=total_allocated,
        total_settled_cents=total_settled,
        total_variance_cents=total_variance,
        entry_count=len([e for e in entries if e.status != 'orphan_receipt']),
        matched_count=len([e for e in entries if e.status == 'matched']),
        variance_count=len([e for e in entries if e.status == 'variance']),
        orphan_receipt_count=len([e for e in entries if e.status == 'orphan_receipt']),
        orphan_allocation_count=len([e for e in entries if e.status == 'orphan_allocation']),
        entries=[e for e in entries if e.status != 'orphan_receipt']
    )

    return ReconciliationResult(tenant_id, period_start, invoice, entries, errors)


def generate_invoice_text(invoice: InvoiceProof) -> str:
    """Generate human-readable invoice proof text for owner."""
    lines = [
        f"SMARTon Usage Invoice Proof",
        f"============================",
        f"Tenant: {invoice.tenant_id}",
        f"Period: {invoice.period_start.isoformat()} to {invoice.period_end.isoformat()}",
        f"Currency: {invoice.currency}",
        f"Generated: {datetime.fromtimestamp(invoice.generated_at).isoformat()}",
        f"",
        f"SUMMARY",
        f"-------",
        f"Total Estimated: {invoice.total_estimated_cents / 100:.2f} {invoice.currency}",
        f"Total Actual:    {invoice.total_actual_cents / 100:.2f} {invoice.currency}",
        f"Total Allocated: {invoice.total_allocated_cents / 100:.2f} {invoice.currency}",
        f"Total Settled:   {invoice.total_settled_cents / 100:.2f} {invoice.currency}",
        f"Total Variance:  {invoice.total_variance_cents / 100:.2f} {invoice.currency}",
        f"",
        f"ENTRY COUNTS",
        f"------------",
        f"Matched:           {invoice.matched_count}",
        f"Variance:          {invoice.variance_count}",
        f"Orphan Receipts:   {invoice.orphan_receipt_count}",
        f"Orphan Allocations: {invoice.orphan_allocation_count}",
        f"Total Entries:     {invoice.entry_count}",
        f"",
        f"DETAIL",
        f"------",
    ]

    for e in invoice.entries:
        lines.append(
            f"  {e.request_key} | {e.model} | "
            f"est={e.estimated_cost_cents/100:.2f} act={e.actual_cost_cents/100:.2f} "
            f"var={e.variance_cents/100:.2f} ({e.variance_pct}%) | "
            f"alloc={e.allocated_cents/100:.2f} settled={e.settled_cents/100:.2f} | "
            f"{e.status} | receipt={e.receipt_id or 'none'}"
        )

    lines.append("")
    lines.append("END OF INVOICE PROOF")
    return "\n".join(lines)


def store_reconciliation(db: sqlite3.Connection, result: ReconciliationResult) -> int:
    """Store reconciliation results for audit trail. Returns reconciliation_id."""
    with db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('''
            CREATE TABLE IF NOT EXISTS reconciliation_run (
                reconciliation_id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                period_start TEXT NOT NULL,
                total_estimated_cents INTEGER NOT NULL,
                total_actual_cents INTEGER NOT NULL,
                total_allocated_cents INTEGER NOT NULL,
                total_settled_cents INTEGER NOT NULL,
                total_variance_cents INTEGER NOT NULL,
                entry_count INTEGER NOT NULL,
                matched_count INTEGER NOT NULL,
                variance_count INTEGER NOT NULL,
                orphan_receipt_count INTEGER NOT NULL,
                orphan_allocation_count INTEGER NOT NULL,
                generated_at INTEGER NOT NULL
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS reconciliation_entry (
                reconciliation_id INTEGER NOT NULL,
                sequence INTEGER NOT NULL,
                request_key TEXT NOT NULL,
                receipt_id TEXT,
                model TEXT NOT NULL,
                estimated_cost_cents INTEGER NOT NULL,
                actual_cost_cents INTEGER NOT NULL,
                allocated_cents INTEGER NOT NULL,
                settled_cents INTEGER NOT NULL,
                variance_cents INTEGER NOT NULL,
                variance_pct TEXT NOT NULL,
                status TEXT NOT NULL,
                cap_request_key TEXT,
                permit_kind TEXT,
                PRIMARY KEY (reconciliation_id, sequence)
            )
        ''')

        if result.invoice:
            inv = result.invoice
            cur = db.execute('''
                INSERT INTO reconciliation_run
                (tenant_id, provider, period_start, total_estimated_cents, total_actual_cents,
                 total_allocated_cents, total_settled_cents, total_variance_cents,
                 entry_count, matched_count, variance_count, orphan_receipt_count,
                 orphan_allocation_count, generated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (inv.tenant_id, result.entries[0].provider if result.entries else 'unknown',
                  inv.period_start.isoformat(), inv.total_estimated_cents, inv.total_actual_cents,
                  inv.total_allocated_cents, inv.total_settled_cents, inv.total_variance_cents,
                  inv.entry_count, inv.matched_count, inv.variance_count,
                  inv.orphan_receipt_count, inv.orphan_allocation_count, inv.generated_at))
            recon_id = cur.lastrowid

            for i, entry in enumerate(result.entries):
                db.execute('''
                    INSERT INTO reconciliation_entry
                    (reconciliation_id, sequence, request_key, receipt_id, model,
                     estimated_cost_cents, actual_cost_cents, allocated_cents, settled_cents,
                     variance_cents, variance_pct, status, cap_request_key, permit_kind)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (recon_id, i, entry.request_key, entry.receipt_id, entry.model,
                      entry.estimated_cost_cents, entry.actual_cost_cents, entry.allocated_cents,
                      entry.settled_cents, entry.variance_cents, str(entry.variance_pct),
                      entry.status, entry.cap_request_key, entry.permit_kind))

            db.commit()
            return recon_id
        db.commit()
        return -1


def get_reconciliation(db: sqlite3.Connection, reconciliation_id: int) -> ReconciliationResult | None:
    """Retrieve a stored reconciliation by ID."""
    row = db.execute('''
        SELECT tenant_id, provider, period_start, total_estimated_cents, total_actual_cents,
               total_allocated_cents, total_settled_cents, total_variance_cents,
               entry_count, matched_count, variance_count, orphan_receipt_count,
               orphan_allocation_count, generated_at
        FROM reconciliation_run WHERE reconciliation_id = ?
    ''', (reconciliation_id,)).fetchone()
    if not row:
        return None

    tenant_id, provider, period_str, *rest = row
    period_start = date.fromisoformat(period_str)

    entries = []
    entry_rows = db.execute('''
        SELECT request_key, receipt_id, model, estimated_cost_cents, actual_cost_cents,
               allocated_cents, settled_cents, variance_cents, variance_pct, status,
               cap_request_key, permit_kind
        FROM reconciliation_entry WHERE reconciliation_id = ? ORDER BY sequence
    ''', (reconciliation_id,)).fetchall()

    for er in entry_rows:
        entries.append(ReconciliationEntry(
            tenant_id=tenant_id, provider=provider,
            request_key=er[0], receipt_id=er[1], model=er[2],
            estimated_cost_cents=er[3], actual_cost_cents=er[4],
            allocated_cents=er[5], settled_cents=er[6], variance_cents=er[7],
            variance_pct=Decimal(er[8]), status=er[9],
            cap_request_key=er[10], permit_kind=er[11],
            period_start=period_start, currency='USD'
        ))

    inv = InvoiceProof(
        tenant_id=tenant_id, period_start=period_start,
        period_end=date(period_start.year, period_start.month + 1, 1) if period_start.month < 12 else date(period_start.year + 1, 1, 1),
        currency='USD', generated_at=rest[10],  # generated_at
        total_estimated_cents=rest[0], total_actual_cents=rest[1],
        total_allocated_cents=rest[2], total_settled_cents=rest[3],
        total_variance_cents=rest[4], entry_count=rest[5],
        matched_count=rest[6], variance_count=rest[7],
        orphan_receipt_count=rest[8], orphan_allocation_count=rest[9],
        entries=[e for e in entries if e.status != 'orphan_receipt']
    )

    return ReconciliationResult(tenant_id, period_start, inv, entries, [])


def reconciliation_schema_sql() -> str:
    """SQL for reconciliation tables (apply after cap and permit tables)."""
    return '''
-- Reconciliation tables for customer invoice proof
CREATE TABLE IF NOT EXISTS reconciliation_run (
    reconciliation_id bigserial PRIMARY KEY,
    tenant_id snapshot_v1.label REFERENCES snapshot_v1.tenant (tenant_id),
    provider snapshot_v1.label NOT NULL,
    period_start date NOT NULL,
    total_estimated_cents bigint NOT NULL,
    total_actual_cents bigint NOT NULL,
    total_allocated_cents bigint NOT NULL,
    total_settled_cents bigint NOT NULL,
    total_variance_cents bigint NOT NULL,
    entry_count integer NOT NULL,
    matched_count integer NOT NULL,
    variance_count integer NOT NULL,
    orphan_receipt_count integer NOT NULL,
    orphan_allocation_count integer NOT NULL,
    generated_at bigint NOT NULL CHECK (generated_at > 0)
);

CREATE TABLE IF NOT EXISTS reconciliation_entry (
    reconciliation_id bigint NOT NULL REFERENCES reconciliation_run (reconciliation_id),
    sequence integer NOT NULL CHECK (sequence >= 0),
    request_key snapshot_v1.label NOT NULL,
    receipt_id snapshot_v1.label,
    model snapshot_v1.label NOT NULL,
    estimated_cost_cents bigint NOT NULL CHECK (estimated_cost_cents >= 0),
    actual_cost_cents bigint NOT NULL CHECK (actual_cost_cents >= 0),
    allocated_cents bigint NOT NULL CHECK (allocated_cents >= 0),
    settled_cents bigint NOT NULL CHECK (settled_cents >= 0),
    variance_cents bigint NOT NULL,
    variance_pct text NOT NULL,
    status snapshot_v1.label NOT NULL CHECK (status IN ('matched','variance','orphan_receipt','orphan_allocation','missing_evidence')),
    cap_request_key snapshot_v1.label,
    permit_kind snapshot_v1.label,
    PRIMARY KEY (reconciliation_id, sequence)
);

-- RLS policies
ALTER TABLE reconciliation_run ENABLE ROW LEVEL SECURITY;
ALTER TABLE reconciliation_run FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON reconciliation_run
    TO budget_fixture, snapshot_reader
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), ''));

ALTER TABLE reconciliation_entry ENABLE ROW LEVEL SECURITY;
ALTER TABLE reconciliation_entry FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON reconciliation_entry
    TO budget_fixture, snapshot_reader
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), ''));

-- Grants
GRANT USAGE ON SCHEMA public TO budget_fixture, snapshot_reader;
GRANT SELECT ON reconciliation_run, reconciliation_entry TO budget_fixture, snapshot_reader;
GRANT INSERT ON reconciliation_run, reconciliation_entry TO budget_fixture;
'''
