# W12 budget report authority (013, fixture-only)
The exact monthly tenant/subject/grant/generation/kind/period/currency is bound
to an active viewer and explicit immutable fixture read grant. This is not
production entitlement. Real customer identity and authorization remain HOLD.
The execute-only reader uses database time and the recovery gate, holds shared
locks across grant, membership and canonical budget row, and validates after
lock waits and aggregate computation. 007 takes an exclusive budget row lock
for reserve/settle and is serialized with this read; 012 unknown transitions
may share the budget row lock and run concurrently. The held/unknown aggregates
are one SQL statement with one consistent PostgreSQL MVCC snapshot; a racing
unknown transition may appear before or after that snapshot, never partially.
No runtime direct mutation is granted.
Fixture seed and irreversible revoker roles are distinct.

Allowed currencies USD, EUR, TRY, GBP, AED all have two decimal minor units.
P10 specifies integer minor units and explicit currency; no conversion,
rounding, FX, or general assumption that every currency has two decimal
places. Other currencies are deliberately denied until their canonical
semantics are approved. Report shape:
```json
{"schemaVersion":1,"kind":"operating","periodStart":"2026-12-01","currency":"USD","unit":"minor_currency_unit","capMinor":100,"heldMinor":17,"settledMinor":3,"unknownHeldMinor":7,"unknownHoldCount":1,"availableMinor":80}
```
Settled is the canonical ledger's prior settled amount, **not a claim of a
verified provider cost**. Unknown holds are included in held and are not an
expense; available equals cap - held - settled. No raw reservation, payment
data, provider identifiers, or credentials are returned. A configured zero
row is distinct from unavailable (missing, unauthorized, expired, revoked,
inconsistent or unsafe overflow). All outputs are exact JS-safe integers.
No external activity, charge, deployment or customer endpoint is enabled.
