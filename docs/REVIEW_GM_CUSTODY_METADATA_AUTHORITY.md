# Independent GM storage-custody metadata gate (review only)

Depends on exact GM metadata gate source `4cc09922ad47809f7b66c1ef47e08bfb871a90da`,
blob `96c402e7a62e1b2a7ba2003c98e607558ed0be56`.
The original GM gate, canonical source functions and owner-local file reader
remain unchanged. No product route, migration authority or role provisioning.

## Authority

Two separate least-privilege NOINHERIT roles, not the GM planner or owner/source
approvers: `customer_strategy_gm_custody_approver` independently approves/revokes
the exact offline immutable storage enrollment; `customer_strategy_gm_custody_reader`
gets metadata-only witness. Neither obtains base schema/table/function access,
direct custody-table access, profile data, raw bytes, volume or provider rights.
The offline record binds the entire existing GM enrollment SHA-256, exact
tenant/subject/job/worker/generation/scope, fixed planner and custody logins,
expiry (exact existing expiry), and sorted four private handoff descriptors.
The record digest includes the complete custody record with a domain tag.
Approval/revocation history is append-only for runtime roles; a revoke is
terminal for that exact record. Replacement does not carry old approval.
Empty rollback only; populated records or decisions stop rollback.

## Lock and witness boundary

Both custody decisions and metadata readers acquire the existing
`pg_advisory_xact_lock(726485108)` first, then the independent custody
`pg_advisory_xact_lock(726485109)`. They verify the same exact underlying
GM enrollment SHA and independent owner/source approvals, exact custody
record, current expiry and no custody revocation. Locks are transaction-scoped.
A valid reader witness includes its actual database backend PID and assigned
transaction ID, exact base/custody/source-descriptor hashes and expiry.
`witness_current` checks the same role, backend, transaction, both advisory
locks, hashes and current decisions. It is not a signed token or credential.
Failure in a new or different transaction is intentional.

The existing GM metadata gate takes an **exclusive** lock on another session.
A separate storage-custodian connection cannot simultaneously hold that lock.
This component therefore cannot attest the actual canonical source transaction
or authenticate a storage owner's remote peer. It returns
`source_access_authorized=false` AND `storage_read_authorized=false` always,
even when metadata is current. Do NOT wire this witness into the private file
reader, materialize a source, or treat a backend PID/XID as a bearer credential.
A jointly reviewed source-transaction/custody lock/identity protocol, durable
storage owner enrollment (including actual OS directory identity and authenticated
peer), and recovery semantics remain required. No raw access or shared-source
transaction can be inferred from this gate. Revocation linearizes on the
custody metadata transaction only, not on a later file read.

## Test scope

Branch-only disposable PG16/TLS fixture starts after the existing exact
six-source GM metadata gate on an actual accepted predecessor set. Separate
custodian enrollment and approvals, exact hashes, cross-role/no-raw access,
same-backend witness, other-session and post-commit rejection, lock contention
with storage/base revocation and separate projector, expiry, replacement and
populated rollback are tested. Synthetic predecessor TLS uses loopback only;
GM hold/attempt/provider/dispatch remain zero. Fixture-admin restorations are
not real recovery and perform no production operations.
