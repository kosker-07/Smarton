# GM private-store custody review (not a deployment)

This proposal is a bounded owner-local file reader implementing the review-only
`PrivateStoreOwnerGateway` contract at broker blob
`a1623357648b562e4bbde72341f1b22339f3ab5c`. The existing
`PrivateDraftStore` layout and code (worker_authority blob
`ee40133beae32620ff25f3881aa86723bc53dc6b`) are unchanged.

## Authority and custody boundary

- Default OFF; absent independently trusted authority or matching immutable
  offline record, even a valid broker enrollment returns no bytes.
- Offline storage enrollment binds the entire exact broker enrollment, separate
  owner/source/storage approving principals, actual intended planner/custodian
  identities, exact owner UID/device/inode, expiry, and six source descriptors.
  Only one of four approved private handoffs can be read at a time.
- Real custody authority must independently authenticate the peer and storage
  process and load this record from trusted persistence, not from the request.
  It must independently verify the **actual** current source-authorization
  transaction and source projection (including required locks), and attest
  exact source/proof with a stable opaque transaction identity. A Python
  `Enrollment`, `CustodyAttestation`, or `LockedSourceProjection` is not itself
  an authorization or a cryptographic credential.
- The custody authority must hold its independent revocation lock until read
  and final revalidation complete. Revocation and enrollment replacement must
  use that same authority; durable enrollment/revocation persistence, history
  continuity after restore, actual authenticated peer transport/provisioning,
  and the current DB transaction attester are **not implemented** here.
  Untrusted planner/model code must never share the owner process or obtain
  the directory FD, existing store instance, or concrete reader instance.
  The proposed composition is not yet an authenticated IPC implementation.
- No route, Dockerfile, credentials, filesystem/DB role provisioning, grant,
  provider call, or general storage API. Return exact bytes only at the private
  owner-controlled broker boundary, not via public responses or logging. The
  broker produces commitment hashes, not source bytes or execution authority.

## Same-FD checks

Directory: approved non-root UID, mode 0700, device/inode; pinned open
directory descriptor. File name: existing SHA-256 of canonical
tenant/subject/job/producer/generation/digest JSON, no caller path.
Open relative to pinned fd with no symlinks, no FIFO blocking, close-on-exec.
File must be regular, owner-only 0600, one link, same device, 1–16384 bytes.
Validate size, exact content digest and UTF-8, compare same fd inode/mode/owner/
size/mutation metadata before/after, and confirm currently named object is same
file. Any missing, inaccessible, malformed, substituted, or revoked item fails
closed; no cache or fallback. Re-check live projection and independent
authority before return and deny on failed authority context exit.

After the authorized read linearization point the authority may revoke;
this does not retract bytes already read, and it does not authorize any later
provider send. The broker independently rechecks source transaction before
returning its hash result. Real independent storage authority/IPC remains a
release blocker; a synthetic fixture witness is never a production substitute.

## Disposable evidence

The test suite uses actual temporary PrivateDraftStore files, independent
synthetic authorization and transaction identity, and fixture revocation
locking. It exercises actual foreign UID in hosted non-root CI, symlinks,
hardlinks, permissions, pathname/inode substitution, cross-scope substitutions,
revocation and failure before/after read, and the exact four-file broker
commitment. No real customer data or credentials are used.
