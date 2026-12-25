"""Review-only owner-local custody mediation for the GM commitment broker.

No runtime route, provisioner, credential, RPC, or production trust adapter.
The owner process alone constructs this object with its existing private store.
A real independently authenticated custody authority must implement the lock
and transaction-attestation interfaces below; an Enrollment or a planner's
LockedSourceProjection by itself is never authorization.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from hashlib import sha256
import json
import os
import stat
from threading import RLock
import time

from internal.runtime.gm_commitment_broker_proposal import (
    Enrollment, SourceIdentity, LockedSourceProjection, PrivateStoreOwnerGateway,
)
from internal.runtime.gm_input_bundle import (
    GMInputSource, _KINDS, _VALID_BYTES, _id, _sha, _valid_clock,
)
from internal.runtime.gm_preclaim import GMScopedProof
from internal.runtime.worker_authority import PrivateDraftStore
from internal.skills.role_execution import ExecutionKey


@dataclass(frozen=True, repr=False)
class CustodyEnrollment:
    """Independent immutable offline storage approval for exactly one broker enrollment.

    The authority must load the original record from its independent storage
    enrollment store (not regenerate this object from a request), authenticate
    each approving principal, and bind the actual owner process and directory.
    """
    broker: Enrollment
    storage_approver: str
    source_approver: str
    owner_approver: str
    custodian_principal: str
    store_device: int
    store_inode: int
    store_uid: int
    expires_at: int


@dataclass(frozen=True, repr=False)
class CustodyAttestation:
    """Private authority-originated current witness; never a bearer credential.

    The opaque token is a stable identity for an actually active transaction,
    established by trusted authority out-of-band, not an input from the planner.
    These Python types alone do not authenticate or authorize anything.
    """
    enrollment: CustodyEnrollment
    authenticated_planner: str
    authenticated_custodian: str
    projection: LockedSourceProjection
    transaction_token: object
    source: SourceIdentity
    proof: GMScopedProof


class LockedCustodyAuthority(ABC):
    @abstractmethod
    def current(self) -> CustodyAttestation | None:
        """Fresh independent storage approval, revocation and live transaction
        attestation for the exact source; None on any uncertainty.
        """


class CustodyAuthorityGateway(ABC):
    """Separate storage authorization boundary, not the planner/source gateway.

    Must load immutable offline storage enrollment and validate actual
    authenticated planner, storage-owner process and independent source/owner
    approval principals. Must independently attest that the exact source
    projection belongs to the still-active source-authorization DB transaction
    holding all required locks. Never attest based on projection.proof(), a
    caller's claim/ID, or a Python type alone. Hold the storage revocation lock
    from before current() until context exit; revoke and enrollment replacement
    take the same authority lock. The lock is released only after the read and
    final revalidation; context failure means denial. A real adapter does not
    yet exist and must be reviewed separately, including persistence/recovery.
    """
    @abstractmethod
    def open_locked(self, enrollment: CustodyEnrollment, source: SourceIdentity,
                    projection: LockedSourceProjection):
        """Return a context manager of LockedCustodyAuthority or fail closed."""


def _valid_record(record, now):
    if type(record) is not CustodyEnrollment or not _valid_clock(now):
        return False
    e=record.broker
    if type(e) is not Enrollment or type(e.key) is not ExecutionKey:
        return False
    k=e.key
    people=(e.planner_principal,record.storage_approver,record.source_approver,
            record.owner_approver,record.custodian_principal,k.subject,k.worker_actor)
    if (not all(_id(v) for v in (*people,k.tenant,k.job_id,e.scope,
            e.storage_approval_id,e.owner_approval_id,e.source_approval_id))
        or len(set(people))!=len(people)
        or len({e.storage_approval_id,e.owner_approval_id,e.source_approval_id})!=3
        or not all(_sha(v) for v in (e.seal,e.source_tuple,e.projected_authority_sha))
        or type(k.lease_generation) is not int or k.lease_generation not in (1,2)
        or type(e.expires_at) is not int or type(record.expires_at) is not int
        or not now<e.expires_at<=record.expires_at
        or not (e.provider=="deepseek" and e.model=="deepseek-flash"
                or e.provider=="openai" and type(e.model) is str and e.model.startswith("gpt-"))
        or type(record.store_uid) is not int or record.store_uid<=0
        or record.store_uid!=os.geteuid()
        or type(record.store_device) is not int or record.store_device<0
        or type(record.store_inode) is not int or record.store_inode<=0
        or type(e.source_identities) is not tuple or len(e.source_identities)!=6
        or any(type(s) is not SourceIdentity for s in e.source_identities)):
        return False
    rows=e.source_identities
    if ({s.kind for s in rows}!=set(_KINDS)
        or len({s.receipt for s in rows})!=6 or len({s.digest for s in rows})!=6):
        return False
    jobs=set()
    for s in rows:
        if not _id(s.receipt) or not _sha(s.digest):return False
        if _KINDS[s.kind][1] is None:
            if any(v is not None for v in (s.source_job,s.source_generation,s.producer)):return False
        else:
            if (not _id(s.source_job) or s.source_job==k.job_id or s.source_job in jobs
                or not _id(s.producer) or type(s.source_generation) is not int
                or s.source_generation not in (1,2)):return False
            jobs.add(s.source_job)
    refs=tuple((s.kind,s.receipt,s.digest) for s in sorted(rows,key=lambda r:r.kind))
    return len(jobs)==4 and sha256(json.dumps(refs,separators=(', ',': '),ensure_ascii=True).encode('ascii')).hexdigest()==e.source_tuple


def _directory_matches(info, record):
    return (stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode)==0o700
        and (info.st_dev,info.st_ino,info.st_uid)==
            (record.store_device,record.store_inode,record.store_uid))


def _file_identity(info, record):
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o600
        or info.st_uid!=record.store_uid or info.st_dev!=record.store_device
        or info.st_nlink!=1 or not 0<info.st_size<=_VALID_BYTES):
        return None
    return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,
            info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)


class OwnerLocalPrivateStoreCustody(PrivateStoreOwnerGateway):
    """Owner-local bounded read only; never give a planner this directory fd.

    Constructor is provisioner-only dependency injection inside the storage
    owner's process, not a caller/API. No arbitrary path or public read API.
    Absent explicitly enabled, independent authority, and exact directory
    enrollment, no storage read is possible.
    """
    def __init__(self, *, enrollment=None, store=None, authority=None,
                 clock=time.time, enabled=False):
        self._record=enrollment
        self._authority=authority
        self._clock=clock
        self._dir=None
        self._mutex=RLock()
        if enabled is not True:return
        try:
            if (not isinstance(authority,CustodyAuthorityGateway)
                or type(store) is not PrivateDraftStore
                or not _valid_record(enrollment,clock())):return
            fd=os.dup(store._dir)
            try:
                if not _directory_matches(os.fstat(fd),enrollment):return
                self._dir=fd
            finally:
                if self._dir is None:os.close(fd)
        except Exception:return

    def close(self):
        with self._mutex:
            if self._dir is not None:
                os.close(self._dir)
                self._dir=None

    def _authorized(self, enrollment, source, projection, witness, first=None):
        now=self._clock()
        record=self._record
        if (not _valid_record(record,now) or record.broker!=enrollment
            or type(source) is not SourceIdentity or source not in enrollment.source_identities
            or _KINDS[source.kind][1] is None
            or not isinstance(projection,LockedSourceProjection)
            or type(witness) is not CustodyAttestation or witness.enrollment!=record
            or witness.authenticated_planner!=enrollment.planner_principal
            or witness.authenticated_custodian!=record.custodian_principal
            or witness.projection is not projection or witness.transaction_token is None
            or witness.source!=source
            or (first is not None and (witness.transaction_token is not first.transaction_token
                or witness.proof!=first.proof))):
            return False
        p=witness.proof
        if (type(p) is not GMScopedProof or projection.proof()!=p
            or (p.key,p.scope_grant_id,p.phase,p.seal_sha256,p.source_tuple_sha256)!=
            (enrollment.key,enrollment.scope,"PLANNED",enrollment.seal,enrollment.source_tuple)
            or type(p.expires_at) is not int or not now<enrollment.expires_at<=p.expires_at):
            return False
        rows=projection.sources()
        if type(rows) is not tuple or len(rows)!=6 or any(type(r) is not GMInputSource for r in rows):
            return False
        identities=tuple(SourceIdentity(r.kind,r.id,r.digest,r.source_job,r.source_generation,r.producer)
                         for r in rows)
        if len(set(identities))!=6 or set(identities)!=set(enrollment.source_identities):return False
        for r in rows:
            if ((r.tenant,r.subject,r.job_id,r.worker,r.scope_grant_id)!=
                (enrollment.key.tenant,enrollment.key.subject,enrollment.key.job_id,
                 enrollment.key.worker_actor,enrollment.scope)
                or r.verified is not True or type(r.expires_at) is not int
                or not now<enrollment.expires_at<=r.expires_at
                or (_KINDS[r.kind][1] is not None and r.content is not None)):
                return False
        return True

    def _read_owned(self, enrollment, source):
        record=self._record
        if not _directory_matches(os.fstat(self._dir),record):return None
        key=ExecutionKey(enrollment.key.tenant,enrollment.key.subject,source.source_job,
                         source.producer,source.source_generation)
        # Exact existing worker layout; no path supplied by requester. _name
        # is pure in the existing store implementation and does not use self.
        name=PrivateDraftStore._name(None,key,source.digest)
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=self._dir)
        try:
            before=_file_identity(os.fstat(fd),record)
            if before is None:return None
            raw=bytearray()
            while len(raw)<=_VALID_BYTES:
                chunk=os.read(fd,_VALID_BYTES+1-len(raw))
                if not chunk:break
                raw.extend(chunk)
            if not 0<len(raw)<=_VALID_BYTES:return None
            if (before!=_file_identity(os.fstat(fd),record)
                or before!=_file_identity(os.stat(name,dir_fd=self._dir,follow_symlinks=False),record)
                or not _directory_matches(os.fstat(self._dir),record)
                or len(raw)!=before[6] or sha256(raw).hexdigest()!=source.digest):return None
            value=bytes(raw)
            value.decode("utf-8",errors="strict")
            return value
        finally:os.close(fd)

    def read_exact(self, enrollment, source, projection):
        # The private internal broker contract is the only entrypoint.
        try:
            with self._mutex:
                if (self._dir is None or self._authority is projection
                    or not _valid_record(self._record,self._clock())
                    or type(enrollment) is not Enrollment or enrollment!=self._record.broker
                    or type(source) is not SourceIdentity or source not in enrollment.source_identities
                    or _KINDS[source.kind][1] is None
                    or not isinstance(projection,LockedSourceProjection)):return None
                with self._authority.open_locked(self._record,source,projection) as lock:
                    if not isinstance(lock,LockedCustodyAuthority) or lock is projection:return None
                    first=lock.current()
                    if not self._authorized(enrollment,source,projection,first):return None
                    value=self._read_owned(enrollment,source)
                    if value is None:return None
                    if not self._authorized(enrollment,source,projection,lock.current(),first):return None
                # Failed authority context exit cannot disclose raw bytes.
                return value if _valid_record(self._record,self._clock()) else None
        except Exception:return None
