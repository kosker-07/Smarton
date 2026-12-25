"""Review-only independent GM preclaim commitment service; no runtime route.

This is the bounded service/mediation contract, NOT a SQL authorization adapter.
No existing principal implements the new two gateways. They must be independently
provisioned, separately reviewed and default-deny before this can be enabled.
Never pass gm_input_reader/worker credentials, profile_reader, or a draft volume
to the planner. No provider, claim, hold, grant, or reservation entry exists here.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from hashlib import sha256
import json
import time
from internal.runtime.gm_input_bundle import (
    GMInputSource, bind_gm_sources, _KINDS, _id, _sha, _valid_clock,
)
from internal.runtime.gm_preclaim import GMScopedProof, _hash_sources
from internal.skills.role_attempts import _digest
from internal.skills.role_execution import (
    Authority, ExecutionKey, RoleExecutionCoordinator, REVIEWED_MANIFEST,
)
from internal.skills.deepseek_strategy_transport import _payload as deepseek_payload
from internal.skills.openai_transport import _payload as openai_payload


@dataclass(frozen=True, repr=False)
class SourceIdentity:
    kind: str
    receipt: str
    digest: str
    source_job: str | None
    source_generation: int | None
    producer: str | None


@dataclass(frozen=True, repr=False)
class Enrollment:
    # One immutable offline enrollment, not an API request or proof of consent.
    key: ExecutionKey
    scope: str
    planner_principal: str
    source_approval_id: str
    owner_approval_id: str
    storage_approval_id: str
    provider: str
    model: str
    seal: str
    source_tuple: str
    expires_at: int
    source_identities: tuple[SourceIdentity, ...]
    projected_authority_sha: str


@dataclass(frozen=True, repr=False)
class Commitment:
    request_sha256: str
    payload_sha256: str
    projected_authority_sha256: str
    source_tuple_sha256: str
    seal_sha256: str
    expires_at: int
    execution_authorized: bool = False


class LockedSourceProjection(ABC):
    """Trusted internal DB transaction view. Never a public response."""

    @abstractmethod
    def proof(self) -> GMScopedProof:
        """Current independent enrollment and exact PLANNED seal; no fallback
        to metadata-only consent or alternate provider/model.
        """

    @abstractmethod
    def sources(self) -> tuple[GMInputSource, ...]:
        """Exactly six approved rows: two private profile bytes and four
        handoff descriptors with no file bytes. Locks must already be held.
        """


class SourceAuthorityGateway(ABC):
    """New dedicated DB identity, NOT existing gm_input_reader.

    Implementations must authenticate actual planner principal out-of-band,
    verify offline enrollment + independent source/owner approvals and
    revocations, pin provider/model and current vault/caps/expiry, recheck
    exact six source identities and canonical complete seal in one locked
    transaction. Source consent must cover this exact target model/job
    (including A13 downstream consent). No base tables or generic raw reads.
    Hold all canonical source/revocation, membership, job, profile, quota and
    policy locks until context exit. proof() must recheck absolute expiry and
    current evidence before return. No adapter exists in this proposal.
    """

    @abstractmethod
    def open_locked(self, enrollment: Enrollment):
        """Context manager returning LockedSourceProjection, or fail closed.
        Approvals must be bound to authenticated principal independently of
        caller-supplied IDs; the enrollment itself is not an authorization.
        """


class PrivateStoreOwnerGateway(ABC):
    """Independent storage-owner mediation; NOT a mounted private volume.

    The storage custodian verifies its own current offline approval, exact
    enrollment + actual authenticated planner and exact live transaction
    authorization for the source identity, including tenant/subject and
    actor/job/generation/digest. It must open the exact immutable owned file,
    deny symlinks and verify digest, size and permissions on the same fd.
    Never accept arbitrary paths, return raw publicly, or permit general
    browsing. Revoke under lock until read finishes; no persistent cache.
    """

    @abstractmethod
    def read_exact(self, enrollment: Enrollment, source: SourceIdentity,
                   projection: LockedSourceProjection) -> bytes | None:
        """Internal-only one-file mediation; no concrete adapter provided."""


def _identity(row):
    return SourceIdentity(row.kind, row.id, row.digest, row.source_job,
                          row.source_generation, row.producer)


def _valid_enrollment(e, authority, now):
    if type(e) is not Enrollment or type(authority) is not Authority:
        return False
    k = e.key
    if (type(k) is not ExecutionKey or not _valid_clock(now)
        or not all(_id(x) for x in (k.tenant, k.subject, k.job_id, k.worker_actor,
            e.scope, e.planner_principal, e.owner_approval_id,
            e.source_approval_id, e.storage_approval_id))
        or len({e.owner_approval_id,e.source_approval_id,e.storage_approval_id}) != 3
        or e.planner_principal in (k.subject,k.worker_actor)
        or type(k.lease_generation) is not int or k.lease_generation not in (1,2)
        or not all(_sha(x) for x in (e.seal,e.source_tuple,e.projected_authority_sha))
        or type(e.expires_at) is not int or e.expires_at <= now
        or authority.key != k or authority.role != "GM"
        or authority.scope_grant_id != e.scope or authority.route != "gpt-primary"
        or authority.provider != e.provider or authority.model != e.model
        or not (e.provider == "deepseek" and e.model == "deepseek-flash"
                or e.provider == "openai" and type(e.model) is str and e.model.startswith("gpt-"))
        or _digest(authority) != e.projected_authority_sha
        or type(e.source_identities) is not tuple or len(e.source_identities) != 6
        or any(type(s) is not SourceIdentity for s in e.source_identities)):
        return False
    sources=e.source_identities
    if ({r.kind for r in sources} != set(_KINDS)
        or len({r.receipt for r in sources}) != 6
        or len({r.digest for r in sources}) != 6):
        return False
    for s in sources:
        if not _id(s.receipt) or not _sha(s.digest):return False
        if _KINDS[s.kind][1] is None:
            if any(v is not None for v in (s.source_job,s.source_generation,s.producer)):
                return False
        elif (not _id(s.source_job) or s.source_job == k.job_id or not _id(s.producer)
              or type(s.source_generation) is not int or s.source_generation not in (1,2)):
            return False
    refs=tuple((s.kind,s.receipt,s.digest) for s in sorted(sources,key=lambda r:r.kind))
    if sha256(json.dumps(refs,separators=(", ",": "),ensure_ascii=True).encode("ascii")).hexdigest()!=e.source_tuple:return False
    if len({s.source_job for s in sources if s.source_job is not None})!=4:return False
    return True


class GMCommitmentBrokerProposal:
    """Fixed offline enrollment service. No public raw read or caller authority.

    The process provisioner must bind the immutable enrollment, independently
    authenticated gateways, canonical manifest and content. The projected
    Authority is a deterministic template only, never an issued grant/hold.
    The request builder needs the exact eventual authority fields; execution
    validation is NOT invoked, and the result cannot authorize execution.
    """

    def __init__(self, *, enrollment=None, projected_authority=None,
                 source_gateway=None, storage_gateway=None, manifest=None,
                 content=None, clock=time.time, enabled=False, commitment_observer=None, payload_custody_observer=None):
        self._enrollment=enrollment
        self._authority=projected_authority
        self._source=source_gateway
        self._storage=storage_gateway
        self._manifest=manifest
        self._content=content
        self._clock=clock
        self._enabled=enabled is True
        self._commitment_observer=commitment_observer
        self._payload_custody_observer=payload_custody_observer

    def commitment(self) -> Commitment | None:
        # No caller-selectable tenant, source, model, or arbitrary file path.
        if not self._enabled or (self._commitment_observer is not None and not callable(self._commitment_observer)):return None
        try:
            e,a,clock=self._enrollment,self._authority,self._clock
            if (not isinstance(self._source, SourceAuthorityGateway)
                or not isinstance(self._storage, PrivateStoreOwnerGateway)
                or self._source is self._storage
                or not _valid_enrollment(e,a,clock())):return None
            def valid_proof(p):
                now=clock()
                return (_valid_clock(now) and type(p) is GMScopedProof
                    and p.key==e.key and p.scope_grant_id==e.scope
                    and p.phase=="PLANNED" and p.seal_sha256==e.seal
                    and p.source_tuple_sha256==e.source_tuple
                    and type(p.expires_at) is int and p.expires_at>=e.expires_at>now)
            with self._source.open_locked(e) as locked:
                if not isinstance(locked,LockedSourceProjection):return None
                first=locked.proof()
                if not valid_proof(first):return None
                rows=locked.sources()
                if (type(rows) is not tuple or len(rows)!=6
                    or any(type(r) is not GMInputSource for r in rows)
                    or tuple(sorted(map(_identity,rows),key=lambda r:r.kind))
                       !=tuple(sorted(e.source_identities,key=lambda r:r.kind))):
                    return None
                # Validate all rows before any storage read; the canonical binder
                # subsequently enforces size/UTF8/digest and exact evidence rules.
                for r in rows:
                    if ((r.tenant,r.subject,r.job_id,r.worker,r.scope_grant_id)
                        !=(e.key.tenant,e.key.subject,e.key.job_id,e.key.worker_actor,e.scope)
                        or r.verified is not True or type(r.expires_at) is not int
                        or r.expires_at<e.expires_at or r.expires_at<=clock()):return None
                if not valid_proof(locked.proof()):return None
                consumed=set()
                def private(k,digest):
                    matches=[s for s in e.source_identities
                        if s.source_job is not None
                        and k==ExecutionKey(e.key.tenant,e.key.subject,s.source_job,
                                           s.producer,s.source_generation)
                        and digest==s.digest]
                    if len(matches)!=1 or matches[0] in consumed:return None
                    if not valid_proof(locked.proof()):return None
                    consumed.add(matches[0])
                    return self._storage.read_exact(e,matches[0],locked)
                binding=bind_gm_sources(e.key,e.scope,
                    lambda k,s: rows if (k,s)==(e.key,e.scope) else (),
                    private,clock=clock,provider=e.provider)
                if (binding is None or len(consumed)!=4
                    or _hash_sources(binding)!=e.source_tuple or binding.role_job!=a.role_job):
                    return None
                def evidence(k,receipt):
                    if k!=e.key:return None
                    return next((x for x in binding.evidence if x.artifact_id==receipt),None)
                def never(*args,**kwargs):
                    raise RuntimeError("commitment service cannot execute")
                coordinator=RoleExecutionCoordinator(self._manifest,self._content,
                    expected_manifest_sha256=REVIEWED_MANIFEST,
                    model_routes={"gpt-primary":frozenset({e.model})},
                    current=never,evidence=evidence,claim=never,finish=never,
                    transport=never,audit=lambda event: event.stage=="SKILL_LOAD",clock=clock,
                    enable_gm_strategy_v2=True,provider=e.provider)
                _,request=coordinator._prepare(e.key,a)
                payload=(deepseek_payload if e.provider=="deepseek" else openai_payload)(request)
                if not _sha(request.request_sha256) or type(payload) is not bytes:return None
                result=Commitment(request.request_sha256,sha256(payload).hexdigest(),
                   e.projected_authority_sha,e.source_tuple,e.seal,e.expires_at)
                if locked.proof()!=first or not valid_proof(first):return None
                # Optional private metadata-only review recorder. No raw bytes,
                # provider, or hold authority; default behavior unchanged.
                # Raw payload custody only in a specifically enabled broker-owned sink.
                # Metadata-only observers and default DeepSeek remain unchanged.
                if self._payload_custody_observer is not None and (e.provider!='openai' or not callable(self._payload_custody_observer) or self._payload_custody_observer(result,payload,locked) is not True):return None
                if self._commitment_observer is not None and (e.provider!='openai' or self._commitment_observer(result,sha256(request.schema_json).hexdigest(),locked) is not True):return None
            # Return only after successful transaction/context exit. No source bytes,
            # no executed grant, no credential, no transport or provider action.
            return result if _valid_clock(clock()) and clock()<e.expires_at else None
        except Exception:return None

