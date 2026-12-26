"""Pure native115 prospective A01 scratch binding preflight; NOT activation.

The second independent root-only approval is generated only after real native
claim and launch review. This module never connects, enrolls, grants, or sends.
A separately reviewed root-peer harness must compare all observed fields from a
locked current canonical transaction; a caller-supplied observation is not
authority. No descriptor can extend the original lease or approve a replay.
"""
from dataclasses import dataclass
from hashlib import sha256
import fcntl
import json
import os
import re
import stat
from .current115_native_a01_endpoint_profile import NativeApproval, SCOPE

PURPOSE = "SMARTON_CURRENT115_A01_WRAPPER_SCRATCH_BINDING_V1"
PLAN = "e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58"
FIELDS = frozenset(("purpose", "native_approval_sha", "profile_scope",
    "cluster_identifier", "journal_sha", "profile_plan_sha", "native_request_sha",
    "tenant_id", "subject", "request_key", "job_id", "worker_actor",
    "generation", "epoch", "request_sha", "payload_sha", "configuration_sha",
    "manifest_sha", "launch_sha", "owner_actor", "operator_actor",
    "launch_reviewer_actor", "operator_approval_until", "expires_at", "fixture_only"))
DIGESTS = frozenset(("native_approval_sha", "journal_sha", "profile_plan_sha",
    "native_request_sha", "request_sha", "payload_sha", "configuration_sha",
    "manifest_sha", "launch_sha"))
LABELS = frozenset(("tenant_id", "subject", "worker_actor", "owner_actor",
    "operator_actor", "launch_reviewer_actor"))

def _need(ok):
    if ok is not True:
        raise ValueError("native115 A01 scratch binding HOLD")

def _digest(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None

def _pairs(items):
    result = {}
    for key, value in items:
        _need(key not in result)
        result[key] = value
    return result

@dataclass(frozen=True, slots=True, repr=False)
class BindingCandidate:
    approval_sha256: str
    # Canonical immutable bytes; no live DB authority.
    canonical_record: bytes

def parse_binding(raw, *, expected_sha256, native_approval, observed, now,
                  lease_until, launch_until):
    """Compare the root descriptor to independently measured exact plan metadata.

    The observed map is the exact FIELDS minus purpose/expiry and must be obtained
    under actual root-peer canonical checks, not from an HTTP request or a GUC.
    No SQL or privilege operation is implemented here.
    """
    try:
        _need(type(raw) is bytes and 0<len(raw)<=8192 and _digest(expected_sha256))
        _need(sha256(raw).hexdigest()==expected_sha256)
        _need(type(native_approval) is NativeApproval and type(now) is int and now>0)
        _need(type(lease_until) is int and type(launch_until) is int)
        v=json.loads(raw.decode("ascii"), object_pairs_hook=_pairs)
        _need(type(v) is dict and set(v)==FIELDS)
        canonical=(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
        _need(raw==canonical)
        _need(v["purpose"]==PURPOSE and v["profile_scope"]==SCOPE and v["profile_plan_sha"]==PLAN)
        _need(all(_digest(v[k]) for k in DIGESTS))
        _need(all(type(v[k]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}",v[k]) is not None for k in LABELS))
        _need(type(v["cluster_identifier"]) is str and re.fullmatch(r"[0-9]{19,20}",v["cluster_identifier"]) is not None)
        _need(all(type(v[k]) is str and re.fullmatch(r"[a-f0-9]{48}",v[k]) is not None for k in ("request_key","job_id")))
        _need(v["request_key"]!=v["job_id"] and sha256(v["request_key"].encode("ascii")).hexdigest()==v["native_request_sha"])
        _need(type(v["generation"]) is int and v["generation"]==1 and type(v["epoch"]) is int and v["epoch"]==1 and v["fixture_only"] is True)
        _need(v["launch_reviewer_actor"] not in (v["subject"],v["worker_actor"],v["owner_actor"],v["operator_actor"]))
        _need((v["native_approval_sha"],v["cluster_identifier"],v["journal_sha"],v["profile_plan_sha"],v["native_request_sha"])==
            (native_approval.approval_sha256,native_approval.cluster_identifier,native_approval.journal_sha256,native_approval.plan_sha256,native_approval.native_request_sha256))
        _need(type(v["expires_at"]) is int and type(v["operator_approval_until"]) is int)
        _need(now<v["expires_at"]<=min(v["operator_approval_until"],lease_until,launch_until) and now<v["operator_approval_until"]<=native_approval.expires_at)
        keys=FIELDS-{"purpose","expires_at","operator_approval_until"}
        _need(type(observed) is dict and set(observed)==keys)
        _need(all(type(observed[k]) is type(v[k]) and observed[k]==v[k] for k in keys))
        return BindingCandidate(expected_sha256,canonical)
    except Exception:
        raise ValueError("native115 A01 scratch binding HOLD") from None

def binding_from_root_fd(fd, **expected):
    """Root-owned, read-only sealed descriptor; provenance is external to parser."""
    _need(type(fd) is int and fd>=0 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    a=os.fstat(fd)
    _need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,a.st_nlink,stat.S_IMODE(a.st_mode))==(0,0,1,0o400) and 0<a.st_size<=8192)
    raw=os.pread(fd,8193,0);b=os.fstat(fd)
    ident=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_nlink,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    _need(ident(a)==ident(b) and len(raw)==a.st_size)
    return parse_binding(raw,**expected)
