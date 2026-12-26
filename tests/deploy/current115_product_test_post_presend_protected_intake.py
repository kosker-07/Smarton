"""Prospective protected intake for exact synthetic post-PRESEND decision.

This adapter verifies files and signed metadata only. It does NOT record an
accepted decision, acquire a database lock, enroll a broker, or authorize
execution. The fixed independent current host and DB replay-safe canonical
admission RPC are not yet reviewed; actual admission remains hard HOLD.
"""
import json,os
from hashlib import sha256
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_live_owner_current_continuation import canonical,need,pairs,hexn
from tests.deploy.current115_product_test_post_presend_broker_enrollment import (
    CurrentPresendObservation,HistoricalActorObservation,validate_enrollment_metadata,
)
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_PRESEND_PROTECTED_INTAKE_PIN_V1"
FIELDS=frozenset(("purpose","decision_sha","public_sha","retired_public_shas","authorizer","broker_actor",
                 "binding_sha","scratch_sha","phase1_sha","final_decision_sha","presend_sha","expires_at"))
# Empty on purpose: no reviewed actual host/verifier/replay transaction exists.
REVIEWED_INTAKE_HOST_PINS=()

def _digest(raw):return sha256(raw).hexdigest()
def _read_distinct_fds(fds):
    need(type(fds) is tuple and len(fds)==4 and all(type(fd) is int and fd>=0 for fd in fds)
         and len(set(fds))==4)
    def identity(fd):
        s=os.fstat(fd)
        return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    before=tuple(identity(fd) for fd in fds)
    need(len({v[:2] for v in before})==4)
    # Existing root-owned single-link immutable read-only FD verifier.
    raw=tuple(_read_fd(fd,limit) for fd,limit in zip(fds,(4096,8192,64,32),strict=True))
    need(tuple(identity(fd) for fd in fds)==before)
    return raw

def compare_protected_intake(*,pin_fd,decision_fd,signature_fd,public_fd,expected_pin_sha,
                             current,expected_history,now):
    """Comparison only. expected_pin_sha MUST be independently pinned by
    the future fixed reviewed host, not derived from caller's file bytes.
    This public test helper and caller-shaped current/history are not authority.
    No replay persistence; existing metadata validator's zero-row checks
    are comparison preflight only.
    """
    need(type(current) is CurrentPresendObservation and type(expected_history) is HistoricalActorObservation)
    need(hexn(expected_pin_sha,64) and type(now) is int and now>0)
    pin,decision,signature,public=_read_distinct_fds((pin_fd,decision_fd,signature_fd,public_fd))
    need(_digest(pin)==expected_pin_sha)
    v=json.loads(pin.decode("ascii"),object_pairs_hook=pairs)
    need(type(v) is dict and set(v)==FIELDS and pin==canonical(v) and v["purpose"]==PURPOSE)
    for k in ("binding_sha","scratch_sha","phase1_sha","final_decision_sha","presend_sha"):
        want=getattr(current,k);need(hexn(want,64) and v[k]==want)
    need(type(v["expires_at"]) is int and now<v["expires_at"]<=min(now+120,current.lease_until,current.final_scope_until,
                                                 current.original_deadline_us//1000000,current.budget_until,current.provider_policy_until))
    need(type(v["retired_public_shas"]) is list)
    verdict=validate_enrollment_metadata(raw=decision,signature=signature,public=public,
        expected_decision_sha=v["decision_sha"],expected_public_sha=v["public_sha"],
        retired_public_shas=tuple(v["retired_public_shas"]),expected_authorizer=v["authorizer"],
        expected_broker_actor=v["broker_actor"],current=current,expected_history=expected_history,now=now)
    need(verdict.execution_authorized is False and verdict.expires_at<=v["expires_at"])
    return verdict

def accept_current_enrollment(*,work_fd,intent_fd,intent_pin_fd):
    """No actual verifier writer or atomic canonical enrollment yet.

    The next independent review must pin fixed host provenance, same-live
    protected observation/role identity, and implement persistent one-shot
    accepted decision + locked canonical binding/send-enable transaction.
    File comparison or a local consumed flag is not replay protection.
    """
    need(False)
