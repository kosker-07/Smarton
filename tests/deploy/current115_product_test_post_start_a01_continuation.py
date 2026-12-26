"""Dormant post-START A01 continuation graph; absolutely no operations.

This is an immutable metadata-only handoff shape, not a protected decision
or continuation runner. Existing PhaseOne/PhaseTwoReviewedMetadata types
do not prove actual fresh MFA, retirement, signed decision custody or live
role authorization. An independently reviewed host must establish all these
facts and derive expected commitments and expiry from actual protected data.
No original START/request resubmission, provider or role activation exists.
"""
from dataclasses import dataclass
from tests.deploy.current115_product_test_post_start_a01 import (
    PhaseOne,PhaseTwoReviewedMetadata,PHASE2_ROLES,need,hexn,
)

# Ordered REVIEW labels, never dynamically resolved or callable.
STEPS=("verify_live_original_phase1","verify_fresh_mfa_and_signed_final_decision",
       "verify_exact_phase2_role_scope","profiles","prospective","owner_manifest",
       "a01_hold_claim_presend","observe_current_capsule","retire_phase2")

@dataclass(frozen=True,slots=True)
class DormantPostStartPlan:
    phase1_commitment:str
    binding_sha:str
    decision_sha:str
    original_deadline_us:int
    requested_until_us:int
    a01_job:str
    roles:tuple=tuple(sorted(PHASE2_ROLES))
    steps:tuple=STEPS
    execution_authorized:bool=False

def review_plan(*,phase1,decision,expected_phase1_commitment,
                expected_binding_sha,expected_decision_sha,requested_until_us,now_us):
    """Pure shape comparison. Expected commitments are comparison data only.

    The future host must derive them independently, and read actual current
    PhaseOne and fresh signed decision (never old or identity-only receipt).
    This function cannot verify the actual signature or one-shot custody.
    """
    need(type(phase1)is PhaseOne and phase1.execution_authorized is False)
    need(type(decision)is PhaseTwoReviewedMetadata and decision.execution_authorized is False)
    need(all(hexn(x,64) for x in (phase1.commitment,phase1.binding_sha,decision.decision_sha,
          expected_phase1_commitment,expected_binding_sha,expected_decision_sha)))
    need((phase1.commitment,phase1.binding_sha,decision.decision_sha)==
         (expected_phase1_commitment,expected_binding_sha,expected_decision_sha))
    need(decision.decision_sha not in (phase1.commitment,phase1.binding_sha))
    need(type(phase1.a01_job)is str and 0<len(phase1.a01_job)<=64)
    need(type(phase1.deadline_us)is int and type(requested_until_us)is int and type(now_us)is int)
    need(0<=now_us<requested_until_us<=min(phase1.deadline_us,now_us+120_000_000))
    return DormantPostStartPlan(phase1.commitment,phase1.binding_sha,decision.decision_sha,
                                phase1.deadline_us,requested_until_us,phase1.a01_job)

def continue_post_start_a01(*,panel,plan):
    # Always HOLD before even reading panel or plan. No operational gate,
    # callback, role material, source access, DB read or future auto fallback.
    need(False)
