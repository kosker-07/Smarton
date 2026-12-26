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

# Review-only extraction from pinned historical owner bridge. Neither these
# strings nor the SQL below are passed to compile/exec or a connection.
# The *final signed decision* must bind a single expiry to all of these
# operations; PhaseTwoReviewedMetadata has no verified expiry or custody.
OWNER_MANIFEST_SQL="SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,to_timestamp(%s),50000,%s)"

def _cut_once(source,start,end,replacement):
    need(source.count(start)==source.count(end)==1)
    i=source.index(start);j=source.index(end)
    need(i<j)
    return source[:i]+replacement+source[j:]

def review_canonical_tail_source():
    """Fixed, inert Python source excerpts only; no caller source input.

    Hard HOLDs represent three actual missing authorizations:
    - independently protected fresh customer session and scoped profile_reader;
      prior preliminary reviewer identity or old browser cannot supply these.
    - verified existing synthetic budget/cap/vault plus exact independent
      config review (never seed or rotate as part of final-authorized claim).
    - separately authorized manifest gate and launch actor bindings,
      not direct snapshot_owner table inserts by the continuation.
    A separately reviewed final host must install those narrowly and prove
    them before these excerpts can become executable. No such host exists.
    """
    from tests.deploy.current115_product_test_owner_current_bridge import (
        compile_owner_current_sources,function,swap,
    )
    source=compile_owner_current_sources()
    profile=function(source["profiles"],"profiles_before_manifest")
    profile=swap(profile,"def profiles_before_manifest(panel,d,check):",
        "def profiles_before_manifest(panel,d,check,*,expires_at):")
    profile=swap(profile,"    product_owner_current_guard()","    need(False)  # protected fresh customer session and exact profile_reader unresolved")
    profile=swap(profile,"    until=int(time.time())+3600;versions={}",
        "    need(type(expires_at) is int and int(time.time())<expires_at);until=expires_at;versions={}")

    prospective=function(source["prospective"],"prospective_setup")
    prospective=swap(prospective,"    product_owner_current_guard()","    need(False)  # independent reviewed configuration custody unresolved")
    prospective=_cut_once(prospective,'    with panel.connect("snapshot_owner") as c:',
        '    check("prospective_independently_reviewed_distinct_A01_and_GM_config_rows"',
        "    # Configuration rows must already match the distinct independent reviewer.\n")

    before=function(source["claim_launch"],"before_manifest")
    before=swap(before,"def before_manifest(panel,key,envelope,cmd):",
        "def before_manifest(panel,key,envelope,cmd,*,d,cred,generation,expires_at):")
    before=swap(before,'    open_roles(panel,cmd);STATE["role_activation"]=True',
        "    need(False)  # protected session, existing budget and fixture-only vault custody unresolved")
    before=_cut_once(before,'    with panel.pg.connect("snapshot_seed",panel.pg.ROLES["snapshot_seed"]) as c:',
        "    stagekey=ExecutionKey(", "    # No direct seed, vault grant or key rotation.\n    def factory(role):return lambda:connect(panel,role)\n    STATE[\"profiles\"]=profiles_before_manifest(panel,d,check,expires_at=expires_at)\n")
    before=swap(before,'    j=h("customer-strategy-stage-1|"+key+"|A01")[:48]',
        '    j=h("customer-strategy-stage-1|"+key+"|A01")[:48]\n    need(type(expires_at) is int and int(time.time())<expires_at)\n    deadline=panel.admin("SELECT floor(extract(epoch FROM deadline))::bigint FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j))[0][0]\n    need(expires_at<=deadline)')
    before=swap(before,'    model="gpt-approved-test";deadline=panel.admin("SELECT floor(extract(epoch FROM deadline))::bigint FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j))[0][0]','    model="gpt-approved-test"')
    before=swap(before,"int(time.time())+1800,True)))","expires_at,True)))")
    before=swap(before,"    now=int(time.time());lease=now+55",
        "    now=int(time.time());need(type(expires_at) is int and now<expires_at<=deadline)\n    lease=min(now+55,expires_at-4);need(now+8<lease)")
    before=swap(before,"deadline,lease,now+59,now+59,",
        "deadline,lease,min(now+59,expires_at),min(now+59,expires_at),")
    before=swap(before,"1000000,1000000,now+3600)","1000000,1000000,expires_at)")

    after=function(source["claim_launch"],"after_manifest")
    after=swap(after,"def after_manifest(panel,key,envelope,cmd):",
        "def after_manifest(panel,key,envelope,cmd):\n    need(False)  # independently installed exact gate/review bindings unresolved")
    after=_cut_once(after,'    with panel.pg.connect("snapshot_owner",panel.pg.ROLES["snapshot_owner"]) as c:',
        "    def prep(", "    # No direct gate or review binding insertion.\n")
    # The positive continuation must not make mutation-shaped wrong-scope
    # or replay probes; those remain in the separate existing proof suite.
    after=swap(after,'    check("positive_wrong_job_prepare_refused",prep(key),False)\n',"")
    after=swap(after,'    check("positive_prepare_replay_refused",prep(),False)\n',"")
    after=swap(after,'    def prep(job=j,execution=p):','    def prep():')
    after=swap(after,'(t,s,key,job,Jsonb(w),Jsonb(execution)))','(t,s,key,j,Jsonb(w),Jsonb(p)))')

    claim=function(source["claim_launch"],"claim_actual")
    claim=swap(claim,"def claim_actual(panel,key,envelope):",
        "def claim_actual(panel,key,envelope):\n    need(False)  # final signed decision and launch binding custody unresolved")
    claim=_cut_once(claim,"    def denied(","    def count_state(","")
    for probe in ('    check("claim_wrong_tenant_derive_denied",derive(panel.other_tenant),False)\n',
                  '    check("claim_derive_replay_denied",derive(),False)\n',
                  '    check("claim_wrong_tenant_denied",denied(panel.other_tenant))\n'):
        claim=swap(claim,probe,"")
    claim=swap(claim,"    def derive(tenant=t):","    def derive():")
    claim=swap(claim,'(tenant,s,key,j,Jsonb(w),Jsonb(p)))','(t,s,key,j,Jsonb(w),Jsonb(p)))')
    claim=swap(claim,"    def holder(tenant=t):","    def holder():")
    claim=swap(claim,"WorkerScope(tenant,s,k.worker_actor)","WorkerScope(t,s,k.worker_actor)")
    claim=swap(claim,'"claim_negatives_leave_original_planned"','"claim_before_claim_original_planned"')
    claim=_cut_once(claim,'    # Original canonical claim, no retry/extra authority.',
        '    check("claim_actual_lease_generation"',
        "    # One durable claim call only; no diagnostic role change or retry.\n    claim=claimant.claim()\n")
    claim=_cut_once(claim,'    check("launch_unbound_reviewer_refused",approve(),False)',
        '    tick=time.monotonic()\n    check("launch_independent_exact_approval"',
        "    # Preexisting exact independent launch reviewer binding required.\n")
    claim=swap(claim,'    check("launch_replay_refused",approve(),False)\n',"")
    claim=swap(claim,"    def approve(plan_hash=plan_sha,request_hash=request.request_sha256,payload_hash=payload,expires=a.lease_until):","    def approve():")
    claim=swap(claim,"(plan_hash,request_hash,payload_hash,expires))","(plan_sha,request.request_sha256,payload,a.lease_until))")
    # Preserve the original exact canonical one-time launch and PRESEND
    # operations; no transport, key resolution, receipt, or acceptance.
    return (profile,prospective,before,after,claim)
