"""Finite one-shot owner/current refusal observation before retirement.
No authority change, raw actor, request, exception, deadline or role state.
"""
from contextvars import ContextVar
import time
from tests.deploy.current115_product_test_continued_diagnostic import CATEGORIES,category
STAGES=frozenset(("owner_entry","owner_continue_gate","owner_continue_binding","owner_continue_live_scope","owner_continue_queued","owner_continue_customer_session","owner_continue_permission","owner_continue_expiry","owner_continue_reviewer","owner_continue_bridge","owner_continue_capsule","owner_continue_current",
 "owner_bridge_gate","owner_bridge_binding","owner_bridge_permission","owner_bridge_actor","owner_bridge_request","owner_bridge_zero","owner_bridge_session","owner_bridge_compile","owner_bridge_start","owner_bridge_profiles_compile","owner_bridge_claim_compile","owner_bridge_configuration","owner_bridge_reviewer","owner_bridge_before_manifest","owner_bridge_prospective","owner_bridge_owner_manifest","owner_bridge_after_manifest","owner_bridge_capsule",
 "owner_bridge_start_activate","owner_bridge_start_principals","owner_bridge_start_memberships","owner_bridge_wrong_uid","owner_bridge_no_window","owner_bridge_window","owner_bridge_actual_start","owner_bridge_duplicate_start","owner_bridge_round","owner_bridge_five_jobs",
 "owner_panel_live_scope","owner_panel_queued","owner_panel_permission","owner_panel_customer_session","owner_panel_reviewer","owner_panel_local_peer","owner_panel_local_connect","owner_panel_local_identity","owner_panel_baseline_gate","owner_panel_baseline_role","owner_panel_baseline_flags","owner_panel_baseline_browser","owner_panel_baseline_temp","owner_panel_baseline_local","owner_panel_baseline_count","owner_panel_local_grant",
 "owner_panel_enroll_scope","owner_panel_enroll_policy","owner_panel_enroll_owner_membership","owner_panel_enroll_other_memberships","owner_panel_enroll_seed","owner_panel_enroll_owner","owner_panel_enroll_verify","owner_panel_phase_entry","owner_panel_phase_publish","owner_panel_phase_role_grant","owner_panel_browser_password","owner_panel_role_mtls","owner_panel_root_operator","owner_panel_business_entitlement","owner_panel_capsule"))
ROLES=frozenset(("smarton_admin","snapshot_owner","snapshot_seed","customer_strategy_starter","customer_strategy_dispatcher","customer_strategy_limit_admin","a01_source_approver","a01_source_importer","a01_plan_reader","a01_source_reader","a01_hold_writer","vault_admin_issuer","vault_writer","owner_spend_approver","role_attempt_runtime","customer_strategy_manifest_gate","profile_writer","profile_approver","customer_strategy_launch_reviewer","browser_session_runtime"))
EXPIRY=frozenset(("expired","under5","5to15","over15","unknown"))
_POSITION=ContextVar("owner_current_position",default=("owner_entry",None))
_LAST=ContextVar("owner_current_failure",default=None)
_OPERATOR=ContextVar("owner_current_root_operator",default=None)
OPERATOR_CHECKS=frozenset(("owner_bridge_wrong_uid","owner_bridge_no_window","owner_bridge_actual_start","owner_bridge_duplicate_start","owner_bridge_round","owner_entry"))
OPERATOR_OUTCOMES=frozenset(("HOLD","REFUSED","STARTED","ALREADY","unreturned","unrecognized"))
def begin_owner():
    _POSITION.set(("owner_entry",None));_LAST.set(None);_OPERATOR.set(None)
def mark_owner(stage,role=None):
    # Diagnostics do not create new failures if an unexpected stage/role
    # appears. Never emit that value, including caller-provided role text.
    _POSITION.set((stage if type(stage) is str and stage in STAGES else "owner_entry",
                   role if type(role) is str and role in ROLES else None))
def owner_position():return _POSITION.get()
def restore_owner_position(position):
    if type(position) is tuple and len(position)==2:mark_owner(*position)
def expiry_class(expires_at,now):
    if type(expires_at) is not int or type(now) not in (int,float):return "unknown"
    remaining=expires_at-now
    return "expired" if remaining<=0 else "under5" if remaining<5 else "5to15" if remaining<=15 else "over15"
def _valid_operator(value):
    return value is None or (type(value) is dict and set(value)=={"mode","variant","outcome","check_stage","entry_expiry_class","return_expiry_class"} and type(value["mode"]) is str and value["mode"] in ("start","round") and type(value["variant"]) is str and value["variant"] in ("normal","wrong_uid") and type(value["outcome"]) is str and value["outcome"] in OPERATOR_OUTCOMES and type(value["check_stage"]) is str and value["check_stage"] in OPERATOR_CHECKS and type(value["entry_expiry_class"]) is str and value["entry_expiry_class"] in EXPIRY and (value["return_expiry_class"] is None or type(value["return_expiry_class"]) is str and value["return_expiry_class"] in EXPIRY))
def begin_root_operator(mode,variant,check_stage,expires_at):
    # Recording the reviewed check/variant is not an authorization decision.
    if type(mode) is not str or mode not in ("start","round") or type(variant) is not str or variant not in ("normal","wrong_uid"):
        _OPERATOR.set(None);return
    stage=check_stage if type(check_stage) is str and check_stage in OPERATOR_CHECKS else "owner_entry"
    _OPERATOR.set(dict(mode=mode,variant=variant,outcome="unreturned",check_stage=stage,entry_expiry_class=expiry_class(expires_at,time.time()),return_expiry_class=None))
def finish_root_operator(outcome,expires_at):
    v=_OPERATOR.get()
    if not _valid_operator(v) or v is None:return
    # Host's original outcome check remains unchanged. Never record raw.
    fixed=outcome if type(outcome) is str and outcome in ("HOLD","REFUSED","STARTED","ALREADY") else "unrecognized"
    _OPERATOR.set(dict(v,outcome=fixed,return_expiry_class=expiry_class(expires_at,time.time())))
def validate_owner_current_diagnostic(value):
    return type(value) is dict and set(value)=={"stage","category","role","expiry_class","root_operator"} and type(value["stage"]) is str and value["stage"] in STAGES and type(value["category"]) is str and value["category"] in CATEGORIES and (value["role"] is None or type(value["role"]) is str and value["role"] in ROLES) and type(value["expiry_class"]) is str and value["expiry_class"] in EXPIRY and _valid_operator(value["root_operator"])
def remember_owner_failure(exc,expires_at=None):
    if _LAST.get() is not None:return
    stage,role=owner_position();op=_OPERATOR.get();value=dict(stage=stage,category=category(exc),role=role,expiry_class=expiry_class(expires_at,time.time()),root_operator=op if _valid_operator(op) else None)
    if validate_owner_current_diagnostic(value):_LAST.set(value)
def consume_owner_current_diagnostic():
    v=_LAST.get();_LAST.set(None)
    return v if validate_owner_current_diagnostic(v) else None
