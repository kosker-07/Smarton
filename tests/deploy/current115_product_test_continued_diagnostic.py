"""Finite redacted continuation diagnostics. No raw exception, IDs or values."""
from contextvars import ContextVar
import json,subprocess,sys
OPERATIONS=frozenset(("issuer_prepare","issuer_issue","issuer_retire","authorizer","owner_signer","host_signer"))
CATEGORIES=frozenset(("value_error","type_error","key_error","assertion","timeout","os_error","subprocess_error","import_error","pg_error","sqlite_error","runtime_error","other","invalid_terminal","unreported"))
STAGES=frozenset(("entry","gate","input","scope_work","scope_native","scope_identity","scope_scratch","scope_binding","scope_decision","scope_key_policy","scope_external_policy","scope_original_owner","request_lock_open","request_lock_ready","request_lock_recheck",
 "witness_runtime","witness_archive","witness_archive_original_identity","witness_archive_digest","witness_archive_network","witness_queue","witness_customer_packet","witness_entitlement","witness_policy","witness_native_issuer","witness_customer_app","witness_customer_exec","witness_customer_parse","witness_reviewer_app","witness_networks","witness_reviewer_browser","witness_reviewer_keys","witness_reviewer_sqlite","witness_queue_recheck","customer_witness_context_can_submit_false","customer_witness_entry","customer_witness_gate","customer_witness_protected_binding","customer_witness_role_factories","customer_witness_session_authority","customer_witness_queued_linkage","customer_witness_linkage_binding_expiry","customer_witness_linkage_file","customer_witness_linkage_open","customer_witness_linkage_schema","customer_witness_linkage_row","customer_witness_linkage_session_shape","customer_witness_linkage_request_hash","customer_witness_linkage_row_expiry","customer_witness_linkage_phase","customer_witness_linkage_resolver","customer_witness_linkage_context","customer_witness_context_resolve","customer_witness_context_exact","customer_witness_encode",
 "issuer_prepare_instruction","issuer_prepare_custody","issuer_prepare_keys","issuer_prepare_pin","issuer_policy_derive","issuer_once","issuer_key","issuer_policy_verify","issuer_publish","issuer_key_retire","issuer_retire_inventory",
 "authorizer_once","authorizer_key","authorizer_verify","authorizer_publish","owner_once","owner_key","owner_permission_verify","owner_publish",
 "host_contract","host_material","host_initial_config","host_catalogue","host_socket","host_lock","host_reserved_start","host_reserved_a01","host_descriptor","host_once","host_key","host_verify","host_publish",
 "setup_gate","setup_custody","setup_prepared","setup_key_fds","setup_customer_key","setup_session_fd","setup_candidate","candidate_live","candidate_apps","candidate_pins","candidate_native","candidate_reviewer","candidate_validate","setup_candidate_fd","setup_issuer","setup_issued_key_policy","setup_policy_verify","setup_authorizer","setup_decision_verify","setup_owner_signer","setup_owner_permission","setup_relay_projection","setup_relay_reserve","setup_phase_lock","setup_cert_fds","setup_host_signer","setup_host_verify","setup_catalogue","setup_start_relays","setup_live_host","setup_context","setup_cleanup"))
_STAGE=ContextVar("continued_stage",default="entry")
_CHILD=ContextVar("continued_child",default=None)
_LAST=ContextVar("continued_last_setup",default=None)
PREFIX=b"PRODUCT_TEST_CONTINUED_CHILD_DIAGNOSTIC "
def begin():
    _STAGE.set("entry");_CHILD.set(None);_LAST.set(None)
def mark(stage):
    if stage not in STAGES:raise ValueError("unknown continuation diagnostic stage")
    _STAGE.set(stage)
def current_stage():
    stage=_STAGE.get();return stage if stage in STAGES else "entry"
def category(exc):
    if isinstance(exc,(TimeoutError,subprocess.TimeoutExpired)):return "timeout"
    if isinstance(exc,subprocess.SubprocessError):return "subprocess_error"
    if isinstance(exc,KeyError):return "key_error"
    if isinstance(exc,TypeError):return "type_error"
    if isinstance(exc,AssertionError):return "assertion"
    if isinstance(exc,ImportError):return "import_error"
    if type(exc).__module__.split(".")[0]=="psycopg":return "pg_error"
    if type(exc).__module__.split(".")[0]=="sqlite3":return "sqlite_error"
    if isinstance(exc,ValueError):return "value_error"
    if isinstance(exc,OSError):return "os_error"
    if isinstance(exc,RuntimeError):return "runtime_error"
    return "other"
def _canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def _valid(v,expected=None):
    return type(v) is dict and set(v)=={"operation","stage","category"} and type(v["operation"]) is str and v["operation"] in OPERATIONS and (expected is None or v["operation"]==expected) and type(v["stage"]) is str and v["stage"] in STAGES and type(v["category"]) is str and v["category"] in CATEGORIES
def child_failure(operation,exc):
    if operation not in OPERATIONS:operation="owner_signer"
    v=dict(operation=operation,stage=_STAGE.get(),category=category(exc))
    if not _valid(v):v=dict(operation=operation,stage="entry",category="other")
    print((PREFIX+_canonical(v)).decode("ascii"),file=sys.stderr,flush=True)
def parse_child(raw,operation,*,invalid_terminal=False):
    fallback=dict(operation=operation,stage="entry",category="invalid_terminal" if invalid_terminal else "unreported")
    if operation not in OPERATIONS:raise ValueError("unknown child operation")
    if type(raw) is not bytes or len(raw)>65536:return fallback
    lines=[x for x in raw.splitlines() if x.startswith(PREFIX)]
    if len(lines)!=1 or len(lines[0])>512:return fallback
    try:
        payload=lines[0][len(PREFIX):];v=json.loads(payload.decode("ascii"))
        if _valid(v,operation) and _canonical(v)==payload:return v
    except Exception:pass
    return fallback
def remember_child(raw,operation,*,invalid_terminal=False):
    _CHILD.set(parse_child(raw,operation,invalid_terminal=invalid_terminal))
def remember_setup_failure(exc):
    stage=_STAGE.get();child=_CHILD.get()
    _LAST.set(dict(stage=stage if stage in STAGES else "entry",category=category(exc),child=child if _valid(child) else None))
def consume_setup_diagnostic():
    value=_LAST.get();_LAST.set(None)
    return value if validate_setup_diagnostic(value) else None
def validate_setup_diagnostic(v):
    return type(v) is dict and set(v)=={"stage","category","child"} and type(v["stage"]) is str and v["stage"] in STAGES and type(v["category"]) is str and v["category"] in CATEGORIES and (v["child"] is None or _valid(v["child"]))
