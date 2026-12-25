"""Strict public diagnostic shape for disposable child processes, no raw output."""
import json,re
STAGES=frozenset(("active","preflight","metadata_request","consume_metadata","arm_dispatch","canonical_dispatch","reverify","cipher_count","durable_wire_admission","postcommit_deny","postcommit_wire_witness","loopback_positive_reply","private_response_observation","canonical_unknown","protected_response_handoff","mark_unknown"))
ERRORS=frozenset(("Blocked","RPCBlocked","StartupBlocked","QueryCanceled","LockNotAvailable","InsufficientPrivilege","OperationalError","InvalidTag","ValueError","TimeoutError","AssertionError","OSError","HTTPException","PermissionError","FileNotFoundError","JSONDecodeError"))
WORKER=frozenset(("private_dsns_denied","ip_denied","no_ipc_payload"))
def diagnostic(raw):
    for line in raw.splitlines():
        match=re.fullmatch(rb"REVIEW_BLOCKED ([a-z_]+) ([A-Za-z0-9_]+)",line)
        if match:
            stage,error=(x.decode("ascii") for x in match.groups())
            if stage in STAGES and error in ERRORS:return stage+" "+error
    return None
def worker_status(raw):
    try:v=json.loads(raw)
    except (UnicodeDecodeError,json.JSONDecodeError):return None
    return v if type(v) is dict and set(v)==WORKER and all(type(x) is bool for x in v.values()) else None
def setup_status(raw):
    try:v=json.loads(raw)
    except (UnicodeDecodeError,json.JSONDecodeError):return {"broker_output":"unexpected"}
    if type(v) is dict and set(v)=={"broker_setup_failure","line"} and v["broker_setup_failure"] in ERRORS and type(v["line"]) is int and 0<v["line"]<100000:return v
    return {"broker_output":"unexpected"}
