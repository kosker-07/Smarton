"""Bounded precleanup live-host/relay observation; no authorization effect."""
from contextvars import ContextVar
import re,subprocess,time
_STATES=frozenset(("created","running","paused","restarting","removing","exited","dead","unknown"))
_EXPIRY=frozenset(("expired","under5","5to15","over15","unknown"))
_LAST=ContextVar("setup_live_host_observation",default=None)
def _unknown():return dict(state="unknown",exit=None,oom=None,relay=None)
def expiry_class(expires_at,now):
    if type(expires_at) not in (int,float) or type(now) not in (int,float):return "unknown"
    remaining=expires_at-now
    return "expired" if remaining<=0 else "under5" if remaining<5 else "5to15" if remaining<=15 else "over15"
def _host_valid(value):
    if value is None:return True
    try:
        from tests.deploy.current115_product_test_continued_phase_host import validate_live_host_diagnostic
        return validate_live_host_diagnostic(value) is True
    except Exception:return False
def _relay_valid(value):
    if value is None:return True
    if type(value) is not dict or set(value)!={"stage","category"} or any(type(x) is not str or re.fullmatch(r"[a-z0-9_]{1,48}",x) is None for x in value.values()):return False
    try:
        from tests.deploy.current115_product_test_private_phase_relay import parse_relay_hold
        raw=("PRODUCT_TEST_PRIVATE_RELAY_HOLD "+value["stage"]+" "+value["category"]+"\n").encode("ascii")
        return parse_relay_hold(raw)==value
    except Exception:return False
def validate_setup_live_host_observation(value):
    if type(value) is not dict or set(value)!={"expiry_class","host","peers"} or type(value["expiry_class"]) is not str or value["expiry_class"] not in _EXPIRY or not _host_valid(value["host"]):return False
    peers=value["peers"]
    if type(peers) is not dict or set(peers)!={"start","a01"}:return False
    for v in peers.values():
        if type(v) is not dict or set(v)!={"state","exit","oom","relay"} or type(v["state"]) is not str or v["state"] not in _STATES:return False
        if not (v["exit"] is None or type(v["exit"]) is int and 0<=v["exit"]<=255):return False
        if not (v["oom"] is None or type(v["oom"]) is bool) or not _relay_valid(v["relay"]):return False
    return True
def _owned_peer(s,phase,signed):
    observed=_unknown()
    try:
        name=s.prefix+"-"+phase+"-client"
        if signed["name"]!=name:return observed
        actual=s.owned("container",name)
        cid=actual["Id"]
        if type(cid) is not str or re.fullmatch(r"[a-f0-9]{64}",cid) is None or (cid,actual["Image"])!=(signed["container_id"],signed["image_id"]):return observed
        state=actual["State"];status=state["Status"];exit_code=state["ExitCode"];oom=state["OOMKilled"]
        observed={"state":status if type(status) is str and status in _STATES else "unknown","exit":exit_code if type(exit_code) is int and 0<=exit_code<=255 else None,"oom":oom if type(oom) is bool else None,"relay":None}
        # Exact already owned/signed relay only; never emit captured raw logs.
        try:
            from tests.deploy.current115_product_test_private_phase_relay import parse_relay_hold
            p=subprocess.run(["docker","logs","--tail","20",cid],capture_output=True,timeout=3)
            # The reviewed relay emits its sole exact marker to stderr.
            # Do not concatenate or strip either stream; unexpected output
            # only suppresses the diagnostic, never the original guard.
            if p.returncode==0 and p.stdout==b"" and type(p.stderr) is bytes and 0<len(p.stderr)<=160:
                marker=parse_relay_hold(p.stderr)
                if _relay_valid(marker):observed["relay"]=marker
        except Exception:pass
    except Exception:pass
    return observed
def reset_setup_live_host_observation():_LAST.set(None)
def capture_setup_live_host_observation(s,signed_peers,expires_at):
    """Call only after actual verify_live_host failed and BEFORE cleanup.
    Does not raise/mask the actual refusal or modify the original lease.
    """
    obs={"expiry_class":expiry_class(expires_at,time.time()),"host":None,"peers":{"start":_unknown(),"a01":_unknown()}}
    try:
        from tests.deploy.current115_product_test_continued_phase_host import consume_live_host_diagnostic
        host=consume_live_host_diagnostic()
        if _host_valid(host):obs["host"]=host
    except Exception:pass
    try:
        if type(signed_peers) is dict and {"start","a01"}<=set(signed_peers):
            for phase in ("start","a01"):obs["peers"][phase]=_owned_peer(s,phase,signed_peers[phase])
    except Exception:pass
    _LAST.set(obs if validate_setup_live_host_observation(obs) else None)
def consume_setup_live_host_observation():
    value=_LAST.get();_LAST.set(None)
    return value if validate_setup_live_host_observation(value) else None
