"""Isolated exact native fixture startup diagnostic: no product DB or provider.

Retains NativeFixture constructor and Docker argv; only wraps subprocess result
classification. Never emit raw command output, environment, realm, or tokens.
"""
from pathlib import Path
import json,os,socket,subprocess,sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tests/postgres"))
import ga4_native_consent_fixture as native

def category(raw):
    b=raw.lower()
    if any(x in b for x in (b"port is already allocated",b"address already in use",b"failed to bind host port")):return "published_port_collision"
    if any(x in b for x in (b"cannot connect to the docker daemon",b"error during connect",b"permission denied while trying to connect")):return "docker_daemon_unavailable"
    if any(x in b for x in (b"toomanyrequests",b"too many requests",b"429 too many requests",b"rate limit exceeded")):return "registry_rate_limited"
    if any(x in b for x in (b"manifest unknown",b"manifest invalid",b"no matching manifest")):return "pinned_image_manifest_unavailable"
    if any(x in b for x in (b"unauthorized",b"authentication required",b"pull access denied",b"denied: requested access")):return "registry_access_denied"
    if any(x in b for x in (b"tls handshake timeout",b"context deadline exceeded",b"i/o timeout",b"connection timed out",b"temporary failure in name resolution",b"no such host",b"connection reset by peer",b"unexpected eof",b"server gave http response to https client")):return "registry_or_network_transport_error"
    if any(x in b for x in (b"no space left on device",b"disk quota exceeded")):return "runner_storage_exhausted"
    if any(x in b for x in (b"invalid mount config",b"bind source path does not exist",b"permission denied")):return "mount_or_file_permission"
    if any(x in b for x in (b"network not found",b"failed to create endpoint",b"network sandbox")):return "docker_network_error"
    if any(x in b for x in (b"oci runtime create failed",b"failed to create task")):return "container_runtime_error"
    return "unclassified_docker_error"

def stage(cmd):
    if cmd[:2]==["docker","run"]:
        return "keycloak_run" if native.KC in cmd else "postgres_run" if native.PG in cmd else "unknown_run"
    if cmd[:3]==["docker","network","create"]:return "network_create"
    return "other_docker"

def safe_container_status(cmd):
    if "--name" not in cmd:return "not_named"
    name=cmd[cmd.index("--name")+1]
    r=subprocess.run(["docker","inspect","--format","{{.State.Status}}",name],capture_output=True,timeout=10)
    if r.returncode:return "not_created"
    val=r.stdout.strip().decode("ascii","ignore")
    return val if val in ("created","running","restarting","removing","paused","exited","dead") else "unknown"

def measured_call(cmd,ok=True,timeout=180):
    # Exact same call contract and timeout; classification occurs only on
    # terminal failure. No repeat of a failed docker run, no raw stderr.
    try:r=subprocess.run(cmd,capture_output=True,timeout=timeout)
    except subprocess.TimeoutExpired:
        print(json.dumps({"native_startup_stage":stage(cmd),"diagnostic_class":"docker_command_timeout","timeout_seconds":timeout}),flush=True)
        raise RuntimeError("native exact startup command timeout") from None
    if ok and r.returncode:
        print(json.dumps({"native_startup_stage":stage(cmd),"diagnostic_class":category(r.stderr+b"\n"+r.stdout),
            "return_code":r.returncode,"container_status":safe_container_status(cmd)}),flush=True)
        raise RuntimeError("native exact startup classified failure")
    if cmd[:2]==["docker","run"]:
        print(json.dumps({"native_startup_stage":stage(cmd),"return_code":r.returncode}),flush=True)
    return r

def main():
    if (os.getenv("GITHUB_ACTIONS"),os.getenv("GITHUB_REPOSITORY"),os.getenv("CORE_CONSENT_NATIVE_REVIEW"),os.getenv("SMARTON_NATIVE_STARTUP_PROBE"))!=("true","kosker-07/Smarton","yes","yes"):
        raise RuntimeError("isolated exact startup only")
    before=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    before.settimeout(.2)
    try:port_open=before.connect_ex(("127.0.0.2",443))==0
    finally:before.close()
    print(json.dumps({"native_probe_initial_local_port_open":port_open}),flush=True)
    assert not port_open
    native.call=measured_call
    obj=None
    try:
        obj=native.NativeFixture(ROOT,Path(os.environ["PROBE_PKI"]),"synthetic-probe-tenant","synthetic-probe-subject")
        print(json.dumps({"native_exact_startup_ready":True,"actual_provider_calls":0,"actual_customer":False}),flush=True)
    except RuntimeError as exc:
        # Only preexisting exact readiness categories, never arbitrary message.
        code=str(exc)
        safe={"native identity DB readiness":"postgres_readiness","native issuer readiness":"keycloak_https_issuer_readiness","native issuer key":"keycloak_jwks_readiness","native exact startup classified failure":"classified_docker_failure","native exact startup command timeout":"docker_command_timeout"}
        print(json.dumps({"native_exact_startup_ready":False,"diagnostic_class":safe.get(code,"fixture_initialization_error"),"actual_provider_calls":0,"actual_customer":False}),flush=True)
        raise SystemExit(1) from None
    except Exception as exc:
        print(json.dumps({"native_exact_startup_ready":False,"diagnostic_class":"fixture_initialization_error","error_type":type(exc).__name__ if type(exc).__name__ in ("AssertionError","ValueError","OSError","TimeoutError","HTTPError","URLError") else "other","actual_provider_calls":0,"actual_customer":False}),flush=True)
        raise SystemExit(1) from None
    finally:
        if obj is not None:obj.close()
if __name__=="__main__":main()
