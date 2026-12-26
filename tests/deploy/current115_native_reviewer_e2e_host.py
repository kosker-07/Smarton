"""Future fresh native metadata reviewer fixture supervisor (source review).

Actual controlled fixture code; no invocation until independent exact profile
review. Dedicated synthetic issuer/app/browser only, no real host/provider,
general role or old grant changes. Shared reviewed scope operator/adapters
own exact per-request metadata-only registration and NEW function ACLs.
"""
from contextlib import contextmanager
from dataclasses import asdict
from hashlib import sha1,sha256
from ipaddress import IPv4Address,IPv4Network,ip_network
from pathlib import Path
import base64,json,os,pwd,re,secrets,shutil,signal,stat,subprocess,sys,tempfile,time,uuid
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from psycopg import sql
from current115_native_reviewer_ipc import publish_phase
from internal.runtime.current115_metadata_reviewer_native_identity import ReviewerBinding,ISSUER
from internal.runtime.current115_metadata_reviewer_identity import native_policy_commitment
from internal.runtime.current115_metadata_application_repository import MetadataAllocationRepository,REVIEW_ROLE
from current115_native_metadata_reviewer_activation import (
    SyntheticRealmMaterial,compile_synthetic_realm,approval_from_fds,prepare_protected_issuer_mount,scratch_identity_db_plan,
    IDENTITY_DB_NAME,IDENTITY_DB_LOCAL_ADMIN,IDENTITY_DB_HOST,
)
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_E2E_PINS=(("internal/runtime/current115_metadata_reviewer_native_identity.py","4989ce737f96f71e48c5ab327cb7e21dd0b45a14"),
    ("internal/runtime/current115_metadata_reviewer_identity.py","252acd71fc0f54d0b55e5a4969a2819ad4682359"),
    ("internal/runtime/current115_metadata_application_repository.py","488168c1325f730a5d0cd55f4d5b0b0e9abf6001"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_metadata_operator_scope_signature.py","bf5dcf2e1d4a52acffde4028f4fbeb83e390f50f"),
    ("internal/runtime/current115_metadata_ui_store_repository.py","86e25749770c7950f0bf0e7b4fdb6084451d8684"),
    ("internal/runtime/current115_metadata_review_action.py","c11ab89561f2af988a5b2ea8cc0a6b5a14997fe6"),
    ("internal/runtime/current115_metadata_review_ui.py","120fc5c42fd5c81a45fc5992bec70b77f39adcae"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/entry.sh","bf4afa77eea747324ade29d0dbe67acb7d5082d3"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/Dockerfile","d27c776887edd288fcc014bc3d64ca4dd60c94cf"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/Dockerfile","7f01bf5a665c177c9788216f03cb6c8443aef7d1"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/entry.sh","c0e5ba5830387a8283cf6cd3517005bf12e5e6a9"),
    ("internal/db/current115_metadata_owner_decision_v1.proposal.sql","262c8f288acafeae591587c42e28ee3762d96450"),
    ("internal/db/current115_metadata_admission_v1.proposal.sql","d0b0e8e9673226f2c59251506a682e5152c60b75"),
    ("internal/db/current115_metadata_ui_v1.proposal.sql","f53a76bee52efc23fe97ccec24215def25520b2c"),
    ("internal/db/current115_metadata_review_scope_sandbox_v1.proposal.sql","f194a8b36907ea3e5944fdc45df6e9fafb8c8d42"),
    ("tests/deploy/customer_current115_native_metadata_review_stack_ci.py","c686e3723f84c94fd6740f7cb7133bf88e83784e"),
    ("tests/deploy/customer_current115_native_metadata_review_e2e_ci.py","38d20c8bf56f1ebed94ccde960bde72c942d5001"),
    ("tests/deploy/current115_metadata_operator_setup.py","d3e95d55d9785da4e1e9caf41d712d0cab43cd9b"),
    ("tests/deploy/current115_native_reviewer_issuer_operator.py","7a13994dddae154565dd8a5d181d15790fe5558c"),
    ("tests/deploy/current115_native_reviewer_app_child.py","3b1b977168e58b0514b8098d01b39e1417ad9782"),
    ("tests/deploy/current115_native_reviewer_browser_child.py","06eca9c295928eb414c19e8cc4c5559385aa452b"),
    ("tests/deploy/current115_native_metadata_reviewer_browser.py","9d5443cc927371bc6ba28b71602175ced19bb86b"),
    ("tests/deploy/current115_native_metadata_reviewer_activation.py","5cf16196ca1428b05dda9bd357e6dba204de3995"),
    ("internal/runtime/current115_metadata_reviewer_fixture_http.py","04359442735a9b795a2aa85eebb2560e38dc9a0e"),
    ("tests/deploy/current115_metadata_review_scope_host.py","8a54a3e76497286f227982e5d3657c4fe8656164"),
    ("tests/deploy/current115_metadata_independent_operator_process.py","e10e8a2966a44ef0178f34ef87e1f10ca54a5b49"),
    ("tests/postgres/current115_metadata_review_ui_positive_hook.py","2efd399aed95d4b773627390e5b1ae775f478528"),
    ("tests/deploy/test_current115_reviewer_resource_inventory.py","4524a74c461374e9ee2fbe5130aab90b86f30b2e"),
    ("docs/review/current115-reviewer-docker-resource-inventory-20261226.md","08bc897d108654b3b41086f1bd373ef99c345b27"),
    ("tests/deploy/current115_reviewer_pg_driver_preflight_ci.py","ced311f8b0bfeaa0534c43afbeb70dee1adf2289"),
    ("docs/review/current115-reviewer-pg-driver-compatibility-20261226.md","2cea3b58e816ed2dee3fd2d39a09b2f92a2e020d"),
    ("tests/deploy/test_current115_reviewer_network_preparation.py","03f07639a8191387b33810d4cfd7f9bb489e1a46"),
    ("docs/review/current115-reviewer-network-preparation-20261226.md","551c63a59cd567fc8167392d7612d8dd0b674a9f"),
    ("tests/deploy/current115_native_reviewer_issuer_diagnostic_ci.py","c5af8da32a6372bf8ed1e85b80fbda1d3d1151e0"),
    ("tests/deploy/test_current115_reviewer_issuer_diagnostic_source.py","fdbd7c05fb18281278848dc0d4cc2dad610e9a87"),
    ("tests/deploy/test_current115_reviewer_issuer_entry_hold_categories.py","70320fe5ea08e2a5fce2c9e59d9ef8ff70eb1065"),
    ("docs/review/current115-issuer-bash-readonly-mount-20261226.md","ac38250d063a952effe01bfefdc8db149e5d8ac8"),
    ("tests/deploy/test_current115_reviewer_generated_namespaces.py","7e6831b23c4e2bc078da3b3099f85c9a4a4a1050"),
    ("docs/review/current115-reviewer-generated-namespaces-20261226.md","7d2dba77a2e99ea95dceec7cefe2bbb9ccbcb0bd"),
    ("tests/deploy/current115_metadata_owner_policy_version_probe.py","e2898d1f73cef25966636f479be898e80d657879"),
    ("tests/deploy/current115_metadata_owner_decision_diagnostic.py","dc95ebd4dde8fd33029c8db182bbf16ea7456673"),
    ("tests/deploy/test_current115_metadata_owner_decision_diagnostic.py","ea78215d42718f90cb855a111c2d83a29d6fab33"),
    ("docs/review/current115-metadata-owner-readonly-diagnostic-20261226.md","50040f94896a5cdbc9d9142aba9f364b086aa5ea"),
    ("tests/deploy/current115_native_reviewer_browser_preparation_ci.py","3c3ca6d2404be885cd92d6a9c092bda68c216608"),
    ("tests/deploy/test_current115_reviewer_browser_diagnostic_source.py","804a643ccda34894a970d284c69bc71bc933333a"),
    ("docs/review/current115-reviewer-browser-phase-diagnostic-20261226.md","1a2584b3e5d19bb9abefc21a9ff5a3d47ebadd25"),
    ("tests/deploy/test_current115_reviewer_preauth_network_stability.py","cc18f2120682846fbd6ed8e6bc977457a21c4971"),
    ("docs/review/current115-reviewer-preauth-network-stability-20261226.md","31ea01455cad3a803af7a5c297101307c13238bf"),
    ("docs/review/current115-reviewer-action-response-diagnostic-20261226.md","92995c4ff566ea1a4800c93a3ad0da130311853b"),
    ("tests/deploy/test_current115_reviewer_http_hold_diagnostic.py","fc2f5ba7d3790f035af97883f236b9be460a41db"),
    ("docs/review/current115-reviewer-private-post-hold-diagnostic-20261226.md","fd3aff41df3022c5802e907a7ea6d3cf04edf332"),
    ("tests/deploy/current115_native_reviewer_ipc.py","26cc0a304a9d0bbe9cbdfd2e6b7240ca1a46f0a7"),
    ("tests/deploy/test_current115_reviewer_atomic_phase_ipc.py","5efe3d5a5786b3fc3ad243a4b29033a2691dccb0"),
    ("tests/deploy/test_current115_reviewer_exact_browser_headers.py","36941c77ddc9433c493189ad07ee9fbe50691491"),
    ("docs/review/current115-reviewer-phase-ipc-and-header-proof-20261226.md","41e004141a12caa6a12f0f21959548730d3c9fb8"),
    ("docs/review/current115-reviewer-header-compatibility-correction-20261226.md","fccf90b555974e1c071d87f320adb23b283a7b57"),)
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
APP_UID=1365;APP_GID=1365
REVIEWER_ACTOR="fixture-independent-metadata-reviewer"
BROKER_ACTOR="fixture-proposed-metadata-broker"
ROOT_OPERATOR="fixture-independent-metadata-root-operator"
class Hold(RuntimeError):pass
def need(ok):
    if ok is not True:raise Hold("fresh reviewer-only E2E HOLD")
def sha(raw):return sha256(raw).hexdigest()
def canon(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
def require_reviewed_e2e():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY")=="yes" and os.getenv("SMARTON_CURRENT115_NATIVE_METADATA_UI_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_E2E_PINS))
    for p,d in REVIEWED_E2E_PINS:
        raw=(ROOT/p).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==d)
def wait(fn,*,until):
    while time.time()<until:
        if fn():return
        time.sleep(.05)
    raise Hold("fresh reviewer fixture deadline")
def private_write(p,raw,*,uid=0,gid=0,mode=0o400):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(fd)
        os.fchown(fd,uid,gid);os.fchmod(fd,mode)
    finally:os.close(fd)
def directory(p,mode=0o700,uid=0,gid=0):
    p.mkdir(mode=mode);os.chown(p,uid,gid);p.chmod(mode);return p
def root_fd(p):return os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
def mount(p,dst,readonly=True):return "type=bind,source="+str(p)+",target="+dst+(",readonly" if readonly else "")
def private_subnets(panel):
    # Docker's built-in Linux host/none networks allocate no container
    # IPv4 subnet; their inspected IPAM.Config can legitimately be null.
    # No custom or ambiguous network is interpreted as subnet-free.
    ids=panel.cmd("docker","network","ls","--no-trunc","-q").decode("ascii").splitlines()
    need(bool(ids) and len(ids)==len(set(ids)) and all(re.fullmatch(r"[a-f0-9]{64}",x) is not None for x in ids))
    rows=json.loads(panel.cmd("docker","network","inspect",*ids))
    need(isinstance(rows,list) and len(rows)==len(ids) and all(isinstance(n,dict) for n in rows))
    need(all(isinstance(n.get("Id"),str) for n in rows) and {n["Id"] for n in rows}==set(ids))
    used=[];builtins=set()
    for n in rows:
        name=n.get("Name");driver=n.get("Driver");scope=n.get("Scope");ipam=n.get("IPAM")
        need(isinstance(name,str) and bool(name) and isinstance(driver,str) and bool(driver) and isinstance(scope,str) and isinstance(ipam,dict) and "Config" in ipam)
        config=ipam["Config"]
        if name in ("host","none"):
            need(name not in builtins and scope=="local" and driver=={"host":"host","none":"null"}[name] and config in (None,[]))
            builtins.add(name);continue
        need(driver not in ("host","null") and isinstance(config,list) and bool(config))
        for item in config:
            need(isinstance(item,dict) and isinstance(item.get("Subnet"),str) and "/" in item["Subnet"])
            try:subnet=ip_network(item["Subnet"],strict=True)
            except ValueError:raise Hold("invalid Docker IPAM subnet") from None
            if isinstance(subnet,IPv4Network):used.append(subnet)
    need(builtins=={"host","none"})
    chosen=[]
    for n in IPv4Network("10.231.0.0/16").subnets(new_prefix=24):
        if not any(n.overlaps(x) for x in used+chosen):chosen.append(n)
        if len(chosen)==2:return chosen
    raise Hold("fresh private reviewer subnets unavailable")
def issuer_https_probe(path,issuer_ui_ip,ca_path):
    """Private exact local issuer HTTPS; return only bounded status metadata."""
    need(path in ("/.well-known/openid-configuration","/protocol/openid-connect/certs"))
    q=subprocess.run(["curl","--noproxy","*","-sS","--max-time","5","--cacert",str(ca_path),"--resolve","identity.metadata-reviewer.smarton.invalid:443:"+issuer_ui_ip,"--write-out","\n%{http_code}",ISSUER+path],capture_output=True,timeout=6)
    out,sep,status=q.stdout.rpartition(b"\n")
    code=int(status) if sep and re.fullmatch(rb"[0-9]{3}",status) else 0
    if q.returncode:
        category={6:"dns",7:"connect",28:"timeout",35:"tls_handshake",51:"tls_certificate",52:"empty_reply",60:"tls_certificate",77:"tls_ca_file"}.get(q.returncode,"curl_other")
        return None,{"category":category,"curl_exit":q.returncode,"http_status":code}
    if code!=200:return None,{"category":"http_status","curl_exit":0,"http_status":code}
    try:doc=json.loads(out)
    except (ValueError,UnicodeError):return None,{"category":"invalid_json","curl_exit":0,"http_status":code}
    if not isinstance(doc,dict):return None,{"category":"json_shape","curl_exit":0,"http_status":code}
    return doc,{"category":"json","curl_exit":0,"http_status":code}

def issuer_log_categories(raw):
    """Never return a raw log line, argument, hostname, realm or credential."""
    low=raw.lower()
    signatures={
      "entry_hold":(b"smarton native metadata reviewer fixture activation hold",),
      "db_authentication":(b"password authentication failed",b"authentication failed for user"),
      "db_hba":(b"no pg_hba.conf entry",),
      "db_connect":(b"connection refused",b"failed to obtain jdbc connection",b"unable to obtain jdbc connection"),
      "db_dns":(b"unknownhostexception",b"name or service not known"),
      "db_tls":(b"pkix path building failed",b"sslhandshakeexception",b"certificate verify failed",b"certificate_unknown"),
      "realm_import":(b"failed to import realm",b"error importing realm",b"unable to import realm",b"failed to import"),
      "migration":(b"liquibase.exception",b"migrationfailedexception",b"migration failed"),
      "server_start_failure":(b"failed to start server",b"failed to start in production mode",b"failed to start quarkus"),
      "server_started":(b"keycloak",b"started in"),
    }
    categories=[k for k,values in signatures.items() if (all(x in low for x in values) if k=="server_started" else any(x in low for x in values))]
    entry_codes=["ENTRY_IDENTITY","FIXTURE_GATE","APPROVAL_ENV_FORMAT","ROOT_DIRECTORY_METADATA","READONLY_MOUNTS","MOUNT_INVENTORY","AMBIENT_ENV","MOUNT_FILE_METADATA","MOUNT_FILE_SIZE","REALM_METADATA","REALM_SIZE","PROJECTION_DIGEST","PROJECTION_SHAPE","PROJECTION_BINDING","ARTIFACT_DIGEST_FORMAT","ARTIFACT_DIGEST_MATCH","EXPIRY_FORMAT","EXPIRY_RANGE","DB_PASSWORD_FORMAT","DB_PASSWORD_BYTES"]
    for code in entry_codes:
        if ("SMARTON_REVIEWER_ISSUER_ENTRY_HOLD_"+code).encode("ascii") in raw.splitlines():categories.append("entry_hold_"+code.lower())
    return sorted(categories)

def issuer_readiness_diagnostic(issuer,db,db_name,local_admin,last_probe,attempts):
    # Read-only local diagnostics; raw private logs/HTTP never printed/saved.
    result={"reviewer_issuer_local_readiness":True,"probe":last_probe,"attempts":attempts,"issuer_state":"unavailable","issuer_exit":None,"db_ready":False,"db_tls_sessions":None,"db_plain_sessions":None,"issuer_log_categories":[],"db_log_categories":[]}
    try:
        x=inspect_resource("container",issuer)
        if x is not None:
            state=x.get("State",{});value=state.get("Status")
            if value in ("created","running","paused","restarting","removing","exited","dead"):result["issuer_state"]=value
            if type(state.get("ExitCode")) is int:result["issuer_exit"]=state["ExitCode"]
            result["issuer_oom"]=state.get("OOMKilled") is True
        query="SELECT count(*) FILTER (WHERE s.ssl),count(*) FILTER (WHERE NOT s.ssl) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) WHERE a.usename='smarton_metadata_reviewer_idp' AND a.client_addr IS NOT NULL"
        q=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtw","-d",db_name,"-U",local_admin,"-c",query],capture_output=True,timeout=8)
        data=q.stdout.strip().split(b"|")
        if q.returncode==0 and len(data)==2 and all(x.isdigit() for x in data):
            result["db_ready"]=True;result["db_tls_sessions"]=int(data[0]);result["db_plain_sessions"]=int(data[1])
        for name,key in ((issuer,"issuer_log_categories"),(db,"db_log_categories")):
            q=subprocess.run(["docker","logs","--tail","120",name],capture_output=True,timeout=10)
            if q.returncode==0:result[key]=issuer_log_categories(q.stdout+q.stderr)
    except Exception:result["diagnostic_partial"]=True
    print(json.dumps(result,sort_keys=True),flush=True)

def read_phase(path,uid,gid):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,a.st_nlink,stat.S_IMODE(a.st_mode))==(uid,gid,1,0o400) and 0<a.st_size<=1024)
        raw=os.pread(fd,1025,0);z=os.fstat(fd);need(len(raw)==a.st_size and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns))
        v=json.loads(raw);need(raw==canon(v) and set(v)=={"phase"});return v["phase"]
    finally:os.close(fd)
def operator_process(path,args,*,fds=(),timeout=30):
    require_reviewed_e2e()
    p=subprocess.run([sys.executable,"-B",str(ROOT/path),*args],pass_fds=tuple(fds),capture_output=True,timeout=timeout,env={**os.environ,"PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres")})
    need(p.returncode==0 and re.fullmatch(rb"[a-f0-9]{64}\n",p.stdout) is not None)
    return p.stdout.decode().strip()

def address_observation(z):
    """Only topology and explicit IPv6 DAD state; no lifetime counters."""
    flags=z.get("flags",[])
    need(type(flags) is list and all(type(f) is str for f in flags))
    for k in ("tentative","dadfailed","optimistic"):
        need(k not in z or type(z[k]) is bool)
    tentative=z.get("tentative",False) or "tentative" in flags or z.get("optimistic",False) or "optimistic" in flags
    dadfailed=z.get("dadfailed",False) or "dadfailed" in flags
    item={k:z[k] for k in ("family","local","prefixlen","scope","label","flags","tentative","dadfailed","optimistic") if k in z}
    return item,tentative,dadfailed

def preauth_network_snapshot(deadline):
    """Local Linux topology observation only; no raw addresses/routes emitted."""
    selected=[];tentative=0;dadfailed=0
    inputs=(("link",("ip","-j","link","show"),("ifindex","ifname","flags","mtu","operstate","link_type","master")),
      ("address",("ip","-j","address","show"),("ifindex","ifname")),
      ("route4",("ip","-j","-4","route","show","table","all"),("dst","gateway","dev","prefsrc","scope","protocol","table","type","metric","from","via","flags","nexthops")),
      ("route6",("ip","-j","-6","route","show","table","all"),("dst","gateway","dev","prefsrc","scope","protocol","table","type","metric","from","via","flags","nexthops")))
    for kind,args,keys in inputs:
        left=deadline-time.monotonic();need(left>0)
        q=subprocess.run(args,capture_output=True,timeout=min(1.0,left))
        need(q.returncode==0 and not q.stderr and len(q.stdout)<=1048576)
        rows=json.loads(q.stdout);need(type(rows) is list and all(type(r) is dict for r in rows))
        if kind in ("link","address"):need(bool(rows) and all(type(r.get("ifindex")) is int and type(r.get("ifname")) is str for r in rows))
        normalized=[]
        for row in rows:
            item={k:row[k] for k in keys if k in row}
            if kind=="address":
                addresses=row.get("addr_info");need(type(addresses) is list and all(type(z) is dict and type(z.get("family")) is str and type(z.get("local")) is str and type(z.get("prefixlen")) is int for z in addresses))
                stable=[]
                for z in addresses:
                    observed,t,d=address_observation(z)
                    stable.append(observed);tentative+=int(t);dadfailed+=int(d)
                item["addr_info"]=sorted(stable,key=lambda z:json.dumps(z,sort_keys=True))
            normalized.append(item)
        selected.append((kind,sorted(normalized,key=lambda z:json.dumps(z,sort_keys=True))))
    need(time.monotonic()<=deadline and tentative<=4096 and dadfailed<=4096)
    return {"digest":sha(canon(selected)),"tentative_addresses":tentative,"dadfailed_addresses":dadfailed}

def preauth_network_stability(*,operator_until,preparation_until,health,snapshot=preauth_network_snapshot):
    """Bounded measured quiet interval BEFORE browser/credential submission.
    No navigation/auth retry, notification suppression, original deadline or
    lease extension. DAD/optimistic addresses are not stable observations.
    """
    need(type(operator_until) is int and type(preparation_until) in (int,float) and callable(health) and callable(snapshot))
    start=time.monotonic();deadline=start+min(10.0,max(0.0,operator_until-time.time()),max(0.0,preparation_until-time.time()))
    samples=0;changes=0;stable=0;last=None;stable_since=None;tentative_samples=0;max_tentative=0;dadfailed_samples=0;category="observation_unavailable"
    def check_observation(v):
        need(type(v) is dict and set(v)=={"digest","tentative_addresses","dadfailed_addresses"} and type(v["digest"]) is str and re.fullmatch(r"[a-f0-9]{64}",v["digest"]) is not None and all(type(v[k]) is int and 0<=v[k]<=4096 for k in ("tentative_addresses","dadfailed_addresses")))
    def time_current():
        return time.monotonic()<deadline and time.time()<operator_until and time.time()<preparation_until
    try:
        need(time_current())
        if health() is not True:category="health_refused";raise Hold("preauth network health HOLD")
        for n in range(20):
            category="topology_unstable";need(time_current())
            current=snapshot(deadline);check_observation(current);samples+=1
            if last is not None and current!=last:changes+=1
            last=current
            if current["tentative_addresses"] or current["dadfailed_addresses"]:
                tentative_samples+=int(current["tentative_addresses"]>0);max_tentative=max(max_tentative,current["tentative_addresses"]);dadfailed_samples+=int(current["dadfailed_addresses"]>0)
                stable=0;stable_since=None;category="address_state_unsettled"
            elif stable_since is None or current!=previous:
                stable=1;stable_since=time.monotonic()
            else:stable+=1
            previous=current
            if stable>=4 and stable_since is not None and time.monotonic()-stable_since>=1.5:
                category="health_refused";need(time_current() and health() is True)
                category="topology_unstable";final=snapshot(deadline);check_observation(final)
                need(final==last and not final["tentative_addresses"] and not final["dadfailed_addresses"] and time_current())
                category="stable";return
            need(time.monotonic()+.5<deadline and time.time()+.5<min(operator_until,preparation_until));time.sleep(.5)
        raise Hold("preauth network stability HOLD")
    finally:
        duration=0 if stable_since is None else min(10000,max(0,int((time.monotonic()-stable_since)*1000)))
        print(json.dumps({"reviewer_preauth_network_observation":True,"category":category,"samples":samples,"changes":changes,"stable_samples":stable,"stable_duration_ms":duration,"tentative_samples":tentative_samples,"max_tentative_addresses":max_tentative,"dadfailed_samples":dadfailed_samples,"production":False},sort_keys=True),flush=True)

def browser_phase_diagnostic(process,path,phase,uid,gid,until):
    # Only bounded fixed event and exit state. Never print child stdout/stderr,
    # exception text, URLs, plan, credential, token, form or callback data.
    from current115_native_metadata_reviewer_browser import DIAGNOSTIC_STAGES
    allowed=("INITIAL_AUTHENTICATED","READY_FOR_NATIVE_CLAIM","FORM_OPENED","ACTION_STORED","REVIEW_CALLBACK","CALLBACK_REPLAY_REFUSED","FORM_REPLAY_REFUSED")
    categories=("guard_hold","playwright_timeout","timeout","import_error","os_error","value_error","playwright_error","other")
    from current115_native_reviewer_browser_child import NETWORK_CATEGORIES
    network_categories=NETWORK_CATEGORIES|{"not_playwright","unclassified","ambiguous","other"}
    state={"reviewer_browser_phase_diagnostic":True,"expected_phase":phase if phase in allowed else "unknown","child_exit":process.poll(),"event_present":path.exists(),"event_verified":False,"remaining_seconds":max(-1,min(3600,int(until-time.time()))),"child_stage":"unobserved","child_category":"unobserved","errno_category":"unobserved","network_category":"unobserved","action_http_status":None,"action_state":"unobserved","production":False}
    if state["event_present"]:
        try:state["event_verified"]=read_phase(path,uid,gid)==phase
        except Exception:pass
    if state["child_exit"] is not None and process.stdout is not None:
        try:
            fd=process.stdout.fileno();os.set_blocking(fd,False)
            try:raw=os.read(fd,8192)
            except BlockingIOError:raw=b""
            for line in raw.splitlines():
                if not line.startswith(b"{"):continue
                try:d=json.loads(line)
                except Exception:continue
                if type(d) is dict and set(d)=={"reviewer_browser_child_diagnostic","stage","category","errno_category","network_category","action_http_status","action_state"} and d["reviewer_browser_child_diagnostic"] is True and d["stage"] in DIAGNOSTIC_STAGES and d["category"] in categories and d["errno_category"] in ("not_os_error","EACCES","ENOENT","EPERM","EEXIST","ELOOP","EIO","ENOTDIR","other") and d["network_category"] in network_categories and (d["action_http_status"] is None or type(d["action_http_status"]) is int and 100<=d["action_http_status"]<=599) and d["action_state"] in ("STEP_UP_REQUIRED","NO_APPROVAL_OR_HOLD","HOLD","missing","other","unobserved"):
                    state["child_stage"]=d["stage"];state["child_category"]=d["category"];state["errno_category"]=d["errno_category"];state["network_category"]=d["network_category"];state["action_http_status"]=d["action_http_status"];state["action_state"]=d["action_state"]
        except Exception:pass
    print(json.dumps(state,sort_keys=True),flush=True)

def private_post_hold_diagnostic(app):
    # Extract only one exact finite marker; never forward container output.
    allowed={"request_host_target","request_target_parse","request_cookie_operator_expiry","request_session_lookup","action_preconditions","action_no_session","action_no_scope","action_origin_mismatch","action_origin_null","action_origin_missing","action_content_type_mismatch","action_current_scope","action_form_validation","action_durable_ui","action_stepup_open","action_stepup_redirect"}
    result={"reviewer_private_post_hold_diagnostic":True,"category":"unobserved","kind":"unobserved","sent_redirect":"unobserved","sent_referrer_policy":"unobserved","sent_csp":"unobserved","production":False}
    try:
        q=subprocess.run(["docker","logs","--tail","40",app],capture_output=True,timeout=3)
        matches=[];responses=[]
        if q.returncode==0 and len(q.stdout)+len(q.stderr)<=65536:
            for line in (q.stdout+b"\n"+q.stderr).splitlines():
                m=re.fullmatch(rb"REVIEWER_PRIVATE_POST_HOLD ([a-z_]+) (guard|exception)",line)
                if m and m[1].decode() in allowed:matches.append((m[1].decode(),m[2].decode()))
                p=re.fullmatch(rb"REVIEWER_PRIVATE_POST_RESPONSE (issuer_exact|same_action|none|other) (referrer_same_origin) (csp_exact_issuer_auth)",line)
                if p:responses.append(tuple(x.decode() for x in p.groups()))
        if len(matches)==1:result["category"],result["kind"]=matches[0]
        elif len(matches)>1:result["category"]="ambiguous"
        if len(responses)==1:result["sent_redirect"],result["sent_referrer_policy"],result["sent_csp"]=responses[0]
        elif len(responses)>1:result["sent_redirect"]="ambiguous"
    except Exception:pass
    print(json.dumps(result,sort_keys=True),flush=True)

def private_ui_health_diagnostic(app,ui_ip,ca_path):
    # Fixed unauthenticated root path only; no action, cookies or TLS bypass.
    out={"reviewer_private_ui_health_diagnostic":True,"container_state":"unavailable","container_exit":None,"container_oom":False,"curl_exit":None,"http_status":0,"expected_root_404":False,"production":False}
    try:
        item=inspect_resource("container",app)
        if item is not None:
            state=item.get("State",{});status=state.get("Status")
            if status in ("created","running","paused","restarting","removing","exited","dead"):out["container_state"]=status
            if type(state.get("ExitCode")) is int:out["container_exit"]=state["ExitCode"]
            out["container_oom"]=state.get("OOMKilled") is True
        q=subprocess.run(["curl","--noproxy","*","-sS","--max-time","3","--cacert",str(ca_path),"--resolve","metadata-reviewer.smarton.invalid:443:"+ui_ip,"-o","/dev/null","-w","%{http_code}","https://metadata-reviewer.smarton.invalid/"],capture_output=True,timeout=4)
        out["curl_exit"]=q.returncode
        if re.fullmatch(rb"[0-9]{3}",q.stdout):out["http_status"]=int(q.stdout)
        out["expected_root_404"]=q.returncode==0 and out["http_status"]==404
    except Exception:out["diagnostic_partial"]=True
    print(json.dumps(out,sort_keys=True),flush=True)

def review_failure_durable_counts(panel):
    """Actual local root peer, one bounded READ ONLY observation only.
    No action retry, role/approval change, token/digest disclosure or decision.
    """
    names=("owner_decision","review_challenge","pending_state","action_receipt","review_decision","enrollment","broker_binding","dispatch","usage","approved_scope","revoked_scope","epoch_last_value","epoch_is_called")
    sql_text="""SELECT (SELECT count(*) FROM current115_metadata_owner_v1.owner_decision),
      (SELECT count(*) FROM current115_metadata_admission_v1.review_challenge),
      (SELECT count(*) FROM current115_metadata_ui_v1.pending_state),
      (SELECT count(*) FROM current115_metadata_ui_v1.action_receipt),
      (SELECT count(*) FROM current115_metadata_admission_v1.review_decision),
      (SELECT count(*) FROM current115_metadata_admission_v1.enrollment),
      (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),
      (SELECT count(*) FROM snapshot_v1.production_dispatch),
      (SELECT count(*) FROM snapshot_v1.production_usage_receipt),
      (SELECT count(*) FROM current115_metadata_review_scope_v1.approved_scope),
      (SELECT count(*) FROM current115_metadata_review_scope_v1.revoked),
      (SELECT last_value FROM current115_metadata_admission_v1.enrollment_epoch_seq),
      (SELECT is_called FROM current115_metadata_admission_v1.enrollment_epoch_seq)"""
    result=None
    try:
        with panel.admin_connect("smarton") as c:
            c.execute("SET TRANSACTION READ ONLY")
            c.execute("SET LOCAL statement_timeout = '1000ms'")
            need(c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True))
            row=c.execute(sql_text).fetchone()
            need(type(row) is tuple and len(row)==len(names) and all(type(v) is int and 0<=v<=1000000 for v in row[:-1]) and type(row[-1]) is bool)
            result=dict(zip(names,row));c.rollback()
    except Exception:pass
    print(json.dumps({"reviewer_action_failure_durable_counts":True,"counts":result,"read_only":True,"diagnostic_retried_action":False,"production":False},sort_keys=True),flush=True)

def cleanup_steps(actions):
    """Run every exact reserved cleanup even if earlier operations fail.
    No broad discovery/delete and never report cleanup success after failure.
    """
    failed=[]
    for label,action in actions:
        try:action()
        except Exception:failed.append(label)
    if failed:
        print(json.dumps({"reviewer_fixture_cleanup_failed_steps":failed}),flush=True)
        raise Hold("reviewer fixture cleanup incomplete")
def inspect_resource(kind,name):
    # Absence is established only by a successful typed inventory, not by
    # interpreting Docker inspect's version/type-specific error prose. Include
    # stopped containers and all image tags. Exact string comparison avoids
    # substring filters; ambiguous names and a list/inspect race fail closed.
    field={"container":"Names","volume":"Name","network":"Name","image":"Repository"}
    need(kind in field and isinstance(name,str) and bool(name) and not name.startswith("-"))
    args=["docker",kind,"ls"]
    if kind in ("container","image"):args.append("--all")
    args+=["--format","{{json .}}"]
    r=subprocess.run(args,capture_output=True,timeout=10)
    need(r.returncode==0 and not r.stderr)
    matches=[]
    for line in r.stdout.splitlines():
        row=json.loads(line)
        need(isinstance(row,dict) and isinstance(row.get(field[kind]),str))
        listed=row[field[kind]]
        if kind=="image":
            need(isinstance(row.get("Tag"),str))
            listed+=":"+row["Tag"]
        if listed==name:matches.append(row)
    need(len(matches)<=1)
    if not matches:return None
    r=subprocess.run(["docker",kind,"inspect",name],capture_output=True,timeout=10)
    need(r.returncode==0 and not r.stderr)
    rows=json.loads(r.stdout)
    need(isinstance(rows,list) and len(rows)==1 and isinstance(rows[0],dict))
    item=rows[0]
    if kind=="image":need(isinstance(item.get("RepoTags"),list) and name in item["RepoTags"])
    else:need(item.get("Name")==("/"+name if kind=="container" else name))
    return item
def remove_labeled(cmd,kind,name,key,value):
    item=inspect_resource(kind,name)
    if item is None:return
    labels=item["Config"]["Labels"] if kind in ("container","image") else item["Labels"]
    need(labels.get(key)==value)
    args={"container":["docker","rm","-f","-v",name],"volume":["docker","volume","rm",name],"network":["docker","network","rm",name],"image":["docker","image","rm",name]}[kind]
    cmd(*args)
    need(inspect_resource(kind,name) is None)
def terminate_browser_group(process):
    if process is None:return
    # The supervisor started exactly this process in a NEW session/group.
    # Refuse an unrelated/reused leader; never use global process names.
    pid=process.pid
    try:
        if process.poll() is None:
            try:
                need(os.getpgid(pid)==pid and os.getsid(pid)==pid)
                os.killpg(pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                need(os.getpgid(pid)==pid and os.getsid(pid)==pid)
                os.killpg(pid,signal.SIGKILL);process.wait(timeout=5)
        # The wrapper can exit first. If its original group still has children,
        # retire that group only while no replacement leader exists at this PID.
        try:os.killpg(pid,0)
        except ProcessLookupError:return
        need(not (Path("/proc")/str(pid)).exists())
        try:os.killpg(pid,signal.SIGKILL)
        except ProcessLookupError:pass
    finally:
        # Preserve no browser stdout/stderr/pipe FD on partial setup/failure.
        for pipe in (process.stdin,process.stdout,process.stderr):
            if pipe is not None and not pipe.closed:pipe.close()
def remove_reserved_dir(path):
    if path is None or not os.path.lexists(path):return
    st=Path(path).lstat();need(stat.S_ISDIR(st.st_mode) and not Path(path).is_symlink() and st.st_uid==0)
    shutil.rmtree(path);need(not os.path.lexists(path))

class ReviewerEnvironment:
    def __init__(self,panel,key,request_sha,work,check):
        require_reviewed_e2e()
        self.panel=panel;self.key=key;self.request_sha=request_sha;self.check=check
        self.work=work/"reviewer-e2e";self.work_reserved=False
        self.token=secrets.token_hex(6);self.prefix="smarton-reviewer-"+self.token
        self.containers=[];self.networks=[];self.browser=None;self.active_tag=None;self.browser_dir=None;self.checks=[]
        self.role_prepared=False;self.operator_setup=None;self.expected_scope_sha=None
    def inspect(self,name):return json.loads(self.panel.cmd("docker","inspect",name))[0]
    def make_network(self,suffix,n):
        name=self.prefix+"-"+suffix
        need(inspect_resource("network",name) is None);self.networks.append(name) # reserve before create
        self.panel.cmd("docker","network","create","--internal","--subnet",str(n),"--label","smarton.scratch.reviewer-token="+self.token,name);return name
    def start(self,name,args,kind):
        need(inspect_resource("container",name) is None);self.containers.append(name) # reserve before run
        self.panel.cmd("docker","run","-d","--name",name,"--label","smarton.scratch.reviewer-token="+self.token,"--label","smarton.scratch.metadata-reviewer-identity="+kind,*args)
        return self.inspect(name)
    def prepare(self):
        require_reviewed_e2e()
        p=self.panel;need(not os.path.lexists(self.work));self.work_reserved=True;directory(self.work)
        # Current POLICY/START actors from actual native scratch; fixed worker
        # and independent launch/A15 names from exact reviewed signed fixture.
        principals=p.admin("SELECT duty,actor FROM snapshot_v1.customer_strategy_principal WHERE tenant_id=%s AND active ORDER BY duty",(p.tenant,))
        actual=dict(principals);need(set(actual)=={"POLICY","START"})
        self.binding=ReviewerBinding(p.tenant,str(uuid.uuid4()),REVIEWER_ACTOR,p.subject,actual["POLICY"],actual["START"],"synthetic-A01-worker","synthetic-independent-A01-launch","synthetic-A15-reviewer",BROKER_ACTOR)
        material=SyntheticRealmMaterial(self.binding.external_sub,"fixture-metadata-reviewer-"+self.token,secrets.token_urlsafe(32)+"-Az1!",secrets.token_hex(20),secrets.token_urlsafe(40))
        realm=compile_synthetic_realm(material,self.binding);realm_file=self.work/"approved-fixture-input-realm.json";private_write(realm_file,realm)
        dbnet,uinet=private_subnets(p)
        self.dbnet=self.make_network("identity-db",dbnet);self.uinet=self.make_network("ui",uinet)
        db_ip=str(dbnet.network_address+10);issuer_db_ip=str(dbnet.network_address+11)
        issuer_ui_ip=str(uinet.network_address+10);ui_ip=str(uinet.network_address+11)
        self.ui_cidr=str(uinet);self.issuer_ui_ip=issuer_ui_ip;self.ui_ip=ui_ip
        from customer_current115_native_stack_ci import cert,certificate_pin
        pki=directory(self.work/"pki")
        dbc=cert(pki,"reviewer-db","metadata-reviewer-idp-db.smarton.invalid")
        ic=cert(pki,"reviewer-issuer","identity.metadata-reviewer.smarton.invalid")
        uc=cert(pki,"reviewer-ui","metadata-reviewer.smarton.invalid")
        self.ui_ca_path=uc[0]
        for f in pki.rglob("*"):
            if f.is_file():f.chmod(0o400)
        dbdir=directory(self.work/"identity-db",0o750,0,70)
        dbpw=secrets.token_urlsafe(48);adminpw=secrets.token_urlsafe(48)
        plan=scratch_identity_db_plan(issuer_db_ip=issuer_db_ip,reviewer_db_cidr=str(dbnet))
        for k,v in (("admin-password",adminpw.encode()),("identity-role-password",dbpw.encode()),("server.pem",dbc[1].read_bytes()),("server.key",dbc[2].read_bytes()),("pg_hba.conf",plan["pg_hba"].encode()),("pg_ident.conf",plan["pg_ident"].encode()),("init.sql",plan["bootstrap_sql"].encode())):
            private_write(dbdir/k,v,gid=70,mode=0o440)
        db=self.prefix+"-idp-db"
        dbinfo=self.start(db,["--network",self.dbnet,"--ip",db_ip,"--network-alias",plan["db_host"],"-e","POSTGRES_USER="+plan["local_admin"],"-e","POSTGRES_DB=postgres","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","POSTGRES_PASSWORD_FILE=/run/smarton-reviewer-db/admin-password","--mount",mount(dbdir,"/run/smarton-reviewer-db"),"--mount",mount(dbdir/"init.sql","/docker-entrypoint-initdb.d/00-reviewer.sql"),PG,"-c","ssl=on","-c","ssl_cert_file=/run/smarton-reviewer-db/server.pem","-c","ssl_key_file=/run/smarton-reviewer-db/server.key","-c","hba_file=/run/smarton-reviewer-db/pg_hba.conf","-c","ident_file=/run/smarton-reviewer-db/pg_ident.conf","-c","password_encryption=scram-sha-256","-c","log_statement=none","-c","log_min_error_statement=panic","-c","log_parameter_max_length=0","-c","log_parameter_max_length_on_error=0"],"db")
        def ready():
            out=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtw","-d",plan["db_name"],"-U",plan["local_admin"],"-c","SELECT 1"],capture_output=True,timeout=5)
            return out.returncode==0 and out.stdout.strip()==b"1"
        wait(ready,until=time.time()+45)
        # Independent issuer operator gets only fixed root-approved synthetic
        # policy and actual dedicated DB/network/TLS/realm witness.
        out=directory(self.work/"issuer-operator-output")
        issuer_policy=dict(purpose="SMARTON_CURRENT115_METADATA_REVIEWER_ISSUER_OPERATOR_FIXTURE_V1",fixture_only=True,
            parent_approval_sha=p.native_approval_sha,binding=asdict(self.binding),root_issuer_operator_actor="fixture-independent-reviewer-issuer-operator",
            reviewer_db_container_id=dbinfo["Id"],reviewer_db_network=self.dbnet,reviewer_ui_network=self.uinet,reviewer_db_ip=db_ip,issuer_db_ip=issuer_db_ip,issuer_ui_ip=issuer_ui_ip,reviewer_ui_ip=ui_ip,
            realm_path=str(realm_file),db_ca_path=str(dbc[0]),db_cert_path=str(dbc[1]),issuer_ca_path=str(ic[0]),issuer_cert_path=str(ic[1]),ui_ca_path=str(uc[0]),ui_cert_path=str(uc[1]),
            operator_until=int(time.time())+180,output_dir=str(out))
        native_fd=root_fd(p.native_approval_path)
        try:
            # Parent root approval expiry is the hard upper bound; never extend.
            native_exp=int(p.native_approval_path.read_text().splitlines()[6]);issuer_policy["operator_until"]=min(native_exp,int(time.time())+300)
            policy_file=self.work/"issuer-operator-policy.json";policy_raw=canon(issuer_policy);private_write(policy_file,policy_raw);policy_fd=root_fd(policy_file)
            try:
                issuer_sha=operator_process("tests/deploy/current115_native_reviewer_issuer_operator.py",["--policy-fd",str(policy_fd),"--native-fd",str(native_fd),"--expected-policy-sha",sha(policy_raw)],fds=(policy_fd,native_fd))
            finally:os.close(policy_fd)
            fd=root_fd(out/"reviewer-issuer-approval.txt")
            try:approved=approval_from_fds(parent_fd=native_fd,parent_sha=p.native_approval_sha,issuer_fd=fd,issuer_sha=issuer_sha,binding=self.binding,now=int(time.time()))
            finally:os.close(fd)
        finally:os.close(native_fd)
        self.issuer_approval=approved
        mountdir,active_realm,projection=prepare_protected_issuer_mount(work=self.work,approval=approved,active_realm=realm,db_password=dbpw,db_ca_pem=dbc[0].read_bytes(),db_cert_pem=dbc[1].read_bytes(),issuer_ca_pem=ic[0].read_bytes(),issuer_cert_pem=ic[1].read_bytes(),issuer_key_pem=ic[2].read_bytes())
        av=approved.record()
        need(av["reviewer_db_cluster"]!=av["parent_cluster"] and av["issuer_ui_ip"]==issuer_ui_ip)
        self.active_tag=self.prefix+"-issuer:review";need(inspect_resource("image",self.active_tag) is None)
        p.cmd("docker","build","-q","--label","smarton.scratch.reviewer-token="+self.token,"-f",str(ROOT/"deploy/smarton/customer-metadata-reviewer-fixture-active/Dockerfile"),"-t",self.active_tag,str(ROOT/"deploy/smarton"))
        issuer=self.prefix+"-issuer"
        self.start(issuer,["--network",self.dbnet,"--ip",issuer_db_ip,"--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0",
            "-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_NATIVE_REVIEWER_IDP_ENABLE=1",
            "-e","SMARTON_CURRENT115_REVIEWER_ROOT_APPROVAL_SHA256="+issuer_sha,"-e","SMARTON_CURRENT115_REVIEWER_PROJECTION_SHA256="+projection,
            "-e","SMARTON_CURRENT115_REVIEWER_NATIVE_APPROVAL_SHA256="+p.native_approval_sha,"-e","SMARTON_CURRENT115_REVIEWER_NATIVE_REQUEST_SHA256="+self.request_sha,
            "--mount",mount(mountdir,"/run/smarton-metadata-reviewer-active"),"--mount",mount(active_realm,"/opt/keycloak/data/import/smarton-metadata-reviewers-fixture-realm.json"),self.active_tag],"issuer")
        p.cmd("docker","network","connect","--ip",issuer_ui_ip,"--alias","identity.metadata-reviewer.smarton.invalid",self.uinet,issuer)
        last_probe={"category":"not_observed","curl_exit":None,"http_status":None};attempts=0
        def read_issuer(path):
            nonlocal last_probe,attempts
            doc,last_probe=issuer_https_probe(path,issuer_ui_ip,ic[0]);attempts+=1
            return doc
        discovery=None
        def issuer_ready():
            nonlocal discovery,last_probe
            discovery=read_issuer("/.well-known/openid-configuration")
            if type(discovery) is dict and discovery.get("issuer")!=ISSUER:last_probe={**last_probe,"category":"issuer_mismatch"}
            return type(discovery) is dict and discovery.get("issuer")==ISSUER
        try:wait(issuer_ready,until=time.time()+90)
        except Hold:
            issuer_readiness_diagnostic(issuer,db,plan["db_name"],plan["local_admin"],last_probe,attempts)
            raise
        issuer_readiness_diagnostic(issuer,db,plan["db_name"],plan["local_admin"],last_probe,attempts)
        need((discovery["authorization_endpoint"],discovery["token_endpoint"],discovery["jwks_uri"])==(ISSUER+"/protocol/openid-connect/auth",ISSUER+"/protocol/openid-connect/token",ISSUER+"/protocol/openid-connect/certs"))
        jwks=read_issuer("/protocol/openid-connect/certs");need(type(jwks) is dict and type(jwks.get("keys")) is list)
        keys={}
        for item in jwks["keys"]:
            if item.get("kty")!="RSA" or item.get("alg")!="RS256" or item.get("use")!="sig":continue
            need(re.fullmatch(r"[A-Za-z0-9_-]{1,128}",item["kid"]) is not None and item["kid"] not in keys)
            decode=lambda z:int.from_bytes(base64.urlsafe_b64decode(z+"="*((-len(z))%4)),"big")
            k=rsa.RSAPublicNumbers(decode(item["e"]),decode(item["n"])).public_key();need(k.key_size>=2048);keys[item["kid"]]=k
        need(bool(keys));self.keys=keys;self.policy_sha=native_policy_commitment(binding=self.binding,keys=keys)
        # Actual dedicated identity DB role/realm/client and TLS connection,
        # not a synthetic issuer-success boolean or shared old identity store.
        dbrow=p.cmd("docker","exec","-u","postgres",db,"psql","-XAtw","-d",plan["db_name"],"-U",plan["local_admin"],"-c",
            "SELECT r.enabled::text||'|'||c.enabled::text||'|'||(SELECT count(*) FROM user_entity u WHERE u.realm_id=r.id AND u.id='"+self.binding.external_sub+"')::text FROM realm r JOIN client c ON c.realm_id=r.id WHERE r.name='smarton-metadata-reviewers-fixture' AND c.client_id='smarton-metadata-review-v1'").decode().strip()
        need(dbrow=="true|true|1")
        tlsrow=p.cmd("docker","exec","-u","postgres",db,"psql","-XAtw","-d",plan["db_name"],"-U",plan["local_admin"],"-c",
            "SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) WHERE s.ssl AND a.usename='smarton_metadata_reviewer_idp' AND a.client_addr IS NOT NULL").decode().strip()
        need(tlsrow.isdigit() and int(tlsrow)>0)
        self.check("actual_dedicated_reviewer_realm_client_user_and_db_tls",True)
        self.server_nonce=secrets.token_urlsafe(32);self.nonce_sha=sha(self.server_nonce.encode("ascii"))
        self.check("actual_dedicated_native_reviewer_fixture_issuer_private_jwks",True)
        # Actual new reviewer service cert/password prepared, NOT granted yet.
        need(p.admin("SELECT to_regrole(%s) IS NULL",(REVIEW_ROLE,))==[(True,)])
        p.issue(p.client,REVIEW_ROLE);service_cert,service_key=p.cert_pair(REVIEW_ROLE)
        self.service_password=secrets.token_urlsafe(48)
        with p.tls("customer_strategy_starter") as c:
            clientdn,issuerdn=c.execute("SELECT client_dn,issuer_dn FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl").fetchone()
        need(clientdn in ("CN=customer_strategy_starter","/CN=customer_strategy_starter"))
        self.client_dn=clientdn.replace("customer_strategy_starter",REVIEW_ROLE);self.issuer_dn=issuerdn
        appcfg=directory(self.work/"app-config",0o750,0,APP_GID)
        self.bind_dir=directory(self.work/"app-bind",0o750,0,APP_GID);state=directory(self.work/"app-state",0o700,APP_UID,APP_GID)
        dbca=(p.server/"ca.pem").read_bytes()
        config=dict(purpose="SMARTON_CURRENT115_NATIVE_METADATA_REVIEWER_CHILD_FIXTURE_V1",fixture_only=True,issuer_approval_sha=issuer_sha,native_approval_sha=p.native_approval_sha,native_request_sha=self.request_sha,
            binding=asdict(self.binding),keys_pem={kid:k.public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode("ascii") for kid,k in keys.items()},identity_policy_sha=self.policy_sha,
            issuer_ip=issuer_ui_ip,ui_ip=ui_ip,ui_cidr=str(uinet),db_ip=p.ip,db_cidr=p.cidr,db_client_dn=self.client_dn,db_issuer_dn=self.issuer_dn,
            issuer_ca_sha=sha(ic[0].read_bytes()),issuer_cert_sha=sha(ic[1].read_bytes()),ui_cert_sha=sha(uc[1].read_bytes()),db_ca_sha=sha(dbca),db_client_cert_sha=sha(service_cert.read_bytes()),operator_until=av["expires_at"])
        cfgraw=canon(config)
        for k,v in (("app-config.json",cfgraw),("issuer-ca.pem",ic[0].read_bytes()),("issuer-cert.pem",ic[1].read_bytes()),("issuer-client-secret",material.client_secret.encode()),("ui-cert.pem",uc[1].read_bytes()),("ui-key.pem",uc[2].read_bytes()),("server-nonce",self.server_nonce.encode()),("review-db-ca.pem",dbca),("review-db-client.pem",service_cert.read_bytes()),("review-db-client.key",service_key.read_bytes()),("review-db-password",self.service_password.encode())):
            private_write(appcfg/k,v,gid=APP_GID,mode=0o440)
        app=self.prefix+"-app";self.app=app
        self.start(app,["--network",self.uinet,"--ip",ui_ip,"--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0","--read-only","--tmpfs","/tmp:mode=1777","--user",f"{APP_UID}:{APP_GID}","--entrypoint","/usr/bin/python3",
            "-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_NATIVE_METADATA_UI_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY=yes",
            "-e","SMARTON_REVIEWER_CHILD_CONFIG_SHA256="+sha(cfgraw),"--mount",mount(ROOT,"/review-src"),"--mount",mount(appcfg,"/run/smarton-reviewer-app"),"--mount",mount(self.bind_dir,"/run/smarton-reviewer-bind"),"--mount",mount(state,"/run/smarton-reviewer-state",False),
            "smarton-host-customer-reader:review","-I","-B","-c","import sys,runpy;sys.path.insert(0,'/review-src');runpy.run_path('/review-src/tests/deploy/current115_native_reviewer_app_child.py',run_name='__main__')"],"app")
        native_target=self.inspect(p.container);netname=next(iter(native_target["NetworkSettings"]["Networks"]))
        p.cmd("docker","network","connect",netname,app)
        def app_ready():
            r=subprocess.run(["curl","--noproxy","*","-sS","--max-time","3","--cacert",str(uc[0]),"--resolve","metadata-reviewer.smarton.invalid:443:"+ui_ip,"-o","/dev/null","-w","%{http_code}","https://metadata-reviewer.smarton.invalid/"],capture_output=True,timeout=4)
            return r.returncode==0 and r.stdout==b"404"
        app_preparation_until=min(time.time()+25,av["expires_at"])
        wait(app_ready,until=app_preparation_until)
        preauth_network_stability(operator_until=av["expires_at"],preparation_until=app_preparation_until,health=app_ready)
        self.prepare_browser(material,certificate_pin(ic[1]),certificate_pin(uc[1]),av["expires_at"])
    def prepare_browser(self,material,issuerpin,uipin,until):
        pw=pwd.getpwnam(os.environ["SUDO_USER"]);need(pw.pw_uid not in (0,APP_UID))
        self.browser_uid=pw.pw_uid;self.browser_gid=pw.pw_gid
        self.browser_dir=Path(tempfile.mkdtemp(prefix=self.prefix+"-browser-",dir="/tmp"))
        os.chown(self.browser_dir,0,pw.pw_gid);self.browser_dir.chmod(0o750)
        self.events=directory(self.browser_dir/"events",0o700,pw.pw_uid,pw.pw_gid)
        self.acks=directory(self.browser_dir/"acks",0o750,0,pw.pw_gid)
        plan=dict(purpose="SMARTON_CURRENT115_NATIVE_REVIEWER_BROWSER_FIXTURE_V1",issuer_ip=self.issuer_ui_ip,ui_ip=self.ui_ip,ui_cidr=self.ui_cidr,issuer_pin=issuerpin,ui_pin=uipin,username=material.username,password=material.password,otp_secret=material.otp,operator_until=until)
        raw=canon(plan);private_write(self.browser_dir/"plan.json",raw,uid=pw.pw_uid,gid=pw.pw_gid)
        self.browser=subprocess.Popen(["sudo","-n","-u",pw.pw_name,"env","PYTHONPATH="+str(ROOT)+":"+str(ROOT/"tests/deploy"),
            "GITHUB_ACTIONS=true","GITHUB_REPOSITORY=kosker-07/Smarton","SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY=yes",
            "PLAYWRIGHT_BROWSERS_PATH="+os.environ["PLAYWRIGHT_BROWSERS_PATH"],
            "SMARTON_REVIEWER_BROWSER_IPC_ROOT="+str(self.browser_dir),"SMARTON_REVIEWER_BROWSER_PLAN_SHA256="+sha(raw),
            sys.executable,"-B",str(ROOT/"tests/deploy/current115_native_reviewer_browser_child.py")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        self.event("INITIAL_AUTHENTICATED",until);need(self.counts()==[(0,0,0,0,0,0,0)])
        self.ack("INITIAL_AUTHENTICATED");self.check("actual_native_reviewer_initial_auth_no_action_decision",True)
        # Browser deliberately waits for a fresh OTP counter BEFORE claim.
        self.event("READY_FOR_NATIVE_CLAIM",until);self.ready=True
    def event(self,phase,until):
        path=self.events/phase
        try:
            wait(lambda:path.exists() or (self.browser.poll() is not None),until=until)
            need(self.browser.poll() is None and read_phase(path,self.browser_uid,self.browser_gid)==phase)
        except Exception:
            browser_phase_diagnostic(self.browser,path,phase,self.browser_uid,self.browser_gid,until)
            private_ui_health_diagnostic(self.app,self.ui_ip,self.ui_ca_path)
            if phase=="ACTION_STORED":private_post_hold_diagnostic(self.app)
            raise
    def ack(self,phase,**extra):
        publish_phase(self.acks/phase,canon(dict(phase=phase,accepted=True,**extra)),uid=0,gid=self.browser_gid,mode=0o440)
    def counts(self):
        return self.panel.admin("""SELECT (SELECT count(*) FROM current115_metadata_ui_v1.pending_state),(SELECT count(*) FROM current115_metadata_ui_v1.action_receipt),(SELECT count(*) FROM current115_metadata_admission_v1.review_decision),(SELECT count(*) FROM current115_metadata_admission_v1.enrollment),(SELECT count(*) FROM snapshot_v1.manifest_broker_binding),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)""")
    def prepare_operator_policy(self,authority):
        """After actual signed manifest/configured hold, immediately before claim."""
        from current115_metadata_operator_setup import prepare_operator_setup
        p=self.panel;need(self.ready and self.operator_setup is None and authority.key.tenant==self.binding.tenant and authority.key.subject==self.binding.customer_subject)
        native_fd=root_fd(p.native_approval_path);b=self.binding
        try:
            self.operator_setup=prepare_operator_setup(p,native_fd=native_fd,expected_native_sha=p.native_approval_sha,tenant=b.tenant,subject=b.customer_subject,request_key=self.key,job_id=authority.key.job_id,worker_actor=b.worker_actor,owner_actor=b.owner_actor,operator_actor=b.operator_actor,launch_reviewer_actor=b.launch_reviewer_actor,configuration_reviewer_actor=b.a15_reviewer_actor,proposed_reviewer=b.reviewer_actor,proposed_broker=b.proposed_broker_actor,identity_policy_sha=self.policy_sha,nonce_sha=self.nonce_sha,source_container_id=p.source_container_id,source_archive_path=p.source_archive_path,operator_dir=self.work/"independent-metadata-operator",root_operator_actor="synthetic-independent-metadata-root-approver")
        finally:os.close(native_fd)
    def registered_scope(self,a):
        from current115_metadata_operator_setup import invoke_independent_operator
        from current115_metadata_review_scope_host import register_review_scope
        p=self.panel;need(self.operator_setup is not None)
        signed=invoke_independent_operator(self.operator_setup);self.expected_scope_sha=signed.scope_sha
        paths=(p.native_approval_path,signed.scope_path,signed.signature_path,signed.public_path,signed.policy_path)
        fds=[root_fd(x) for x in paths]
        try:
            k=a.key
            return register_review_scope(p,native_fd=fds[0],expected_native_sha=p.native_approval_sha,scope_fd=fds[1],expected_scope_sha=signed.scope_sha,signature_fd=fds[2],public_fd=fds[3],expected_public_sha=signed.public_sha,operator_policy_fd=fds[4],expected_operator_policy_sha=signed.policy_sha,tenant=k.tenant,subject=k.subject,request_key=self.key,job_id=k.job_id,source_container_id=p.source_container_id,source_archive_path=p.source_archive_path)
        finally:
            for fd in fds:os.close(fd)
    @contextmanager
    def reviewer_role(self):
        # ONLY after signed actual scope registration; no historical role change.
        from current115_metadata_review_scope_host import _old_catalog
        p=self.panel;need(p.admin("SELECT to_regrole(%s) IS NULL",(REVIEW_ROLE,))==[(True,)])
        baseline=_old_catalog(p)
        with p.admin_connect("smarton") as c:
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}").format(sql.Identifier(REVIEW_ROLE),sql.Literal(self.service_password)))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(REVIEW_ROLE)))
        p.passwords[REVIEW_ROLE]=self.service_password
        try:
            with p.tls(REVIEW_ROLE) as c:
                row=c.execute("SELECT current_user,session_user,ssl,client_dn,issuer_dn FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone()
                need(row==(REVIEW_ROLE,REVIEW_ROLE,True,self.client_dn,self.issuer_dn))
            self.check("actual_dedicated_reviewer_service_mtls_scope",True)
            yield
        finally:
            with p.admin_connect("smarton") as c:
                c.execute(sql.SQL("REVOKE CONNECT ON DATABASE smarton FROM {}").format(sql.Identifier(REVIEW_ROLE)))
                c.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(REVIEW_ROLE)))
            p.passwords.pop(REVIEW_ROLE,None);need(p.admin("SELECT to_regrole(%s) IS NULL",(REVIEW_ROLE,))==[(True,)] and _old_catalog(p)==baseline)
            self.check("actual_new_reviewer_service_role_fully_retired",True)
            print(json.dumps({"reviewer_e2e_service_role_retired":True,"old_catalog_unchanged":True,"production":False}),flush=True)
    def review(self,a,request):
        require_reviewed_e2e()
        from current115_metadata_review_scope_host import temporary_review_only_acl
        from current115_metadata_review_ui_positive_hook import run_actual_native_review
        from internal.runtime.current115_metadata_application_repository import MetadataAllocationRepository
        p=self.panel
        try:
            scope=self.registered_scope(a)
            with self.reviewer_role():
                with temporary_review_only_acl(p,candidate=scope,check=self.check):
                    with p.tls("role_attempt_runtime") as c:
                        runtime_dn,issuer_dn=c.execute("SELECT client_dn,issuer_dn FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl").fetchone()
                    runtime=MetadataAllocationRepository(lambda:p.tls("role_attempt_runtime"),a.key,lambda _:a.role_job,metadata_enabled=True,expected_server=IPv4Address(p.ip),client_dn=runtime_dn,issuer_dn=issuer_dn)
                    bindroot=directory(self.work/"root-bind");path=bindroot/"registered-review-bind.json"
                    def driver(*,intent_sha,nonce_sha,actor,bind_projection_path,bind_projection_sha,counts,check):
                        need(nonce_sha==self.nonce_sha and actor==self.binding.reviewer_actor and counts()==[(0,0,0,0,0,0,0)])
                        raw=Path(bind_projection_path).read_bytes();need(sha(raw)==bind_projection_sha)
                        witness=json.loads(raw);need(witness["intent_sha"]==intent_sha and witness["nonce_sha"]==nonce_sha and witness["reviewer_actor"]==actor)
                        private_write(self.bind_dir/"registered-review-bind.json",raw,gid=APP_GID,mode=0o440)
                        private_write(self.bind_dir/"registered-review-bind.sha256",(bind_projection_sha+"\n").encode("ascii"),gid=APP_GID,mode=0o440)
                        until=witness["expires_at"];need(time.time()<until<=a.lease_until)
                        def bound():
                            data=p.cmd("docker","logs",self.app).decode()
                            need("REVIEWER_CHILD_BIND_HOLD" not in data);return "REVIEWER_CHILD_ACTUAL_REGISTERED_SCOPE_BOUND" in data
                        wait(bound,until=until);self.ack("READY_FOR_NATIVE_CLAIM",intent_sha=intent_sha,lease_until=until)
                        for phase,expected in (("FORM_OPENED",(1,0,0,0,0,0,0)),("ACTION_STORED",(1,1,0,0,0,0,0)),("REVIEW_CALLBACK",(1,1,1,0,0,0,0)),("CALLBACK_REPLAY_REFUSED",(1,1,1,0,0,0,0)),("FORM_REPLAY_REFUSED",(1,1,1,0,0,0,0))):
                            self.event(phase,until);need(counts()==[expected]);self.ack(phase)
                            check("actual_reviewer_browser_durable_"+phase.lower(),True)
                        out,err=self.browser.communicate(timeout=max(1,int(until-time.time())))
                        need(self.browser.returncode==0)
                        result=json.loads(out)
                        need(result["actual_native_reviewer_browser_ui_response"] is True and result["requiresIndependentDurableDbConfirmation"] is True and result["brokerEpoch"] is result["transport"] is False)
                    try:run_actual_native_review(p,runtime=runtime,authority=a,native_request=self.key,request_sha=request.request_sha256,protected_scope=scope,bind_projection_path=path,browser_driver=driver,check=self.check)
                    except BaseException:
                        review_failure_durable_counts(p)
                        raise
        finally:
            self.retire_registered_scope()
    def retire_registered_scope(self):
        # Also handles ambiguous register commit before candidate return.
        # Only exact independently signed expected digest, never arbitrary scope.
        if self.expected_scope_sha is None:return
        p=self.panel
        rows=p.admin("SELECT approval_sha FROM current115_metadata_review_scope_v1.approved_scope WHERE slot")
        if not rows:return
        need(rows==[(self.expected_scope_sha,)])
        if p.admin("SELECT count(*) FROM current115_metadata_review_scope_v1.revoked")==[(0,)]:
            with p.connect("snapshot_owner") as c:
                need(c.execute("SELECT current_user,session_user,inet_client_addr() IS NULL").fetchone()==("snapshot_owner","snapshot_owner",True))
                need(c.execute("SELECT current115_metadata_review_scope_v1.revoke_approved_scope(%s)",(self.expected_scope_sha,)).fetchone()==(True,));c.commit()
        need(p.admin("SELECT count(*) FROM current115_metadata_review_scope_v1.revoked")==[(1,)])
        if not getattr(self,"scope_retirement_reported",False):
            self.scope_retirement_reported=True
            print(json.dumps({"reviewer_e2e_scope_retired":True,"production":False}),flush=True)
    def close(self):
        p=self.panel
        actions=[("registered_scope",self.retire_registered_scope)]
        if self.operator_setup is not None:
            from current115_metadata_operator_setup import retire_operator_private
            actions.append(("private_operator_key",lambda:retire_operator_private(self.operator_setup)))
        actions.append(("browser_group",lambda:terminate_browser_group(self.browser)))
        for name in reversed(self.containers):
            actions.append(("container:"+name,lambda n=name:remove_labeled(p.cmd,"container",n,"smarton.scratch.reviewer-token",self.token)))
        for name in reversed(self.networks):
            actions.append(("network:"+name,lambda n=name:remove_labeled(p.cmd,"network",n,"smarton.scratch.reviewer-token",self.token)))
        if self.active_tag:
            actions.append(("issuer_image",lambda:remove_labeled(p.cmd,"image",self.active_tag,"smarton.scratch.reviewer-token",self.token)))
        if self.browser_dir:
            actions.append(("browser_custody",lambda:remove_reserved_dir(self.browser_dir)))
        if self.work_reserved:
            actions.append(("reviewer_custody",lambda:remove_reserved_dir(self.work)))
        cleanup_steps(actions)
        self.check("actual_reviewer_isolated_resources_retired",True)
        print(json.dumps({"reviewer_e2e_owned_resources_retired":True,"production":False}),flush=True)

@contextmanager
def reviewer_environment(panel,key,request_sha,work,check):
    e=ReviewerEnvironment(panel,key,request_sha,work,check)
    try:e.prepare();yield e
    finally:e.close()
