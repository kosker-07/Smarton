"""Protected actual host-side HBA/CA phase publisher, default HOLD.

No SQL grants, login activation, certificate issuance, customer or provider.
The separate owner/current panel owns exact role lifecycles. This adapter
rechecks the signed host topology, original stopped source and current target;
publishes only exact reviewed phase bytes, then independently verifies readback
and reload. On failure restore previous bytes or fail closed for scratch teardown.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
from ipaddress import IPv4Network
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import fcntl,json,os,re,stat,subprocess,time
from internal.runtime.current115_metadata_review_scope import _read_fd
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_continued_runtime_profile import INITIAL,START,A01,PhaseProjection,protected_phase_projection,pure_projection
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
from tests.deploy.current115_product_test_live_owner_current_continuation import reviewed_panel_type
from tests.deploy.current115_product_test_business_scratch import BUSINESS_LABEL,SCRATCH_FIELDS,business_catalog,read_only
from tests.deploy.current115_product_test_native_scratch import inspect_resource,no_ports
from tests.deploy.current115_product_test_original_source import verify_original_source_by_id
from tests.deploy.current115_product_test_short_socket_path import short_socket_path
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_PHASE_HOST_PINS=(
    ("tests/deploy/current115_product_test_continued_runtime_profile.py","a95609770cf6d77ecc95a20636382dc14ec76919"),
    ("tests/deploy/current115_product_test_private_phase_relay.py","d226da82b03bbac15d6ed6218978ec279e0c16ee"),
    ("deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json","625089199faa525489f965122324b4d1ace72af3"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("deploy/smarton/customer-current115-product-test-continued-runtime/phase-profile.json","c905c1a743ba1d81c3a57202690266444116471f"),
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("deploy/smarton/customer-current115-product-test-business-runtime/entry.sh","b8f393f36089beaa20aae3c0fbc30a8d9c2a7ff8"),
    ("tests/deploy/current115_product_test_original_source.py","8bb148f6914c4308109650b341ee0b06dd726ccb"),
    ("tests/deploy/current115_product_test_short_socket_path.py","50092e5da23932b5349b5de46e1dad619741e5dc"),
)
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_CONTINUED_HOST_PHASE_V1"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_CONTINUED_HOST_PHASE_SIGNATURE_V1\0"
FILES=("pg_hba.conf","client-ca.pem","client-crl.pem")
EXISTING_BROWSER="browser_session_runtime"
INITIAL_IDENT=b"product_test_business_local postgres smarton_admin\n"
DIR="/run/smarton-product-test-business-volatile/private"
FIELDS=frozenset(("purpose","binding_sha","scratch_sha","owner_permission_sha","independent_authorizer_actor","public_sha","expires_at","scratch_token","runtime_id","runtime_image","network_id","network_name","source_archive_sha","peers","socket_mount","initial_hashes","role_baseline_sha","catalogue_sha","lock_dev","lock_ino","start_client_ca_sha","a01_client_ca_sha","server_ca_sha","phase_config_only","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
def need(ok):
    if ok is not True:raise ValueError("continued phase host HOLD")
def digest(v):return sha256(v).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def hexn(x,n):return type(x) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+r"}",x) is not None
def image_id(x):return type(x) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",x) is not None
def pairs(items):
    d={}
    for k,v in items:need(k not in d);d[k]=v
    return d
def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_PHASE_HOST_PINS))
    for path,want in REVIEWED_PHASE_HOST_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
@dataclass(frozen=True,slots=True,repr=False)
class HostApproval:
    raw:bytes
    sha:str
    def record(self):return json.loads(self.raw)
def verify_host_approval(*,raw,expected_sha,signature,public,expected_public_sha,binding,scratch,expected_permission_sha,expected_authorizer,client_policy,now,retirement=False):
    need(type(binding) is ProductTestCanonicalBinding and type(scratch) is dict and set(scratch)==SCRATCH_FIELDS and type(raw) is bytes and 0<len(raw)<=16384 and hexn(expected_sha,64) and digest(raw)==expected_sha and type(signature) is bytes and len(signature)==64 and type(public) is bytes and len(public)==32 and digest(public)==expected_public_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==FIELDS and raw==canonical(v))
    b=binding.record();need(v["purpose"]==PURPOSE and v["phase_config_only"] is True and all(v[k] is False for k in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized")))
    need((v["binding_sha"],v["scratch_sha"],v["owner_permission_sha"],v["independent_authorizer_actor"],v["public_sha"])==(binding.digest,b["scratch_identity_commitment_sha"],expected_permission_sha,expected_authorizer,expected_public_sha))
    need(expected_authorizer not in b["actors"].values() and hexn(expected_permission_sha,64) and re.fullmatch(r"[A-Za-z0-9_-]{1,96}",expected_authorizer) is not None)
    need(digest(canonical(scratch)[:-1])==v["scratch_sha"] and (v["runtime_id"],v["runtime_image"],v["network_id"],v["network_name"],v["source_archive_sha"])==(scratch["target_container_id"],scratch["target_image_id"],scratch["network_id"],scratch["network_name"],scratch["source_archive_sha"]))
    token=v["scratch_token"];need(hexn(token,12) and hexn(v["runtime_id"],64) and image_id(v["runtime_image"]) and hexn(v["network_id"],64) and hexn(v["source_archive_sha"],64))
    need(type(now) is int and type(v["expires_at"]) is int and 0<v["expires_at"]<=b["expires_at"] and (retirement is True or now<v["expires_at"]))
    need(type(client_policy) is dict and set(client_policy)=={"start_client_ip","a01_client_ip","server_ca_sha","start_client_ca_sha","a01_client_ca_sha"} and (v["start_client_ca_sha"],v["a01_client_ca_sha"],v["server_ca_sha"])==(client_policy["start_client_ca_sha"],client_policy["a01_client_ca_sha"],client_policy["server_ca_sha"]) and all(hexn(v[k],64) for k in ("start_client_ca_sha","a01_client_ca_sha","server_ca_sha")))
    need(type(v["lock_dev"]) is int and v["lock_dev"]>=0 and type(v["lock_ino"]) is int and v["lock_ino"]>0)
    need(type(v["initial_hashes"]) is dict and set(v["initial_hashes"])==set(FILES) and all(hexn(x,64) for x in v["initial_hashes"].values()) and hexn(v["role_baseline_sha"],64) and hexn(v["catalogue_sha"],64))
    peers=v["peers"];need(type(peers) is dict and set(peers)=={"customer","start","a01"})
    ips={"customer":scratch["customer_business_ip"],"start":client_policy["start_client_ip"],"a01":client_policy["a01_client_ip"]}
    names={"customer":"customer","start":"start-client","a01":"a01-client"}
    sm=v["socket_mount"];need(type(sm) is dict and set(sm)=={"path","device","inode","parent_device","parent_inode","initial_ident_sha"} and type(sm["path"]) is str and Path(sm["path"]).is_absolute() and Path(sm["path"])==short_socket_path(Path(sm["path"]).parent.parent) and Path(sm["path"]).parent.parent.name=="smarton-product-business-"+token and all(type(sm[x]) is int and sm[x]>=0 for x in ("device","inode","parent_device","parent_inode")) and sm["inode"]>0 and sm["parent_inode"]>0 and sm["initial_ident_sha"]==digest(INITIAL_IDENT))
    for k,p in peers.items():
        keys={"name","container_id","image_id","ip"}|({"projection_sha"} if k!="customer" else set())
        need(type(p) is dict and set(p)==keys and (k=="customer" or hexn(p["projection_sha"],64)) and p["name"]=="smarton-product-business-"+token+"-"+names[k] and hexn(p["container_id"],64) and image_id(p["image_id"]) and p["ip"]==ips[k])
    need(len({p["container_id"] for p in peers.values()}|{v["runtime_id"]})==4 and len(set(ips.values())|{scratch["db_ip"],scratch["reviewer_business_ip"]})==5)
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("continued phase host HOLD") from None
    return HostApproval(raw,expected_sha)
def protected_host_approval(*,approval_fd,signature_fd,public_fd,**expected):
    gate()
    return verify_host_approval(raw=_read_fd(approval_fd,16384),signature=_read_fd(signature_fd,64),public=_read_fd(public_fd,32),**expected)
def _run(*args,data=None,timeout=10,limit=262144):
    p=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
    need(p.returncode==0 and len(p.stdout)<=limit);return p.stdout
def _docker_exec(runtime,user,*args,data=None,timeout=10,limit=262144):
    need(hexn(runtime,64) and user in ("0","postgres"));return _run("docker","exec","-i","-u",user,runtime,*args,data=data,timeout=timeout,limit=limit)
def _hash_file(path):
    p=Path(path);a=p.lstat();need(p.is_absolute() and p.resolve()==p and stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
    h=sha256()
    with p.open("rb") as f:
        before=os.fstat(f.fileno());need((a.st_dev,a.st_ino)==(before.st_dev,before.st_ino))
        for chunk in iter(lambda:f.read(1048576),b""):h.update(chunk)
        after=os.fstat(f.fileno());need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns))
    return h.hexdigest()
def _protected_relay_projection(mount,expected_sha):
    root=Path(mount["Source"]);a=root.lstat();need(root.is_absolute() and root.resolve()==root and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,65534,0o750) and root.name in ("start-relay","a01-relay"))
    p=root/"projection.json";fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,65534,0o440,1) and 0<a.st_size<=4096)
        raw=os.pread(fd,4097,0);b=os.fstat(fd);ident=lambda q:(q.st_dev,q.st_ino,q.st_uid,q.st_gid,q.st_mode,q.st_nlink,q.st_size,q.st_mtime_ns,q.st_ctime_ns)
        need(ident(a)==ident(b) and len(raw)==a.st_size and digest(raw)==expected_sha)
    finally:os.close(fd)
LIVE_HOST_STAGES=frozenset(("host_gate","host_archive","host_runtime","host_network_attachment","host_volume","host_original_source","host_runtime_mount","host_socket","host_approval","host_network","host_ipam","host_peer","host_customer","host_relay_identity","host_relay_mount","host_relay_projection","host_relay_running","host_relay_readback","host_membership","host_catalogue"))
LIVE_HOST_CATEGORIES=frozenset(("value_error","os_error","timeout","other"))
_LIVE_HOST_STAGE="host_gate"
_LIVE_HOST_PEER=None
_LIVE_HOST_FAILURE=None
def _live_host_mark(stage):
    global _LIVE_HOST_STAGE
    _LIVE_HOST_STAGE=stage
def _live_host_peer(peer):
    global _LIVE_HOST_PEER
    _LIVE_HOST_PEER=peer
def validate_live_host_diagnostic(value):
    return type(value) is dict and set(value)=={"stage","category","peer"} and type(value["stage"]) is str and value["stage"] in LIVE_HOST_STAGES and type(value["category"]) is str and value["category"] in LIVE_HOST_CATEGORIES and (value["peer"] is None or type(value["peer"]) is str and value["peer"] in ("customer","start","a01"))
def consume_live_host_diagnostic():
    global _LIVE_HOST_FAILURE
    value=_LIVE_HOST_FAILURE;_LIVE_HOST_FAILURE=None
    return value if validate_live_host_diagnostic(value) else None
def _live_host_category(exc):
    if isinstance(exc,(TimeoutError,subprocess.TimeoutExpired)):return "timeout"
    if isinstance(exc,ValueError):return "value_error"
    if isinstance(exc,OSError):return "os_error"
    return "other"
def _relay_peer(peer,p,network,*,retirement):
    """Operational relay proof for admission; strictly ownership only when
    restoring restrictive config after expiry. Never start/restart a peer.
    """
    _live_host_mark("host_relay_identity")
    need(peer["Id"]==p["container_id"] and peer["Image"]==p["image_id"])
    no_ports(peer);nets=peer["NetworkSettings"]["Networks"];need(set(nets)=={network})
    ep=nets[network];running=peer["State"]["Running"] is True
    need(peer["Config"]["User"]=="65534:65534" and peer["HostConfig"]["ReadonlyRootfs"] is True and peer["Config"]["Entrypoint"]==["/usr/bin/python3","-I","/app/tests/deploy/current115_product_test_private_phase_relay.py"] and peer["Config"]["Cmd"]==[p["projection_sha"]])
    _live_host_mark("host_relay_mount")
    pm=peer["Mounts"];need(len(pm)==1 and pm[0]["Type"]=="bind" and pm[0]["RW"] is False and pm[0]["Destination"]=="/run/smarton-product-test-private-phase-relay")
    _live_host_mark("host_relay_projection")
    _protected_relay_projection(pm[0],p["projection_sha"])
    _live_host_mark("host_relay_running")
    if running:
        need(ep["IPAddress"]==p["ip"])
        _live_host_mark("host_relay_readback")
        proof=_run("docker","exec","-u","65534:65534",p["container_id"],"sha256sum","/run/smarton-product-test-private-phase-relay/projection.json").decode("ascii").split();need(len(proof)==2 and proof[0]==p["projection_sha"])
    else:
        need(retirement is True and peer["State"]["Status"] in ("exited","created") and peer["State"]["Restarting"] is False and (ep.get("IPAMConfig") or {}).get("IPv4Address")==p["ip"] and ep.get("IPAddress") in ("",p["ip"]))
    return running
def verify_live_host(approval,binding,scratch,source_archive,*,retirement=False):
    """Actual fixed isolated topology, no network creation or mutable authority."""
    global _LIVE_HOST_FAILURE
    _LIVE_HOST_FAILURE=None;_live_host_peer(None);_live_host_mark("host_gate")
    try:return _verify_live_host(approval,binding,scratch,source_archive,retirement=retirement)
    except Exception as exc:
        result={"stage":_LIVE_HOST_STAGE,"category":_live_host_category(exc),"peer":_LIVE_HOST_PEER}
        _LIVE_HOST_FAILURE=result if validate_live_host_diagnostic(result) else None
        raise
def _verify_live_host(approval,binding,scratch,source_archive,*,retirement):
    gate();need(type(approval) is HostApproval and type(binding) is ProductTestCanonicalBinding and type(scratch) is dict and type(retirement) is bool)
    a=approval.record();token=a["scratch_token"];runtime="smarton-product-business-"+token+"-runtime"
    _live_host_mark("host_archive")
    need(digest(canonical(scratch)[:-1])==a["scratch_sha"] and _hash_file(source_archive)==a["source_archive_sha"])
    _live_host_mark("host_runtime")
    r=inspect_resource("container",runtime);need(r is not None and r["Id"]==a["runtime_id"] and r["Image"]==a["runtime_image"] and r["State"]["Running"] is True and r["Config"]["Labels"].get(BUSINESS_LABEL)==token);no_ports(r)
    _live_host_mark("host_network_attachment")
    need(set(r["NetworkSettings"]["Networks"])=={a["network_name"]} and r["NetworkSettings"]["Networks"][a["network_name"]]["IPAddress"]==scratch["db_ip"])
    _live_host_mark("host_volume")
    vols=[x for x in r["Mounts"] if x["Type"]=="volume" and x["Destination"]=="/var/lib/postgresql/data"];need(len(vols)==1 and vols[0]["Name"]==scratch["target_volume"])
    _live_host_mark("host_original_source")
    need(verify_original_source_by_id(scratch) is True)
    _live_host_mark("host_runtime_mount")
    mounts=[x for x in r["Mounts"] if x["Destination"]=="/run/smarton-product-test-business-runtime"];need(len(mounts)==1 and mounts[0]["Type"]=="bind" and mounts[0]["RW"] is False)
    _live_host_mark("host_socket")
    socket_plan=a["socket_mount"];socket_path=Path(socket_plan["path"]);need(socket_path==short_socket_path(socket_path.parent.parent));ss=socket_path.lstat();parent=socket_path.parent.lstat()
    need(socket_path.resolve()==socket_path and stat.S_ISDIR(ss.st_mode) and (ss.st_uid,ss.st_gid,stat.S_IMODE(ss.st_mode),ss.st_dev,ss.st_ino)==(70,70,0o700,socket_plan["device"],socket_plan["inode"]) and stat.S_ISDIR(parent.st_mode) and (parent.st_uid,parent.st_gid,stat.S_IMODE(parent.st_mode),parent.st_dev,parent.st_ino)==(0,0,0o700,socket_plan["parent_device"],socket_plan["parent_inode"]))
    sockets=[x for x in r["Mounts"] if x["Destination"]=="/var/run/postgresql"];need(len(sockets)==1 and sockets[0]["Type"]=="bind" and sockets[0]["RW"] is True and sockets[0]["Source"]==str(socket_path))
    _live_host_mark("host_approval")
    actual=_docker_exec(a["runtime_id"],"0","sha256sum","/run/smarton-product-test-business-runtime/approval.txt").decode("ascii").split()
    need(len(actual)==2 and actual[0]==scratch["approval_mount_sha"])
    _live_host_mark("host_network")
    n=inspect_resource("network",a["network_name"]);need(n is not None and n["Id"]==a["network_id"] and n["Internal"] is True and n["Labels"].get(BUSINESS_LABEL)==token)
    _live_host_mark("host_ipam")
    need(n["IPAM"]["Config"]==[{"Subnet":scratch["private_cidr"],"Gateway":str(IPv4Network(scratch["private_cidr"]).network_address+1)}])
    want={runtime:scratch["db_ip"]};optional={}
    for k,p in a["peers"].items():
        _live_host_peer(k);_live_host_mark("host_peer")
        peer=inspect_resource("container",p["name"]);need(peer is not None and peer["Id"]==p["container_id"] and peer["Image"]==p["image_id"] and peer["Config"]["Labels"].get(BUSINESS_LABEL)==token);no_ports(peer)
        if k=="customer":
            _live_host_mark("host_customer")
            nets=peer["NetworkSettings"]["Networks"];need(peer["State"]["Running"] is True and a["network_name"] in nets and nets[a["network_name"]]["IPAddress"]==p["ip"]);want[p["name"]]=p["ip"]
        elif _relay_peer(peer,p,a["network_name"],retirement=retirement):want[p["name"]]=p["ip"]
        else:optional[p["name"]]=p["ip"]
    _live_host_peer(None);_live_host_mark("host_membership")
    actual={p["Name"]:p["IPv4Address"].split("/")[0] for p in (n.get("Containers") or {}).values()}
    need(actual==want if retirement is False else all(actual.get(k)==v for k,v in want.items()) and set(actual)<=set(want)|set(optional) and all((want|optional)[k]==v for k,v in actual.items()))
    _live_host_mark("host_catalogue")
    need(business_catalog(runtime)==(scratch["cluster_identifier"],scratch["journal_sha"],scratch["plan_sha"]))
    return runtime
def temporary_role_state(runtime):
    """Read-only exact role flags/CONNECT/membership/session counts. No secret
    hashes or role changes. Separate panel verifies complete ACL/body inventory.
    """
    roles=sorted(set(START_ROLES)|set(A01_ROLES));names=",".join("'"+x+"'" for x in roles)
    raw=read_only(runtime,"SELECT json_agg(json_build_array(rolname,rolcanlogin,rolpassword IS NULL,has_database_privilege(oid,'smarton','CONNECT'),rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolinherit,rolreplication,(SELECT count(*) FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),(SELECT count(*) FROM pg_stat_activity s WHERE s.usename=r.rolname)) ORDER BY rolname)::text FROM pg_authid r WHERE rolname IN ("+names+")")
    v=json.loads(raw);need(type(v) is list and len(v)==len(roles) and [x[0] for x in v]==roles and all(type(x) is list and len(x)==12 and all(type(y) is bool for y in x[1:10]) and all(type(y) is int and y>=0 for y in x[10:]) for x in v));return v
def _projection_parts(project):
    need(type(project) is PhaseProjection)
    result={"pg_hba.conf":project.hba,"client-ca.pem":project.client_ca,"client-crl.pem":project.client_crl}
    need(all(type(x) is bytes and 0<len(x)<=196608 for x in result.values()) and (digest(project.hba),digest(project.client_ca),digest(project.client_crl))==(project.hba_sha,project.ca_sha,project.crl_sha))
    return result
def _hashes(parts):return {k:digest(v) for k,v in parts.items()}
# Exact private configuration batch. The mode selects only one of two
# fixed file sequences; neither caller paths nor shell arguments are used.
# Each file retains its exact old ownership/mode/nlink/no-symlink predicate,
# plus stable opened-inode metadata before and after the bounded read.
READ_CONFIG_FRAMES='''set -eu
export LC_ALL=C
dir=/run/smarton-product-test-business-volatile/private
test "$#" = 1
case "$1" in
  config) set -- pg_hba.conf client-ca.pem client-crl.pem ;;
  peer) set -- pg_ident.conf pg_hba.conf client-ca.pem client-crl.pem ;;
  *) exit 78 ;;
esac
owner="$(id -u postgres):$(id -g postgres):400:1"
fmt='%d:%i:%u:%g:%a:%h:%s:%y:%z'
for name in "$@"; do
  p="$dir/$name"
  test -f "$p"
  test ! -L "$p"
  test "$(stat -c '%u:%g:%a:%h' "$p")" = "$owner"
  before=$(stat -c "$fmt" "$p")
  exec 3< "$p"
  test -f /proc/self/fd/3
  test "$(stat -Lc '%u:%g:%a:%h' /proc/self/fd/3)" = "$owner"
  test "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$before"
  size=$(stat -Lc '%s' /proc/self/fd/3)
  case "$size" in ''|*[!0-9]*) exit 78 ;; esac
  max=196608
  if test "$name" = pg_ident.conf; then max=2048; fi
  test "$size" -gt 0
  test "$size" -le "$max"
  printf '%s %s\\n' "$name" "$size"
  head -c "$((size+1))" <&3
  test -f "$p"
  test ! -L "$p"
  test "$(stat -c "$fmt" "$p")" = "$before"
  test "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$before"
  exec 3<&-
done
'''

def _frame_names(mode):
    need(type(mode) is str and mode in ("config","peer"))
    return FILES if mode=="config" else ("pg_ident.conf",)+FILES

def _frame_limit(name):
    return 2048 if name=="pg_ident.conf" else 196608

def _parse_config_frames(raw,mode):
    names=_frame_names(mode)
    need(type(raw) is bytes and 0<len(raw)<=sum(_frame_limit(n)+64 for n in names))
    out={};offset=0
    for name in names:
        end=raw.find(b"\n",offset,min(len(raw),offset+64))
        need(end>=offset)
        prefix=name.encode("ascii")+b" "
        header=raw[offset:end];need(header.startswith(prefix))
        number=header[len(prefix):]
        need(re.fullmatch(rb"[1-9][0-9]{0,5}",number) is not None)
        size=int(number);need(0<size<=_frame_limit(name) and end+1+size<=len(raw))
        offset=end+1;out[name]=raw[offset:offset+size];offset+=size
    need(offset==len(raw) and tuple(out)==names)
    return out

def _read_config_frames(runtime,mode):
    names=_frame_names(mode)
    raw=_docker_exec(runtime,"0","sh","-ec",READ_CONFIG_FRAMES,"sh",mode,limit=sum(_frame_limit(n)+64 for n in names))
    return _parse_config_frames(raw,mode)

def _read_config(runtime):
    return _read_config_frames(runtime,"config")

def _read_peer_config(runtime):
    # The former peer path read IDENT first, then all three config files
    # (including the CA and CRL metadata checks), returning HBA and IDENT.
    out=_read_config_frames(runtime,"peer")
    return out["pg_hba.conf"],out["pg_ident.conf"]
# Fixed byte writer in the exact owned runtime tmpfs only. No caller supplied
# path/commands. Single file rename, no reload until all files verified. The
# separate role lifecycle must not activate new roles before successful reload.
PUBLISH='''set -eu
umask 077
case "$1" in pg_hba.conf|client-ca.pem|client-crl.pem) ;; *) exit 78;; esac
dir=/run/smarton-product-test-business-volatile/private
test -d "$dir" && test ! -L "$dir" && test "$(stat -c "%u:%g:%a" "$dir")" = "$(id -u postgres):$(id -g postgres):700"
p="$dir/$1";test -f "$p" && test ! -L "$p" && test "$(stat -c "%u:%g:%a:%h" "$p")" = "$(id -u postgres):$(id -g postgres):400:1"
tmp=$(mktemp "$dir/.phase.XXXXXX");trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
test "$(stat -c %s "$tmp")" -gt 0 && test "$(stat -c %s "$tmp")" -le 196608
chown postgres:postgres "$tmp";chmod 0400 "$tmp"
mv -f "$tmp" "$p"; trap - EXIT
'''
def _publish_parts(runtime,parts):
    need(type(parts) is dict and set(parts)==set(FILES) and all(type(x) is bytes and 0<len(x)<=196608 for x in parts.values()))
    # SSL CA/CRL first, HBA last. Until verified reload, prior loaded profile
    # remains and all new phase roles must still be dormant.
    for name in ("client-ca.pem","client-crl.pem","pg_hba.conf"):
        _docker_exec(runtime,"0","sh","-ec",PUBLISH,"sh",name,data=parts[name])
def _reload(runtime_name,runtime_id,parts):
    need(_read_config(runtime_id)==parts)
    before=read_only(runtime_name,"SELECT extract(epoch FROM pg_conf_load_time())::text")
    need(re.fullmatch(r"[0-9]+(?:\.[0-9]+)?",before) is not None)
    # Read-only parsed HBA rules before SIGHUP; reject any malformed rule.
    need(read_only(runtime_name,"SELECT (count(*) FILTER (WHERE error IS NOT NULL))::text FROM pg_hba_file_rules")=="0")
    need(read_only(runtime_name,"SELECT (current_setting('ssl')='on' AND current_setting('ssl_ca_file')='"+DIR+"/client-ca.pem' AND current_setting('ssl_crl_file')='"+DIR+"/client-crl.pem' AND current_setting('hba_file')='"+DIR+"/pg_hba.conf')::text")=="true")
    _docker_exec(runtime_id,"postgres","pg_ctl","reload","-D","/var/lib/postgresql/data/pgdata")
    until=time.monotonic()+5
    while time.monotonic()<until:
        now=read_only(runtime_name,"SELECT extract(epoch FROM pg_conf_load_time())::text")
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?",now) and float(now)>float(before):break
        time.sleep(.1)
    else:need(False)
    need(_read_config(runtime_id)==parts and read_only(runtime_name,"SELECT (count(*) FILTER (WHERE error IS NOT NULL))::text FROM pg_hba_file_rules")=="0")
def _replace_with_rollback(runtime_name,runtime_id,previous,desired):
    """Fixed private write/reload; caller MUST establish current authority and
    no new role activation beforehand. Restore exact previous bytes on error.
    """
    gate();before=_projection_parts(previous);after=_projection_parts(desired)
    need(_read_config(runtime_id)==before)
    try:
        _publish_parts(runtime_id,after);_reload(runtime_name,runtime_id,after)
    except BaseException:
        try:_publish_parts(runtime_id,before);_reload(runtime_name,runtime_id,before)
        except BaseException:raise RuntimeError("continued phase restore HOLD; retire whole isolated scratch") from None
        raise
    return True

def _lock(fd,binding,approval):
    need(os.geteuid()==0 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
    need((a.st_dev,a.st_ino)==(approval.record()["lock_dev"],approval.record()["lock_ino"]))
    raw=os.pread(fd,256,0);need(raw==("SMARTON_CURRENT115_PRODUCT_TEST_PHASE_LOCK_V1\n"+binding.digest+"\n"+approval.record()["scratch_token"]+"\n").encode("ascii"))
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
def _baseline(approval,baseline):
    roles=sorted(set(START_ROLES)|set(A01_ROLES))
    need(type(baseline) is list and len(baseline)==len(roles) and [x[0] for x in baseline]==roles)
    need(all(type(x) is list and len(x)==12 and all(type(y) is bool for y in x[1:10]) and all(type(y) is int and y>=0 for y in x[10:]) and (x[1:4]==[True,False,True] if x[0]==EXISTING_BROWSER else (x[2] is True and x[3] is False)) and all(y is False for y in x[4:10]) and x[11]==0 for x in baseline))
    need(digest(canonical(baseline))==approval.record()["role_baseline_sha"])
def _phase_role_preflight(runtime,baseline,phase):
    actual=temporary_role_state(runtime)
    if phase==START:need(actual==baseline);return
    need(phase==A01)
    previous={x[0]:x for x in baseline}
    for x in actual:
        if x[0] in A01_ROLES:need(x==previous[x[0]])
        else:
            need(x[0] in START_ROLES and x[1:4]==[True,False,True] and x[4:11]==previous[x[0]][4:11])
def apply_forward_phase(*,panel,binding,scratch,source_archive,phase,previous_phase,host_approval_fd,host_signature_fd,host_public_fd,expected_host_sha,owner_approval_fd,owner_signature_fd,owner_public_fd,expected_permission_sha,expected_public_sha,expected_authorizer,session_digest,client_policy,phase_material,baseline,lock_fd):
    """Only current exact approved panel may apply forward config. No role
    state changes occur here. One same protected lock FD remains held across
    all forward phases, through separate panel role activation and retirement.
    Panel activates only after return and actual role-specific identity proof.
    """
    gate();need(type(panel) is reviewed_panel_type() and type(binding) is ProductTestCanonicalBinding and type(session_digest) is bytes and len(session_digest)==32)
    need((previous_phase,phase) in ((INITIAL,START),(START,A01)))
    original=int(time.time())
    params=dict(expected_sha=expected_host_sha,expected_public_sha=expected_public_sha,binding=binding,scratch=scratch,expected_permission_sha=expected_permission_sha,expected_authorizer=expected_authorizer,client_policy=client_policy,now=original)
    approval=protected_host_approval(approval_fd=host_approval_fd,signature_fd=host_signature_fd,public_fd=host_public_fd,**params)
    _lock(lock_fd,binding,approval)
    try:
        runtime=verify_live_host(approval,binding,scratch,source_archive);record=approval.record()
        need(panel.verify_fresh_product_test_customer_session_digest(binding.record()["request_key"])==session_digest)
        permission=panel.verify_product_test_owner_current_permission();need(permission.approval_sha==expected_permission_sha and permission.binding_sha==binding.digest and permission.execution_authorized is False and int(time.time())<permission.expires_at)
        _baseline(approval,baseline);_phase_role_preflight(runtime,baseline,phase)
        now=int(time.time());need(now<record["expires_at"]<=permission.expires_at)
        common=dict(binding=binding,scratch=scratch,client_policy=client_policy,now=now)
        need(type(phase_material) is dict and set(phase_material)=={"server_ca","customer_ca","customer_crl","customer_ca_sha","start_ca","start_crl","a01_ca","a01_crl"})
        initial=pure_projection(phase=INITIAL,**common,**phase_material);need(_hashes(_projection_parts(initial))==record["initial_hashes"])
        before=pure_projection(phase=previous_phase,**common,**phase_material)
        desired=protected_phase_projection(phase=phase,previous_phase=previous_phase,approval_fd=owner_approval_fd,signature_fd=owner_signature_fd,public_fd=owner_public_fd,expected_permission_sha=expected_permission_sha,expected_public_sha=expected_public_sha,session_digest=session_digest,expected_authorizer=expected_authorizer,**common,**phase_material)
        # Check current time once more before any publication. Role changes are
        # prohibited by this adapter; all NEW phase roles were dormant above.
        need(int(time.time())<min(permission.expires_at,record["expires_at"]))
        need(_replace_with_rollback(runtime,record["runtime_id"],before,desired) is True)
        if int(time.time())>=min(permission.expires_at,record["expires_at"]):
            # No expired forward config remains: restore exact prior bytes,
            # or require outer scratch destruction if restoration fails.
            need(_replace_with_rollback(runtime,record["runtime_id"],desired,before) is True);need(False)
        try:_phase_role_preflight(runtime,baseline,phase)
        except BaseException:
            need(_replace_with_rollback(runtime,record["runtime_id"],desired,before) is True);raise
        return desired
    except BaseException:
        # Retain the same protected lock until outer panel retirement; no
        # concurrent phase can enter while separate role lifecycle is active.
        raise
def retire_host_phase(*,binding,scratch,source_archive,host_approval_fd,host_signature_fd,host_public_fd,expected_host_sha,expected_permission_sha,expected_public_sha,expected_authorizer,client_policy,baseline,initial,lock_fd):
    """Expiry-independent restrictive retirement after separate panel has
    restored original temporary role inventory and terminated sessions.
    No new auth is granted. Initial bytes must match signed initial hashes.
    If restoration fails, caller must retire the entire owned scratch.
    """
    gate();approval=protected_host_approval(approval_fd=host_approval_fd,signature_fd=host_signature_fd,public_fd=host_public_fd,expected_sha=expected_host_sha,expected_public_sha=expected_public_sha,binding=binding,scratch=scratch,expected_permission_sha=expected_permission_sha,expected_authorizer=expected_authorizer,client_policy=client_policy,now=int(time.time()),retirement=True)
    _lock(lock_fd,binding,approval)
    try:
        runtime=verify_live_host(approval,binding,scratch,source_archive,retirement=True);_baseline(approval,baseline)
        need(temporary_role_state(runtime)==baseline and type(initial) is PhaseProjection and initial.phase==INITIAL)
        parts=_projection_parts(initial);record=approval.record();need(_hashes(parts)==record["initial_hashes"])
        target=record["runtime_id"]
        if _read_config(target)!=parts:_publish_parts(target,parts)
        # Always reload restrictive initial config; correct bytes alone do
        # not prove an earlier partial retirement had applied its SIGHUP.
        _reload(runtime,target,parts)
        ident=_docker_exec(target,"0","cat",DIR+"/pg_ident.conf");need(digest(ident)==record["socket_mount"]["initial_ident_sha"] and ident==INITIAL_IDENT)
        need(_read_config(target)==parts and temporary_role_state(runtime)==baseline)
        return True
    finally:fcntl.flock(lock_fd,fcntl.LOCK_UN)
