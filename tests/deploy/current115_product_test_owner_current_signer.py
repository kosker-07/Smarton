"""Independent root process for fresh normal product-test owner/current permission.

It cannot issue the independent actor decision. The latter must be signed
by the separately reviewed protected authorizer process. This signer
independently re-observes actual running owned customer and reviewer apps,
the actual canonical PG QUEUED request and exact protected session/identity.
No role/claim/receipt/provider, execution or production allowed here.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
from ipaddress import IPv4Address,IPv4Network
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_der_public_key
import base64,json,os,re,stat,subprocess,time
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_continued_diagnostic import begin,mark,child_failure
from tests.deploy.current115_product_test_original_source import verify_original_source_by_id
from tests.deploy.current115_product_test_business_entitlement import load_verified_entitlement,verify_actual_entitlement_rows
from internal.runtime.current115_product_test_canonical_binding import parse_native,parse_binding,ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import parse_approval
from internal.contracts.service import Context
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
from tests.deploy.current115_product_test_live_owner_current_continuation import PURPOSE as OWNER_PURPOSE,DOMAIN as OWNER_DOMAIN,verify_owner_current_permission
from tests.deploy.current115_product_test_business_scratch import SCRATCH_FIELDS,BUSINESS_LABEL,business_catalog,read_request,read_only,verify_operator_packet,sha_scratch
from tests.deploy.current115_product_test_native_scratch import inspect_resource,no_ports,protected_read,LABEL as NATIVE_LABEL
from tests.deploy.current115_product_test_continued_phase_host import _hash_file,_read_config,temporary_role_state,INITIAL_IDENT
from tests.deploy.current115_product_test_continued_session_witness import parse_witness
from tests.deploy.current115_product_test_reviewer_native import ReviewerPolicy,observe_initial_identity
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_INDEPENDENT_SIGNER_PINS=(
    ("tests/deploy/current115_product_test_reviewer_initial_browser_child.py","055d329b5335d73c15a5ad5230cf9718244780b9"),
    ("tests/deploy/current115_product_test_reviewer_native.py","fd33527f87cc88ee961146f8095a233d235db168"),
    ("tests/deploy/current115_product_test_continued_session_witness.py","a3be074f0eedd1950575d8a999750388e160cfd0"),
    ("tests/deploy/current115_product_test_continued_host.py","f14a55d0a29c2f9d2c62f012cb3c03227267f233"),
    ("tests/deploy/current115_product_test_continued_phase_host.py","db14bc31511bd40db426840e44abe0cfc45bea6b"),
    ("tests/deploy/current115_product_test_continued_runtime_profile.py","23513584e6ee79e76590ef66114200d9fbbd5321"),
    ("tests/deploy/current115_product_test_live_owner_current_continuation.py","f9daa26daa3f817f98a249fb92e20a8316e25377"),
    ("tests/deploy/current115_product_test_owner_current_lock.py","2d69f523e7877de5c6a647ba5d754173b1c02235"),
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("tests/deploy/current115_product_test_continued_diagnostic.py","e6bc3d2abf4a64c574919a2d728b5f44ee703cfe"),
    ("tests/deploy/current115_product_test_original_source.py","8bb148f6914c4308109650b341ee0b06dd726ccb"),
    ("tests/deploy/current115_product_test_short_socket_path.py","50092e5da23932b5349b5de46e1dad619741e5dc"),
    ("tests/deploy/current115_product_test_business_entitlement.py","72fc3d293979da08df0d374de9e6f705c9afcf49"),
)
AUTH_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_OWNER_CURRENT_AUTHORIZE_V1"
AUTH_DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_OWNER_CURRENT_AUTHORIZATION_SIGNATURE_V1\0"
BROWSER_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_LIVE_REVIEWER_BROWSER_WITNESS_V1"
CUSTOMER_ENTRY=["/usr/bin/python3","-I","/deployment/current115-product-canonical-test-entry.py"]
REVIEWER_ENTRY=["/usr/bin/python3","-I","/deployment/current115-product-test-reviewer-native-entry.py"]
FIELDS=frozenset(("purpose","binding_sha","scratch_sha","native_approval_sha","identity_policy_sha","request_key",
 "actor_map","independent_authorizer_actor","approval_public_sha","signer_public_sha","customer_only_packet_sha","customer_only_public_sha","business_entitlement_sha","business_entitlement_until",
 "customer_container_id","customer_image_id","customer_material_sha","reviewer_container_id","reviewer_image_id","reviewer_state_dev","reviewer_state_ino",
 "relay_image_id","native_identity_token","native_ui_network_id","native_issuer_container_id","native_issuer_image_id","reviewer_browser_witness_sha","reviewer_session_sha","reviewer_nonce_sha","session_commitment_sha","expires_at","owner_cap_micro","client_policy","start_roles","a01_roles",
 "owner_current_only","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
HOST_FIELDS=frozenset(("purpose","binding_sha","scratch_sha","owner_permission_sha","independent_authorizer_actor","public_sha","expires_at","scratch_token","runtime_id","runtime_image","network_id","network_name","source_archive_sha","peers","socket_mount","initial_hashes","role_baseline_sha","catalogue_sha","lock_dev","lock_ino","start_client_ca_sha","a01_client_ca_sha","server_ca_sha","phase_config_only","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
BROWSER_FIELDS=frozenset(("purpose","binding_sha","reviewer_session_sha","browser_pid","browser_uid","browser_start_ticks","browser_source_sha","browser_plan_path","browser_plan_sha","event_sha","observed_at"))
def need(ok):
    if ok is not True:raise ValueError("independent product-test owner/current signer HOLD")
def digest(raw):return sha256(raw).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def hexn(v,n):return type(v) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+"}",v) is not None
def pairs(values):
    out={}
    for k,v in values:need(k not in out);out[k]=v
    return out
def parse(raw,expected_sha,fields):
    need(type(raw) is bytes and 0<len(raw)<=16384 and hexn(expected_sha,64) and digest(raw)==expected_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==fields and canonical(v)==raw);return v
def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
         and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_INDEPENDENT_SIGNER_PINS))
    for path,want in REVIEWED_INDEPENDENT_SIGNER_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
@dataclass(frozen=True,slots=True,repr=False)
class IndependentAuthorization:
    sha:str
    raw:bytes
    def record(self):return json.loads(self.raw)
def _validate_actor_decision_scope(*,raw,expected_sha,expected_public_sha,expected_signer_public_sha,binding,scratch,session_digest,now):
    """Internal exact shape/scope validation only; no authorization or signature."""
    need(type(binding) is ProductTestCanonicalBinding)
    v=parse(raw,expected_sha,FIELDS);b=binding.record()
    need(type(session_digest) is bytes and len(session_digest)==32 and type(scratch) is dict and set(scratch)==SCRATCH_FIELDS)
    need(v["purpose"]==AUTH_PURPOSE and v["owner_current_only"] is True and all(v[k] is False for k in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized")))
    need((v["binding_sha"],v["scratch_sha"],v["native_approval_sha"],v["identity_policy_sha"],v["request_key"],v["actor_map"],v["session_commitment_sha"])==
        (binding.digest,b["scratch_identity_commitment_sha"],b["native_approval_sha"],b["product_identity_policy_sha"],b["request_key"],b["actors"],digest(session_digest)))
    need(sha_scratch(scratch)==v["scratch_sha"] and scratch["approval_mount_sha"]==v["native_approval_sha"])
    need(hexn(expected_public_sha,64) and expected_public_sha==v["approval_public_sha"])
    need(hexn(expected_signer_public_sha,64) and v["signer_public_sha"]==expected_signer_public_sha!=expected_public_sha)
    actor=v["independent_authorizer_actor"];need(type(actor) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,96}",actor) is not None and actor not in b["actors"].values())
    need(type(now) is int and hexn(v["business_entitlement_sha"],64) and type(v["business_entitlement_until"]) is int and b["expires_at"]<v["business_entitlement_until"]<=now+600 and now+300<v["business_entitlement_until"])
    need(type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=b["expires_at"] and type(v["owner_cap_micro"]) is int and v["owner_cap_micro"]==50000)
    need(v["start_roles"]==sorted(START_ROLES) and v["a01_roles"]==sorted(A01_ROLES))
    client=v["client_policy"];need(type(client) is dict and set(client)=={"start_client_ip","a01_client_ip","server_ca_sha","start_client_ca_sha","a01_client_ca_sha"})
    net=IPv4Network(scratch["private_cidr"],strict=True);ips=[IPv4Address(client[k]) for k in ("start_client_ip","a01_client_ip")]
    unavailable={IPv4Address(scratch[k]) for k in ("db_ip","customer_business_ip","reviewer_business_ip")}|{net.network_address,net.broadcast_address,net.network_address+1}
    need(len(set(ips))==2 and all(x in net and x not in unavailable for x in ips))
    hashes=[client[k] for k in ("server_ca_sha","start_client_ca_sha","a01_client_ca_sha")];need(len(set(hashes))==3 and all(hexn(x,64) for x in hashes))
    need(all(hexn(v[k],64) for k in ("customer_only_packet_sha","customer_only_public_sha","customer_container_id","customer_material_sha","reviewer_container_id","reviewer_browser_witness_sha","reviewer_session_sha","reviewer_nonce_sha")))
    need(v["customer_container_id"]!=v["reviewer_container_id"] and v["customer_image_id"]!=v["reviewer_image_id"] and all(type(v[k]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v[k]) is not None for k in ("customer_image_id","reviewer_image_id")))
    need(type(v["relay_image_id"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v["relay_image_id"]) is not None)
    need(hexn(v["native_identity_token"],12) and hexn(v["native_ui_network_id"],64) and hexn(v["native_issuer_container_id"],64) and type(v["native_issuer_image_id"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v["native_issuer_image_id"]) is not None)
    need(len({v["approval_public_sha"],v["signer_public_sha"],v["customer_only_public_sha"]})==3)
    need(type(v["reviewer_state_dev"]) is int and v["reviewer_state_dev"]>=0 and type(v["reviewer_state_ino"]) is int and v["reviewer_state_ino"]>0)
    return IndependentAuthorization(expected_sha,raw)
def verify_actor_authorization(*,raw,expected_sha,signature,public,expected_public_sha,expected_signer_public_sha,binding,scratch,session_digest,now):
    """Separate actual protected actor approval, not signer-created."""
    candidate=_validate_actor_decision_scope(raw=raw,expected_sha=expected_sha,expected_public_sha=expected_public_sha,expected_signer_public_sha=expected_signer_public_sha,binding=binding,scratch=scratch,session_digest=session_digest,now=now)
    need(type(public) is bytes and len(public)==32 and type(signature) is bytes and len(signature)==64 and digest(public)==expected_public_sha)
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,AUTH_DOMAIN+raw)
    except Exception:raise ValueError("independent product-test owner/current signer HOLD") from None
    return candidate
def _group_file(path,limit=16384):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,65534,0o440,1) and 0<a.st_size<=limit)
        raw=os.pread(fd,limit+1,0);b=os.fstat(fd);need(len(raw)==a.st_size and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns));return raw
    finally:os.close(fd)
def _app(token,name,cid,image,entry,pins,network_ips,mounts):
    app=inspect_resource("container","smarton-product-business-"+token+"-"+name)
    need(app is not None and app["Id"]==cid and app["Image"]==image and app["State"]["Running"] is True and app["Config"]["Labels"].get(BUSINESS_LABEL)==token)
    no_ports(app);need(app["Config"]["User"]=="65534:65534" and app["Config"]["Entrypoint"]==entry and app["Config"]["Cmd"]==list(pins) and app["HostConfig"]["ReadonlyRootfs"] is True)
    hc=app["HostConfig"];need(hc["Privileged"] is False and "ALL" in hc["CapDrop"] and any(x in ("no-new-privileges:true","no-new-privileges") for x in hc["SecurityOpt"]))
    nets=app["NetworkSettings"]["Networks"];need({k:x["IPAddress"] for k,x in nets.items()}==network_ips)
    actual={m["Destination"]:(m["Type"],m["Source"],m["RW"]) for m in app["Mounts"] if m["Type"]!="tmpfs"}
    need(actual=={k:("bind",str(path),rw) for k,path,rw in mounts});return app
def _status_credentials(status,uid,gid):
    """Exact real procfs credential rows, not a regex shaped from escaped text."""
    need(type(status) is str and type(uid) is int and type(gid) is int and uid>=0 and gid>=0)
    for label,expected in (("Uid",uid),("Gid",gid)):
        rows=[line for line in status.splitlines() if line.startswith(label+":")]
        need(len(rows)==1)
        m=re.fullmatch(label+r":[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]*",rows[0])
        need(m is not None and tuple(map(int,m.groups()))==(expected,)*4)
    return True
def _browser_witness(work,auth,now):
    a=auth.record();raw=protected_read(work/"reviewer-browser-witness.json",16384)
    v=parse(raw,a["reviewer_browser_witness_sha"],BROWSER_FIELDS)
    need(v["purpose"]==BROWSER_PURPOSE and (v["binding_sha"],v["reviewer_session_sha"])==(a["binding_sha"],a["reviewer_session_sha"]))
    need(type(v["observed_at"]) is int and 0<=now-v["observed_at"]<=30 and type(v["browser_pid"]) is int and v["browser_pid"]>1 and type(v["browser_uid"]) is int and v["browser_uid"] not in (0,65534) and type(v["browser_start_ticks"]) is int and v["browser_start_ticks"]>0)
    event=("PRODUCT_TEST_REVIEWER_INITIAL_READY "+v["reviewer_session_sha"]+"\n").encode("ascii")
    need(v["event_sha"]==digest(event) and hexn(v["browser_plan_sha"],64))
    plan=Path(v["browser_plan_path"]);pa=plan.lstat();need(plan.is_absolute() and plan.name=="reviewer-plan.json" and plan.resolve()==plan and stat.S_ISREG(pa.st_mode) and (pa.st_uid,stat.S_IMODE(pa.st_mode),pa.st_nlink)==(0,0o440,1) and digest(plan.read_bytes())==v["browser_plan_sha"])
    # A second protected recipe must supply the live actual browser process
    # witness after its explicit current login confirmation. Check PID reuse,
    # uid and exact reviewed child source, not caller's bool/digest alone.
    proc=Path("/proc")/str(v["browser_pid"])
    status=(proc/"status").read_text()
    need(_status_credentials(status,v["browser_uid"],pa.st_gid))
    parent=plan.parent.lstat();need(stat.S_ISDIR(parent.st_mode) and (parent.st_uid,parent.st_gid,stat.S_IMODE(parent.st_mode))==(0,pa.st_gid,0o750))
    ticks=(proc/"stat").read_text().rsplit(")",1)[1].split()[19];need(int(ticks)==v["browser_start_ticks"])
    argv=(proc/"cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    # Exact future independently reviewed browser child source only; never
    # accept a generic executable or process chosen by an HTTP request.
    sources=[(p,w) for p,w in REVIEWED_INDEPENDENT_SIGNER_PINS if p.endswith("current115_product_test_reviewer_initial_browser_child.py")]
    need(len(sources)==1)
    path=ROOT/sources[0][0];raw=path.read_bytes()
    need(digest(raw)==v["browser_source_sha"] and os.fsencode(path) in argv and os.fsencode(plan) in argv and v["browser_plan_sha"].encode("ascii") in argv)
    return v
def _reconstruct(work,decision,session):
    # Root-owned actual scratch files; no earlier retired receipt/authority.
    mark("scope_work")
    a=json.loads(decision);need(work.is_absolute() and work.resolve()==work and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work.name) is not None)
    ws=work.lstat();need(stat.S_ISDIR(ws.st_mode) and (ws.st_uid,ws.st_gid,stat.S_IMODE(ws.st_mode))==(0,0,0o700))
    mark("scope_native")
    native_raw=protected_read(work/"native-approval.txt",4096)
    native=parse_native(native_raw,expected_sha=a["native_approval_sha"],now=int(time.time()))
    braw=protected_read(work/"binding.json",16384);b0=json.loads(braw)
    mark("scope_identity")
    identity_raw=_group_file(work/"reviewer"/"identity-approval.json")
    identity=parse_approval(identity_raw,expected_sha=b0["identity_approval_sha"],now=int(time.time()))
    mark("scope_scratch")
    scratch=json.loads(protected_read(work/"scratch.json",16384));need(type(scratch) is dict and set(scratch)==SCRATCH_FIELDS)
    mark("scope_binding")
    binding=parse_binding(braw,expected_sha=a["binding_sha"],native=native,identity=identity,
        expected_native_policy_sha=b0["native_key_policy_sha"],expected_reviewer_policy_sha=a["identity_policy_sha"],expected_scratch_sha=a["scratch_sha"],now=int(time.time()))
    return binding,scratch,identity
EXPECTED_CANONICAL_POLICY_VECTOR=(1,1,0,1,1,1,19)
def canonical_policy_queries(binding):
    need(type(binding) is ProductTestCanonicalBinding)
    from tests.deploy.current115_product_test_business_scratch import literal
    b=binding.record();t=literal(b["tenant"]);s=literal(b["actors"]["customer_subject"]);o=literal(b["actors"]["owner_actor"])
    # Exact historical seven owner/current read-only counts, unchanged
    # predicates and order; labels safely quoted by same fixed literal helper.
    return (
        "SELECT count(*) FROM snapshot_v1.customer_strategy_request WHERE tenant_id="+t+" AND subject="+s+" AND request_key="+literal(b["request_key"])+" AND valid_until>clock_timestamp()",
        "SELECT count(*) FROM snapshot_v1.customer_strategy_principal WHERE tenant_id="+t+" AND duty='POLICY' AND actor="+o+" AND active",
        "SELECT count(*) FROM snapshot_v1.customer_strategy_principal WHERE duty='START'",
        "SELECT count(*) FROM snapshot_v1.membership WHERE tenant_id="+t+" AND subject="+o+" AND member_role='customer_strategy_owner' AND active",
        "SELECT count(*) FROM snapshot_v1.queue_grant WHERE tenant_id="+t+" AND subject="+s+" AND active",
        "SELECT count(*) FROM snapshot_v1.customer_strategy_limit WHERE tenant_id="+t+" AND set_by="+o+" AND max_open=1 AND max_day=1",
        "SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL",
    )
def canonical_policy_vector_sql(binding):
    return "SELECT json_build_array("+",".join("("+q+")" for q in canonical_policy_queries(binding))+")::text"
def canonical_policy_vector_current(raw):
    if type(raw) is not str or not 0<len(raw)<=256:return False
    try:
        counts=json.loads(raw)
        return type(counts) is list and len(counts)==len(EXPECTED_CANONICAL_POLICY_VECTOR) and all(type(x) is int for x in counts) and tuple(counts)==EXPECTED_CANONICAL_POLICY_VECTOR
    except Exception:return False
def _actual_queued(work,auth,binding,scratch,identity,session,customer_public):
    mark("witness_runtime")
    gate();a=auth.record();b=binding.record();token=work.name.rsplit("-",1)[1];runtime=work.name+"-runtime"
    r=inspect_resource("container",runtime);need(r is not None and r["Id"]==scratch["target_container_id"] and r["Image"]==scratch["target_image_id"] and r["State"]["Running"] is True and r["Config"]["Labels"].get(BUSINESS_LABEL)==token);no_ports(r)
    need(set(r["NetworkSettings"]["Networks"])=={scratch["network_name"]} and r["NetworkSettings"]["Networks"][scratch["network_name"]]["IPAddress"]==scratch["db_ip"])
    need(any(m["Type"]=="volume" and m["Name"]==scratch["target_volume"] and m["Destination"]=="/var/lib/postgresql/data" for m in r["Mounts"]))
    mark("witness_archive_original_identity")
    need(verify_original_source_by_id(scratch) is True)
    mark("witness_archive_digest")
    need(_hash_file(work/"source.tar")==scratch["source_archive_sha"])
    mark("witness_archive_network")
    n=inspect_resource("network",scratch["network_name"]);need(n is not None and n["Id"]==scratch["network_id"] and n["Internal"] is True and n["Labels"].get(BUSINESS_LABEL)==token)
    mark("witness_queue")
    need(business_catalog(runtime)==(scratch["cluster_identifier"],scratch["journal_sha"],scratch["plan_sha"]) and read_request(runtime,binding,1))
    mark("witness_customer_packet")
    packet=protected_read(work/"customer-only-packet.json",8192);sig=protected_read(work/"customer-only-packet.sig",64)
    need(digest(packet)==a["customer_only_packet_sha"] and digest(customer_public)==a["customer_only_public_sha"])
    need(verify_operator_packet(raw=packet,signature=sig,public=customer_public,expected_public_sha=a["customer_only_public_sha"],binding=binding,scratch=scratch,now=int(time.time())).binding==binding)
    mark("witness_entitlement")
    entitlement=load_verified_entitlement(work=work,binding=binding,scratch=scratch,expected_sha=a["business_entitlement_sha"],expected_public_sha=a["customer_only_public_sha"],now=int(time.time()))
    need(entitlement.entitlement_until==a["business_entitlement_until"] and verify_actual_entitlement_rows(runtime,binding,entitlement) is True)
    mark("witness_policy")
    # Each separate issuer/authorizer/signer still independently observes
    # every original count under its own held request lock. One root read-only
    # SELECT vector, not a cached earlier witness or omitted predicate.
    need(canonical_policy_vector_current(read_only(runtime,canonical_policy_vector_sql(binding))))
    mark("witness_native_issuer")
    i=identity.record();native_prefix="smarton-product-native-"+a["native_identity_token"];ui_name=native_prefix+"-uinet"
    ui=inspect_resource("network",ui_name);need(ui is not None and ui["Id"]==a["native_ui_network_id"] and ui["Internal"] is True and ui["Labels"].get(NATIVE_LABEL)==a["native_identity_token"] and ui["IPAM"]["Config"][0]["Subnet"]==i["ui_cidr"])
    issuer=inspect_resource("container",native_prefix+"-issuer");need(issuer is not None and issuer["Id"]==a["native_issuer_container_id"] and issuer["Image"]==a["native_issuer_image_id"] and issuer["State"]["Running"] is True and issuer["Config"]["Labels"].get(NATIVE_LABEL)==a["native_identity_token"] and issuer["NetworkSettings"]["Networks"][ui_name]["IPAddress"]==i["issuer_ui_ip"]);no_ports(issuer)
    env=dict(x.split("=",1) for x in issuer["Config"]["Env"] if "=" in x);need(env.get("SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256")==identity.digest)
    pins=(b["native_approval_sha"],binding.digest,b["identity_approval_sha"],b["native_key_policy_sha"],b["product_identity_policy_sha"],b["scratch_identity_commitment_sha"])
    mark("witness_customer_app")
    _app(token,"customer",a["customer_container_id"],a["customer_image_id"],CUSTOMER_ENTRY,pins+(a["customer_material_sha"],),
        {scratch["network_name"]:scratch["customer_business_ip"],ui_name:b["customer_ui_ip"]},[
        ("/run/smarton-product-test-canonical-customer",work/"customer",False),("/run/smarton-product-test-business-role",work/"customer-roles",False),("/run/smarton-product-test-canonical-state",work/"customer-state",True)])
    mark("witness_customer_exec")
    raw=subprocess.run(["docker","exec","-u","65534:65534",a["customer_container_id"],"/usr/bin/python3","-I","/deployment/current115-product-test-continued-session-witness.py",*pins,a["customer_material_sha"]],capture_output=True,timeout=10)
    if raw.returncode!=0:
        try:
            from tests.deploy.current115_product_test_continued_session_witness import parse_witness_diagnostic
            diagnostic=parse_witness_diagnostic(raw.stderr)
            if diagnostic is not None:
                context=diagnostic["context"]
                if context is not None and context["can_submit_true"] is False and all(context[k] is True for k in ("type_context","tenant_match","subject_match","mfa_true","before_expiry")):mark("customer_witness_context_can_submit_false")
                else:mark("customer_witness_"+diagnostic["stage"])
        except Exception:pass # finite diagnostic only; original refusal remains unchanged
    need(raw.returncode==0 and len(raw.stdout)<=8192)
    mark("witness_customer_parse")
    d,ctx=parse_witness(raw.stdout,binding=binding,expected_digest=session,now=int(time.time()))
    need(d==session and ctx==Context(b["tenant"],b["actors"]["customer_subject"],True,True))
    mark("witness_reviewer_app")
    _app(token,"reviewer",a["reviewer_container_id"],a["reviewer_image_id"],REVIEWER_ENTRY,pins,
        {ui_name:b["reviewer_ui_ip"]},[("/run/smarton-product-test-reviewer-native",work/"reviewer",False),("/run/smarton-product-test-reviewer-state",work/"reviewer-state",True)])
    mark("witness_networks")
    business_actual={x["Name"]:x["IPv4Address"].split("/")[0] for x in (n.get("Containers") or {}).values()}
    need(business_actual=={runtime:scratch["db_ip"],work.name+"-customer":scratch["customer_business_ip"]})
    ui_actual={x["Name"]:x["IPv4Address"].split("/")[0] for x in (ui.get("Containers") or {}).values()}
    need(ui_actual=={native_prefix+"-issuer":i["issuer_ui_ip"],work.name+"-customer":b["customer_ui_ip"],work.name+"-reviewer":b["reviewer_ui_ip"]})
    mark("witness_reviewer_browser")
    now=int(time.time());_browser_witness(work,auth,now)
    mark("witness_reviewer_keys")
    key_data=json.loads(_group_file(work/"reviewer"/"keys.json"));need(type(key_data) is dict and 1<=len(key_data)<=4)
    keys={k:load_der_public_key(base64.b64decode(v,validate=True)) for k,v in key_data.items()}
    policy=ReviewerPolicy.from_binding(binding,identity,keys,now=now)
    mark("witness_reviewer_sqlite")
    obs=observe_initial_identity(work/"reviewer-state"/"initial.sqlite",policy,a["reviewer_session_sha"],file_identity=(a["reviewer_state_dev"],a["reviewer_state_ino"]),now=now)
    need(obs.binding_sha==binding.digest and obs.policy_sha==a["identity_policy_sha"] and obs.nonce_sha==a["reviewer_nonce_sha"] and now<a["expires_at"]<=obs.expires_at)
    mark("witness_queue_recheck")
    need(read_request(runtime,binding,1) and int(time.time())<a["expires_at"])
    return runtime
def _permission_bytes(auth):
    a=auth.record()
    return canonical(dict(purpose=OWNER_PURPOSE,binding_sha=a["binding_sha"],scratch_sha=a["scratch_sha"],native_approval_sha=a["native_approval_sha"],
       identity_policy_sha=a["identity_policy_sha"],request_key=a["request_key"],session_commitment_sha=a["session_commitment_sha"],owner_actor=a["actor_map"]["owner_actor"],
       operator_actor=a["actor_map"]["operator_actor"],independent_authorizer_actor=a["independent_authorizer_actor"],public_sha=a["signer_public_sha"],
       expires_at=a["expires_at"],owner_cap_micro=a["owner_cap_micro"],client_policy=a["client_policy"],start_roles=a["start_roles"],a01_roles=a["a01_roles"],
       owner_current_only=True,provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False))
def _write_once(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    try:need(os.write(fd,raw)==len(raw));os.fsync(fd)
    finally:os.close(fd)
def sign_actual_owner_current(*,work,decision_fd,decision_signature_fd,approval_public_fd,expected_decision_sha,expected_approval_public_sha,
        signer_private_fd,expected_signer_public_sha,customer_public_fd,customer_session_fd):
    """Exact future independent process entry. No actual authorization issued
    until a separately reviewed protected decision and fresh live evidence.
    Partial output is never retried; outer host retires the scratch.
    """
    mark("gate")
    gate()
    decision=_read_fd(decision_fd,16384);signature=_read_fd(decision_signature_fd,64);public=_read_fd(approval_public_fd,32)
    session=_read_fd(customer_session_fd,32);customer_public=_read_fd(customer_public_fd,32);need(len(session)==len(customer_public)==32)
    binding,scratch,identity=_reconstruct(Path(work),decision,session);now=int(time.time())
    mark("scope_decision")
    auth=verify_actor_authorization(raw=decision,expected_sha=expected_decision_sha,signature=signature,public=public,expected_public_sha=expected_approval_public_sha,
        expected_signer_public_sha=expected_signer_public_sha,binding=binding,scratch=scratch,session_digest=session,now=now)
    from tests.deploy.current115_product_test_owner_current_lock import locked_original_request
    runtime=Path(work).name+"-runtime"
    with locked_original_request(runtime,binding,scratch) as still_locked:
        need(_actual_queued(Path(work),auth,binding,scratch,identity,session,customer_public)==runtime)
        need(still_locked())
        mark("owner_once")
        _write_once(Path(work)/"owner-current-sign-once",auth.sha.encode("ascii"))
        mark("owner_key")
        key=Ed25519PrivateKey.from_private_bytes(_read_fd(signer_private_fd,32));signer=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);need(digest(signer)==expected_signer_public_sha)
        raw=_permission_bytes(auth);sig=key.sign(OWNER_DOMAIN+raw);a=auth.record()
        mark("owner_permission_verify")
        permission=verify_owner_current_permission(raw=raw,expected_sha=digest(raw),signature=sig,public=signer,expected_public_sha=expected_signer_public_sha,
            binding=binding,scratch=scratch,session_digest=session,expected_authorizer=a["independent_authorizer_actor"],expected_client_policy=a["client_policy"],now=int(time.time()))
        need(permission.execution_authorized is False)
        need(still_locked())
        mark("owner_publish")
        for name,data in (("owner-current-approval.json",raw),("owner-current-approval.sig",sig),("owner-current-public.key",signer)):_write_once(Path(work)/name,data)
        return permission.approval_sha

def _reserved_peer(work,auth,binding,scratch,permission,phase):
    """Inspect only exact already RESERVED STOPPED private relay. No start/arbitrary target."""
    from tests.deploy.current115_product_test_private_phase_relay import parse_projection
    mark("host_reserved_start" if phase=="START" else "host_reserved_a01")
    a=auth.record();token=work.name.rsplit("-",1)[1];k=phase.lower();name=work.name+"-"+k+"-client"
    peer=inspect_resource("container",name);need(peer is not None and peer["Image"]==a["relay_image_id"] and peer["State"]["Running"] is False and peer["State"]["Status"]=="created" and peer["Config"]["Labels"].get(BUSINESS_LABEL)==token);no_ports(peer)
    hc=peer["HostConfig"];need(peer["Config"]["User"]=="65534:65534" and hc["ReadonlyRootfs"] is True and hc["Privileged"] is False and "ALL" in hc["CapDrop"] and any(x in ("no-new-privileges:true","no-new-privileges") for x in hc["SecurityOpt"]))
    need(peer["Config"]["Entrypoint"]==["/usr/bin/python3","-I","/app/tests/deploy/current115_product_test_private_phase_relay.py"])
    nets=peer["NetworkSettings"]["Networks"];ip=a["client_policy"][k+"_client_ip"];need(set(nets)=={scratch["network_name"]} and (nets[scratch["network_name"]].get("IPAMConfig") or {}).get("IPv4Address")==ip)
    mount=peer["Mounts"];need(len(mount)==1 and mount[0]["Type"]=="bind" and mount[0]["RW"] is False and mount[0]["Destination"]=="/run/smarton-product-test-private-phase-relay")
    source=Path(mount[0]["Source"]);need(source.is_absolute() and source.resolve()==source and source.is_relative_to(work) and source.name==k+"-relay")
    st=source.lstat();need(stat.S_ISDIR(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,65534,0o750) and set(os.listdir(source))=={"projection.json"})
    raw=_group_file(source/"projection.json",4096);sha=digest(raw);need(peer["Config"]["Cmd"]==[sha])
    projection=parse_projection(raw,expected_sha=sha,now=int(time.time())).record()
    expected=dict(phase=phase,scratch_token=token,binding_sha=binding.digest,scratch_sha=a["scratch_sha"],native_approval_sha=a["native_approval_sha"],owner_permission_sha=permission.approval_sha,
        network_cidr=scratch["private_cidr"],peer_ip=ip,db_ip=scratch["db_ip"],client_ca_sha=a["client_policy"][k+"_client_ca_sha"],server_ca_sha=a["client_policy"]["server_ca_sha"],expires_at=permission.expires_at)
    need(all(projection[key]==v for key,v in expected.items()))
    return dict(name=name,container_id=peer["Id"],image_id=peer["Image"],ip=ip,projection_sha=sha)
def _require_host_fields(verifier_fields):
    need(type(verifier_fields) is frozenset and verifier_fields==HOST_FIELDS)
    return True
def _require_actual_host_contract():
    # Do not sign a descriptor which the exact protected host cannot verify.
    # A catalogue commitment is mandatory, not an optional field or fallback.
    from tests.deploy.current115_product_test_continued_phase_host import FIELDS as verifier_fields
    need(_require_host_fields(verifier_fields))
    from tests.deploy.current115_product_test_continued_host import catalogue_fingerprint
    need(callable(catalogue_fingerprint))
def _actual_host_descriptor(work,auth,binding,scratch,permission,phase_material,runtime):
    """Actual read-only host plan material, never caller-supplied catalogue/role baseline."""
    from tests.deploy.current115_product_test_continued_host import catalogue_fingerprint
    from tests.deploy.current115_product_test_continued_phase_host import PURPOSE as HOST_PURPOSE,_docker_exec
    from tests.deploy.current115_product_test_continued_runtime_profile import INITIAL,pure_projection
    a=auth.record();policy=a["client_policy"];token=work.name.rsplit("-",1)[1]
    mark("host_initial_config")
    initial=pure_projection(phase=INITIAL,binding=binding,scratch=scratch,client_policy=policy,now=int(time.time()),**phase_material)
    parts={"pg_hba.conf":initial.hba,"client-ca.pem":initial.client_ca,"client-crl.pem":initial.client_crl}
    need(_read_config(scratch["target_container_id"])==parts)
    ident=_docker_exec(scratch["target_container_id"],"0","cat","/run/smarton-product-test-business-volatile/private/pg_ident.conf")
    need(ident==INITIAL_IDENT)
    mark("host_catalogue")
    state=temporary_role_state(runtime)
    need(all(x[1:4]==[True,False,True] if x[0]=="browser_session_runtime" else (x[2] is True and x[3] is False) for x in state))
    need(all(not any(x[4:10]) and x[11]==0 for x in state))
    catalogue_sha=catalogue_fingerprint(runtime);need(hexn(catalogue_sha,64))
    mark("host_socket")
    from tests.deploy.current115_product_test_short_socket_path import short_socket_path
    socket=short_socket_path(work);st=socket.lstat();parent=socket.parent.lstat()
    need(socket.resolve()==socket and stat.S_ISDIR(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(70,70,0o700)
         and stat.S_ISDIR(parent.st_mode) and (parent.st_uid,parent.st_gid,stat.S_IMODE(parent.st_mode))==(0,0,0o700))
    r=inspect_resource("container",runtime);mounts=[x for x in r["Mounts"] if x["Destination"]=="/var/run/postgresql"]
    need(len(mounts)==1 and mounts[0]["Type"]=="bind" and mounts[0]["RW"] is True and mounts[0]["Source"]==str(socket))
    mark("host_lock")
    lock=work/"phase.lock";ls=lock.lstat()
    need(stat.S_ISREG(ls.st_mode) and (ls.st_uid,ls.st_gid,stat.S_IMODE(ls.st_mode),ls.st_nlink)==(0,0,0o400,1)
         and protected_read(lock,256)==("SMARTON_CURRENT115_PRODUCT_TEST_PHASE_LOCK_V1\n"+binding.digest+"\n"+token+"\n").encode("ascii"))
    peers={"customer":{"name":work.name+"-customer","container_id":a["customer_container_id"],"image_id":a["customer_image_id"],"ip":scratch["customer_business_ip"]},
        "start":_reserved_peer(work,auth,binding,scratch,permission,"START"),"a01":_reserved_peer(work,auth,binding,scratch,permission,"A01")}
    mark("host_descriptor")
    need(len({x["container_id"] for x in peers.values()}|{scratch["target_container_id"]})==4)
    need(read_request(runtime,binding,1) and int(time.time())<permission.expires_at)
    return canonical(dict(purpose=HOST_PURPOSE,binding_sha=binding.digest,scratch_sha=a["scratch_sha"],owner_permission_sha=permission.approval_sha,
        independent_authorizer_actor=a["independent_authorizer_actor"],public_sha=a["signer_public_sha"],expires_at=permission.expires_at,scratch_token=token,
        runtime_id=scratch["target_container_id"],runtime_image=scratch["target_image_id"],network_id=scratch["network_id"],network_name=scratch["network_name"],
        source_archive_sha=scratch["source_archive_sha"],peers=peers,socket_mount=dict(path=str(socket),device=st.st_dev,inode=st.st_ino,parent_device=parent.st_dev,parent_inode=parent.st_ino,initial_ident_sha=digest(ident)),
        initial_hashes={k:digest(v) for k,v in parts.items()},role_baseline_sha=digest(canonical(state)),catalogue_sha=catalogue_sha,lock_dev=ls.st_dev,lock_ino=ls.st_ino,
        start_client_ca_sha=policy["start_client_ca_sha"],a01_client_ca_sha=policy["a01_client_ca_sha"],server_ca_sha=policy["server_ca_sha"],
        phase_config_only=True,provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False))
def sign_actual_reserved_host(*,work,decision_fd,decision_signature_fd,approval_public_fd,expected_decision_sha,expected_approval_public_sha,
        signer_private_fd,expected_signer_public_sha,customer_public_fd,customer_session_fd,phase_fds):
    """Independent second process AFTER owner permission and exact stopped relay reservation.
    No phase start, configuration write, role access, provider or receipt."""
    mark("host_contract")
    gate();_require_actual_host_contract();work=Path(work)
    mark("input")
    decision=_read_fd(decision_fd,16384);signature=_read_fd(decision_signature_fd,64);public=_read_fd(approval_public_fd,32)
    session=_read_fd(customer_session_fd,32);customer_public=_read_fd(customer_public_fd,32);need(len(session)==len(customer_public)==32)
    binding,scratch,identity=_reconstruct(work,decision,session)
    mark("scope_decision")
    auth=verify_actor_authorization(raw=decision,expected_sha=expected_decision_sha,signature=signature,public=public,expected_public_sha=expected_approval_public_sha,
        expected_signer_public_sha=expected_signer_public_sha,binding=binding,scratch=scratch,session_digest=session,now=int(time.time()))
    a=auth.record();need(protected_read(work/"owner-current-sign-once",64)==auth.sha.encode("ascii"))
    mark("scope_original_owner")
    owner_raw=protected_read(work/"owner-current-approval.json",16384);owner_sig=protected_read(work/"owner-current-approval.sig",64);signer=protected_read(work/"owner-current-public.key",32)
    need(owner_raw==_permission_bytes(auth))
    permission=verify_owner_current_permission(raw=owner_raw,expected_sha=digest(owner_raw),signature=owner_sig,public=signer,expected_public_sha=expected_signer_public_sha,
        binding=binding,scratch=scratch,session_digest=session,expected_authorizer=a["independent_authorizer_actor"],expected_client_policy=a["client_policy"],now=int(time.time()))
    from tests.deploy.current115_product_test_owner_current_lock import locked_original_request
    runtime=work.name+"-runtime"
    with locked_original_request(runtime,binding,scratch) as still_locked:
        need(_actual_queued(work,auth,binding,scratch,identity,session,customer_public)==runtime)
        need(still_locked())
        mark("host_material")
        need(type(phase_fds) is dict and set(phase_fds)=={"server_ca","customer_ca","customer_crl","start_ca","start_crl","a01_ca","a01_crl"})
        material={k:_read_fd(fd,65536) for k,fd in phase_fds.items()};material["customer_ca_sha"]=digest(material["customer_ca"])
        # Initially loaded customer CA is independently compared against
        # protected actual runtime config by pure projection + exact readback.
        raw=_actual_host_descriptor(work,auth,binding,scratch,permission,material,runtime)
        need(set(json.loads(raw))==HOST_FIELDS and hexn(json.loads(raw)["catalogue_sha"],64))
        mark("host_once")
        _write_once(work/"owner-current-host-sign-once",auth.sha.encode("ascii"))
        mark("host_key")
        key=Ed25519PrivateKey.from_private_bytes(_read_fd(signer_private_fd,32));need(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)==signer)
        from tests.deploy.current115_product_test_continued_phase_host import DOMAIN as HOST_DOMAIN,verify_host_approval
        sig=key.sign(HOST_DOMAIN+raw)
        mark("host_verify")
        candidate=verify_host_approval(raw=raw,expected_sha=digest(raw),signature=sig,public=signer,expected_public_sha=expected_signer_public_sha,
            binding=binding,scratch=scratch,expected_permission_sha=permission.approval_sha,expected_authorizer=a["independent_authorizer_actor"],client_policy=a["client_policy"],now=int(time.time()))
        need(still_locked())
        mark("host_publish")
        _write_once(work/"continued-host-approval.json",raw);_write_once(work/"continued-host-approval.sig",sig)
        return candidate.sha

if __name__=="__main__":
    import argparse,sys
    begin();operation="host" if sys.argv[1:3]==["--operation","host"] else "owner"
    try:
        mark("gate");gate();p=argparse.ArgumentParser();p.add_argument("--operation",choices=("owner","host"),required=True);p.add_argument("--work",type=Path,required=True)
        for k in ("decision_fd","decision_signature_fd","approval_public_fd","signer_private_fd","customer_public_fd","customer_session_fd"):
            p.add_argument("--"+k.replace("_","-"),type=int,required=True)
        for k in ("expected_decision_sha","expected_approval_public_sha","expected_signer_public_sha"):
            p.add_argument("--"+k.replace("_","-"),required=True)
        phase=("server_ca","customer_ca","customer_crl","start_ca","start_crl","a01_ca","a01_crl")
        for k in phase:p.add_argument("--"+k.replace("_","-")+"-fd",type=int)
        v=vars(p.parse_args());operation=v.pop("operation");fds={k:v.pop(k+"_fd") for k in phase}
        if operation=="owner":
            need(all(x is None for x in fds.values()));result=sign_actual_owner_current(**v)
        else:
            need(all(type(x) is int for x in fds.values()));result=sign_actual_reserved_host(phase_fds=fds,**v)
        print(result,flush=True)
    except Exception as exc:
        child_failure("host_signer" if operation=="host" else "owner_signer",exc);raise SystemExit(78)
