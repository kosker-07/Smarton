"""Dormant same-live retired phase1 revalidation evidence only; no phase2.
No new identity, permit, role, callback, claim, or persistence. This code
only verifies/retire exact owned old synthetic resources in a future reviewed
fresh private fixture. Existing strict29 teardown route does not invoke it.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
import fcntl,os,re,shutil,stat
import psycopg
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy.current115_product_test_phase1_handoff import PhaseOneRetiredObservation,_observe,gate as phase1_gate
from tests.deploy.current115_product_test_business_scratch import BUSINESS_LABEL,read_only,verify_runtime_live
from tests.deploy.current115_product_test_native_scratch import LABEL,cmd,owned,inspect_resource,no_ports,exact_network,protected_read,remove_labeled
from tests.deploy.current115_product_test_continued_host import ProductTestContinuedHost,LiveContext,catalogue_fingerprint
from tests.deploy.current115_product_test_owner_current_panel import ProductTestOwnerCurrentPanel
from tests.deploy.current115_product_test_continued_phase_host import _read_config,_hashes,_hash_file,_docker_exec,temporary_role_state,INITIAL_IDENT,DIR,canonical,digest
from tests.deploy.current115_product_test_original_source import verify_original_source_by_id
from tests.deploy.current115_product_test_operator_prestage import retire_operator_stage
from tests.deploy.current115_product_test_short_socket_path import short_socket_path
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_RETIRED_REVALIDATION_PINS=(
    ("tests/deploy/current115_product_test_phase1_handoff.py","54c4eea582f7c8a3c5da72a6de5a4b26bdc1dced"),
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_native_scratch_supervisor.py","404981cafab9d701e284d7be5ee1d6115d0bf6f5"),
    ("tests/deploy/current115_product_test_business_identity_only.py","0399ed9bf964633fa6ffa182828d41ef6cc34742"),
    ("tests/deploy/current115_product_test_continued_host.py","ebfc1bf976a923aca097839bd96740cb94e3344c"),
    ("tests/deploy/current115_product_test_owner_current_panel.py","648a762326602894fe6ac6e59fc2aa6b9faff570"),
    ("tests/deploy/current115_product_test_continued_phase_host.py","85bec5712f8b5b7717ce3b4acb1446938515debc"),
    ("tests/deploy/current115_product_test_original_source.py","8bb148f6914c4308109650b341ee0b06dd726ccb"),
    ("tests/deploy/current115_product_test_operator_prestage.py","bfce4863c06c5ba0a956becc5bcf5b526cb4f90b"),
    ("tests/deploy/current115_product_test_short_socket_path.py","50092e5da23932b5349b5de46e1dad619741e5dc"),
    ("tests/deploy/current115_product_test_business_entitlement.py","72fc3d293979da08df0d374de9e6f705c9afcf49"),
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","122916808a5e6d673e35bfbd80952b92b8e7e2e9"),
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
)
_REQUIRED_SOURCE_NAMES=frozenset(("current115_product_test_phase1_handoff.py","current115_product_test_business_scratch.py","current115_product_test_native_scratch.py","current115_product_test_native_scratch_supervisor.py","current115_product_test_business_identity_only.py","current115_product_test_continued_host.py","current115_product_test_owner_current_panel.py","current115_product_test_continued_phase_host.py","current115_product_test_original_source.py","current115_product_test_operator_prestage.py","current115_product_test_short_socket_path.py","current115_product_test_business_entitlement.py","current115_product_test_continued_permit_issuer.py"))
REVALIDATION_ENV="SMARTON_PRODUCT_TEST_RETIRED_PHASE1_REVALIDATION_ONLY"
def need(ok):
    if ok is not True:raise ValueError("retired phase1 revalidation HOLD")
def gate():
    phase1_gate()
    need(os.getenv(REVALIDATION_ENV)=="yes" and bool(REVIEWED_RETIRED_REVALIDATION_PINS))
    need({"tests/deploy/"+name for name in _REQUIRED_SOURCE_NAMES}.issubset({p for p,_ in REVIEWED_RETIRED_REVALIDATION_PINS}))
    for path,want in REVIEWED_RETIRED_REVALIDATION_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def require_revalidation_mode(enabled):
    need(type(enabled) is bool)
    if enabled:gate()
    else:need(not REVIEWED_RETIRED_REVALIDATION_PINS and os.getenv(REVALIDATION_ENV) is None)

def capture_old_key_fingerprints(native,keys,binding):
    """Before old identity retirement. Public fingerprints only, not keys."""
    gate()
    from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,CUSTOMER_AUDIENCE
    from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
    import base64,json
    identity=native["approval"];need(type(identity) is NativePrecursorApproval and type(binding) is ProductTestCanonicalBinding)
    a=identity.record();b=binding.record()
    need(digest(identity.raw)==identity.digest==b["identity_approval_sha"] and digest(binding.raw)==binding.digest)
    need((a["tenant"],a["actors"],a["customer_external_sub"],a["reviewer_external_sub"])==(b["tenant"],b["actors"],b["customer_external_sub"],b["reviewer_external_sub"]))
    need((a["issuer"],a["customer_audience"],a["reviewer_audience"])==(b["issuer"],b["customer_audience"],b["reviewer_audience"])==(ISSUER,CUSTOMER_AUDIENCE,AUDIENCE))
    raw=protected_read(native["keys_path"],16384)
    need(type(keys) is dict and 1<=len(keys)<=4 and all(type(k) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k) is not None and isinstance(v,RSAPublicKey) and v.key_size>=2048 for k,v in keys.items()))
    values=json.loads(raw.decode("ascii"));need(type(values) is dict and raw==canonical(values) and set(values)==set(keys))
    fingerprints=[]
    for kid,key in sorted(keys.items()):
        der=key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
        need(values[kid]==base64.b64encode(der).decode("ascii"))
        fingerprints.append((kid,digest(der)))
    # Original independent native key_policy returns the canonical dual policy
    # commitment, not a hash of its separately written public-key map.
    dual={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":identity.digest,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[a["customer_external_sub"],a["reviewer_external_sub"]],"public":dict(fingerprints)}
    need(digest(canonical(dual))==native["key_sha"]==b["native_key_policy_sha"])
    return tuple(fingerprints)

def capture_old_identity_binding(live,binding,scratch,session_digest,permission):
    """Before phase1 clock expires; exact consumed signed actor decision."""
    gate()
    from tests.deploy.current115_product_test_business_entitlement import load_entitlement_from_signed_current_decision
    import json,time
    need(type(live) is LiveContext and live.binding==binding and live.scratch==scratch and live.session_digest==session_digest)
    load_entitlement_from_signed_current_decision(work=live.work,binding=binding,scratch=scratch,session_digest=session_digest,expected_signer_public_sha=live.owner.public_sha,expected_authorizer=live.owner.authorizer,expected_permission_until=permission.expires_at,now=int(time.time()))
    raw=protected_read(live.work/"independent-owner-current-decision.json",16384);marker=protected_read(live.work/"owner-current-sign-once",64)
    need(marker==digest(raw).encode("ascii"))
    a=json.loads(raw.decode("ascii"))
    return (a["native_identity_token"],a["native_ui_network_id"],a["native_issuer_container_id"],a["native_issuer_image_id"],digest(raw))

def _root_work(p):
    a=p.lstat();need(p.is_absolute() and p.resolve()==p and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
def _retire_old_lock(work,dev,ino,binding_sha,token):
    _root_work(work);p=work/"phase.lock"
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink,a.st_dev,a.st_ino)==(0,0,0o400,1,dev,ino))
        need(os.pread(fd,256,0)==("SMARTON_CURRENT115_PRODUCT_TEST_PHASE_LOCK_V1\n"+binding_sha+"\n"+token+"\n").encode("ascii"))
        # Exact old inode, already unheld. No waiting or lock renewal.
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        b=p.lstat();need((b.st_dev,b.st_ino,b.st_mode,b.st_nlink)==(a.st_dev,a.st_ino,a.st_mode,a.st_nlink))
        p.unlink();need(not os.path.lexists(p))
    finally:os.close(fd)

def _retire_dir(p,uid,gid,mode):
    a=p.lstat();need(p.is_absolute() and p.resolve()==p and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(uid,gid,mode))
    need(shutil.rmtree.avoids_symlink_attacks)
    shutil.rmtree(p);need(not os.path.lexists(p))
def _retire_file(p):
    a=p.lstat();need(stat.S_ISREG(a.st_mode) and p.resolve()==p and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
    p.unlink();need(not os.path.lexists(p))
def _container_ids():
    raw=cmd("docker","container","ls","-a","--no-trunc","--format","{{.ID}}").decode("ascii")
    ids=raw.splitlines();need(len(ids)==len(set(ids)) and all(re.fullmatch(r"[a-f0-9]{64}",x) is not None for x in ids));return set(ids)

def _identity_inventory(s,native,live,customer_app,old_identity_binding):
    from current115_product_test_native_scratch_supervisor import Supervisor
    n=native["resource"];need(type(n) is Supervisor and s.identity is native and n.work_created is True and n.browser is None and not n.browser_created and n.prefix=="smarton-product-native-"+n.token and re.fullmatch(r"[a-f0-9]{12}",n.token) is not None)
    _root_work(n.work);need(n.work==Path("/tmp")/n.prefix and not os.path.lexists(n.browser_dir))
    expected={("image",n.prefix+x+":review") for x in ("-reader","-issuer","-app-base","-app","-reviewer-app","-phase-relay")}
    expected|={("container",n.prefix+x) for x in ("-db","-issuer")}|{("network",n.prefix+x) for x in ("-dbnet","-uinet")}|{("volume",n.prefix+"-identity")}
    need(set(n.reserved)==expected and len(n.reserved)==len(expected))
    items={(kind,name):owned(kind,name,n.token) for kind,name in expected}
    issuer=items[("container",n.prefix+"-issuer")];db=items[("container",n.prefix+"-db")]
    for x in (issuer,db):need(x["State"]["Running"] is True);no_ports(x)
    need(type(old_identity_binding) is tuple and len(old_identity_binding)==5 and old_identity_binding[:4]==(n.token,items[("network",n.prefix+"-uinet")]["Id"],issuer["Id"],issuer["Image"]) and re.fullmatch(r"[a-f0-9]{64}",old_identity_binding[4]) is not None)
    need(issuer["Image"]==items[("image",n.prefix+"-issuer:review")]["Id"] and any(x["Type"]=="volume" and x["Name"]==n.prefix+"-identity" and x["Destination"]=="/var/lib/postgresql/data" for x in db["Mounts"]))
    need(customer_app==s.prefix+"-customer");reviewer_app=s.prefix+"-reviewer"
    customer=s.owned("container",customer_app);reviewer=s.owned("container",reviewer_app)
    for x,want,img in ((customer,live.customer_id,live.customer_image),(reviewer,live.reviewer_id,live.reviewer_image)):
        need(x["Id"]==want and x["Image"]==img and x["State"]["Running"] is True);no_ports(x)
    a=native["approval"].record();need(native["ui_network"]==n.prefix+"-uinet")
    exact_network(n.prefix+"-uinet",items[("network",n.prefix+"-uinet")]["Id"],n.token,a["ui_cidr"],{n.prefix+"-issuer":a["issuer_ui_ip"],customer_app:native["customer_ui_ip"],reviewer_app:native["reviewer_ui_ip"]})
    exact_network(n.prefix+"-dbnet",items[("network",n.prefix+"-dbnet")]["Id"],n.token,a["db_cidr"],{n.prefix+"-issuer":a["issuer_db_ip"],n.prefix+"-db":a["db_ip"]})
    ids=(customer["Id"],reviewer["Id"],issuer["Id"],db["Id"])
    need(len(set(ids))==4)
    return n,tuple(sorted(expected|{("container",customer_app),("container",reviewer_app)})),ids

@dataclass(frozen=True,slots=True,repr=False)
class RetiredPhaseOneFacts:
    phase1:PhaseOneRetiredObservation
    initial_hashes:tuple
    initial_ident_sha:str
    role_baseline_sha:str
    catalogue_sha:str
    socket_identity:tuple
    old_lock_inode:tuple
    old_resources:tuple
    old_container_ids:tuple
    absent_paths:tuple
    old_key_fingerprints:tuple
    old_identity_binding:tuple
    execution_authorized:bool=False

def _revalidate(s,binding,scratch,runtime,facts):
    """Actual root-private read-only observer, not phase2 authority."""
    gate();need(type(facts) is RetiredPhaseOneFacts and facts.execution_authorized is False and facts.phase1.execution_authorized is False and type(binding) is ProductTestCanonicalBinding)
    from tests.deploy.current115_product_test_continued_permit_issuer import CUSTODY
    need(not os.path.lexists(CUSTODY) and s.identity is None and s.operator_stage is None and facts.old_identity_binding[2] in facts.old_container_ids)
    need(all(inspect_resource(k,n) is None for k,n in facts.old_resources) and not (_container_ids()&set(facts.old_container_ids)) and all(not os.path.lexists(p) for p in facts.absent_paths))
    need(verify_original_source_by_id(scratch) is True and _hash_file(s.work/"source.tar")==scratch["source_archive_sha"])
    # Narrower exact topology: only original canonical business runtime remains.
    need(verify_runtime_live(scratch,s.token) is True)
    target=scratch["target_container_id"]
    need(_hashes(_read_config(target))==dict(facts.initial_hashes))
    ident=_docker_exec(target,"0","sh","-ec",'p="$1"; test -f "$p" && test ! -L "$p" && test "$(stat -c "%u:%g:%a:%h" "$p")" = "$(id -u postgres):$(id -g postgres):400:1" && cat "$p"',"sh",DIR+"/pg_ident.conf")
    need(ident==INITIAL_IDENT and digest(ident)==facts.initial_ident_sha)
    need(digest(canonical(temporary_role_state(runtime)))==facts.role_baseline_sha and catalogue_fingerprint(runtime)==facts.catalogue_sha)
    need(read_only(runtime,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
    need(read_only(runtime,"SELECT count(*) FROM pg_stat_activity WHERE datname='smarton' AND client_addr IS NOT NULL")=="0")
    socket=short_socket_path(s.work);a=socket.lstat();b=socket.parent.lstat()
    need((a.st_dev,a.st_ino,b.st_dev,b.st_ino)==facts.socket_identity and socket.resolve()==socket and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(70,70,0o700) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode))==(0,0,0o700))
    need(stat.S_ISSOCK((socket/".s.PGSQL.5432").lstat().st_mode))
    try:c=psycopg.connect(host=str(socket),port=5432,dbname="smarton",user="smarton_admin",connect_timeout=3)
    except psycopg.Error:need(read_only(runtime,"SELECT (current_user='smarton_admin' AND session_user='smarton_admin' AND inet_client_addr() IS NULL)::text")=="true")
    else:c.close();need(False)
    after=_observe(s,binding,scratch,runtime,facts.phase1.phase1)
    need(after==facts.phase1.phase1 and after.execution_authorized is False)
    return after

def _retire_identity_revalidate(*,s,binding,scratch,runtime,customer_app,panel,host,live,native,phase1,old_key_fingerprints,old_identity_binding,old_public):
    gate()
    from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation,confirm_old_public_retired_revalidation
    need(type(old_public) is OldPublicCustodyObservation and old_public.execution_authorized is False)
    need(type(phase1) is PhaseOneRetiredObservation and phase1.execution_authorized is False and type(panel) is ProductTestOwnerCurrentPanel and type(host) is ProductTestContinuedHost and type(live) is LiveContext and panel.host is host and host._l is live)
    need(live.binding==binding and live.scratch==scratch and live.runtime_name==runtime and panel.verify_product_test_owner_current_retirement() is True and host.verify_retirement() is True)
    need(type(old_key_fingerprints) is tuple and 1<=len(old_key_fingerprints)<=4 and all(type(x) is tuple and len(x)==2 and re.fullmatch(r"[a-f0-9]{64}",x[1]) is not None for x in old_key_fingerprints))
    # Historical only; independently checked original signed host baseline.
    r=host._host.record();need(r["owner_permission_sha"]==phase1.phase1_permit_sha)
    sm=r["socket_mount"];_retire_old_lock(s.work,r["lock_dev"],r["lock_ino"],binding.digest,s.token)
    n,resources,ids=_identity_inventory(s,native,live,customer_app,old_identity_binding)
    # Old UI apps share the old issuer network; remove both exact owned IDs
    # before retiring the original native identity DB, volume, nets and keys.
    for name,want in ((customer_app,live.customer_id),(s.prefix+"-reviewer",live.reviewer_id)):
        need(s.owned("container",name)["Id"]==want)
        remove_labeled(cmd,"container",name,BUSINESS_LABEL,s.token);need(inspect_resource("container",name) is None)
    from current115_product_test_business_identity_only import retire_identity
    try:retire_identity(n)
    finally:
        if not os.path.lexists(n.work):n.work_created=False
    need(all(inspect_resource(k,name) is None for k,name in resources) and not (_container_ids()&set(ids)) and not os.path.lexists(n.work))
    native.clear();s.identity=None
    _root_work(s.work)
    dirs=(("customer",0,65534,0o750),("customer-state",65534,65534,0o700),("customer-roles",0,65534,0o750),("reviewer",0,65534,0o750),("reviewer-state",65534,65534,0o700),("ui-pki",0,0,0o700),("pki",0,0,0o700))
    for name,uid,gid,mode in dirs:_retire_dir(s.work/name,uid,gid,mode)
    _retire_file(s.work/"reviewer-browser-witness.json")
    need(s.browser is not None and s.browser.poll() is not None and s.browser_created is True)
    for f in (s.browser.stdin,s.browser.stdout):
        if f is not None:f.close()
    b=s.browser_dir.lstat();need(s.browser_dir==Path("/tmp")/(s.prefix+"-browser") and b.st_uid==0)
    _retire_dir(s.browser_dir,0,b.st_gid,0o750);s.browser_created=False;s.browser=None
    need(s.operator_stage is not None and retire_operator_stage(s.operator_stage) is True);s.operator_stage=None
    absent=tuple(s.work/name for name,*_ in dirs)+(s.work/"reviewer-browser-witness.json",s.work/"phase.lock",s.work/"operator-private.key",s.work/"continued-phase-pki",s.browser_dir,n.work,n.browser_dir)
    old_peers=tuple(("container",r["peers"][k]["name"]) for k in ("start","a01"))
    old_ids=ids+tuple(r["peers"][k]["container_id"] for k in ("start","a01"))
    facts=RetiredPhaseOneFacts(phase1,tuple(sorted(r["initial_hashes"].items())),sm["initial_ident_sha"],r["role_baseline_sha"],r["catalogue_sha"],(sm["device"],sm["inode"],sm["parent_device"],sm["parent_inode"]),(r["lock_dev"],r["lock_ino"]),resources+old_peers,old_ids,absent,old_key_fingerprints,old_identity_binding)
    first=_revalidate(s,binding,scratch,runtime,facts)
    need(first==phase1.phase1 and first.execution_authorized is False)
    # Independent root-custody observer re-observes actual restored state and
    # exact historical policy/actor/signer/host/retirement linkage, no authority.
    need(confirm_old_public_retired_revalidation(s=s,binding=binding,scratch=scratch,runtime=runtime,old=old_public,facts=facts)==old_public)
    del first,old_public
    return facts

def retire_identity_revalidate_only(*,s,binding,scratch,runtime,customer_app,panel,host,live,native,phase1,old_key_fingerprints,old_identity_binding,old_public):
    facts=_retire_identity_revalidate(s=s,binding=binding,scratch=scratch,runtime=runtime,customer_app=customer_app,panel=panel,host=host,live=live,native=native,phase1=phase1,old_key_fingerprints=old_key_fingerprints,old_identity_binding=old_identity_binding,old_public=old_public)
    del facts
    # Evidence-only success. Caller performs original owned scratch teardown.
    return None

def retire_identity_for_preliminary(*,s,binding,scratch,runtime,customer_app,panel,host,live,native,phase1,old_key_fingerprints,old_identity_binding,old_public):
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import gate as preliminary_gate,RetiredIdentityOnlyContext,verify_historical_context
    preliminary_gate()
    # Old native approval is historical public metadata only. The original
    # resource dictionary, browser and keys/credentials are retired below.
    old_identity=native["approval"]
    facts=_retire_identity_revalidate(s=s,binding=binding,scratch=scratch,runtime=runtime,customer_app=customer_app,panel=panel,host=host,live=live,native=native,phase1=phase1,old_key_fingerprints=old_key_fingerprints,old_identity_binding=old_identity_binding,old_public=old_public)
    context=RetiredIdentityOnlyContext(phase1,facts,old_public,old_identity)
    verify_historical_context(context,binding)
    return context
