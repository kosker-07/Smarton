"""Dormant strict40-specific read-only native observation projection.

Existing strict37 and full native gates remain unchanged. No operation,
signing, browser, network mutation or authority. Shared frozen types and
reviewed pure/protected readers are reused. Actual graph stays HOLD.
"""
from pathlib import Path
from dataclasses import dataclass
from urllib.parse import urlsplit
import json,os,re,stat,subprocess,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,SyntheticUser,parse_approval,need,canonical,digest,ISSUER,AUDIENCE
from internal.runtime.current115_product_test_profile import REVIEW_ORIGIN
from tests.deploy.current115_product_test_native_scratch import owned,no_ports,exact_network,protected_read,check_cert,PG,write,inspect_resource
from tests.deploy.current115_product_test_native_scratch_operator import read_policy,db_observation,issuer_doc
from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import ROOT as MATERIAL,STATE,MOUNTS,INSTRUCTION_FIELDS,INSTRUCTION_PURPOSE,INSTRUCTION_ACTION,INSTRUCTION_DOMAIN,reviewer_slot,tls_material,verify_child_metadata,fixed_native_slots
from tests.deploy.current115_product_test_post_start_a01_native_effective_config import validate_effective_config,validate_endpoint,db_environment,issuer_environment
from tests.deploy.current115_product_test_post_start_a01_native_observer import NativeIssuerObservation,StoppedReviewerObservation,LiveReviewerTransportObservation,BASE_MATERIAL,STOPPED_MATERIAL,_pairs,_read_fixed_group_file,_tls_leaf,exact_approved_jwks,_dirs,_material,_compare_native_material
from tests.deploy.current115_product_test_post_start_a01_native_locator import LocatorMetadata,LOCATOR_NAME,PURPOSE,parse_metadata
from tests.deploy import current115_product_test_post_start_a01_native_observer as obs
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as child
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody
from tests.deploy import current115_product_test_post_start_a01_identity_custody_operations as ops
from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import verify_retired_identity_only_current
from tests.deploy.current115_product_test_phase2_dual_topology_observer import DualTopologyObservation,PhaseOne,ISSUER_ONLY,STOPPED,LIVE,_prepared_inventory,_exact_native_topology,_expected_resources,_label_inventory

REVIEWED_STRICT40_OBSERVATION_PINS=(
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_native_scratch_operator.py","bc119264099374b76c74e23ccda98ef7c929b0ad"),
    ("tests/deploy/current115_product_test_native_scratch_supervisor.py","404981cafab9d701e284d7be5ee1d6115d0bf6f5"),
    ("tests/deploy/current115_product_test_phase2_child_runtime_locator.py","322eb9cab1f7b86e711e7caf1ab858418b644d51"),
    ("tests/deploy/current115_product_test_phase2_dual_topology_observer.py","c2cc16887cf3ea87eed75b117b4748aa926af057"),
    ("tests/deploy/current115_product_test_post_start_a01_native_effective_config.py","8d114a612000152d89f7769cad5647124605f9d9"),
    ("tests/deploy/current115_product_test_post_start_a01_native_host.py","ec9ea3aa0483a0f68de34820a6a3c0e7bcb6495a"),
    ("tests/deploy/current115_product_test_post_start_a01_native_locator.py","eafb474845363255f417913aa101363f67ab79a4"),
    ("tests/deploy/current115_product_test_post_start_a01_native_observer.py","e3451ad71de5486b4f7ff806e2a3b16f3cf26d33"),
    ("tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","6410d32ceb5c3c1b5662a53d9342c23ef0ed31a2"),
)

def _reviewed_leaf_sources():
    from hashlib import sha1
    from pathlib import Path
    import re
    root=Path(__file__).resolve().parents[2]
    pins=REVIEWED_STRICT40_OBSERVATION_PINS
    required=frozenset(["internal/runtime/current115_product_test_native_identity.py","internal/runtime/current115_product_test_profile.py","tests/deploy/current115_product_test_native_scratch.py","tests/deploy/current115_product_test_native_scratch_operator.py","tests/deploy/current115_product_test_native_scratch_supervisor.py","tests/deploy/current115_product_test_phase2_child_runtime_locator.py","tests/deploy/current115_product_test_phase2_dual_topology_observer.py","tests/deploy/current115_product_test_post_start_a01_native_effective_config.py","tests/deploy/current115_product_test_post_start_a01_native_host.py","tests/deploy/current115_product_test_post_start_a01_native_locator.py","tests/deploy/current115_product_test_post_start_a01_native_observer.py","tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py"])
    need(type(pins) is tuple and len(pins)==len(required) and all(type(x) is tuple and len(x)==2 and type(x[0]) is type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==required and tuple(sorted(pins))==pins)
    for name,want in pins:
        p=root/name;need(p.is_file() and not p.is_symlink() and p.resolve()==p)
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def gate():
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent","child"))
    _reviewed_leaf_sources()

def _parent_gate():
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent",))
    _reviewed_leaf_sources()

def _child_gate(stages,work_fd):
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions,require_preliminary_child_origin
    _profile_preconditions(roles=("child",))
    require_preliminary_child_origin(stages=stages,work_fd=work_fd)
    _reviewed_leaf_sources()

def _owned_reviewer_public(*,token,policy,dir,state,identity_public_sha,identity_instruction_sha,running):
    """Common private actual config observation; policy re-read by caller."""
    gate();need(type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None and type(policy) is dict and policy["token"]==token)
    prefix="smarton-product-native-"+token;work=Path("/tmp")/prefix
    need(dir==work/"phase2-reviewer" and state==work/"phase2-reviewer-state" and policy["app_image"]==prefix+"-app:review" and policy["ui_network"]==prefix+"-uinet")
    slot=fixed_native_slots(policy["db_cidr"],policy["ui_cidr"])
    need(all(policy[k]==slot[k] for k in ("db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip")))
    app=prefix+"-reviewer"
    from tests.deploy.current115_product_test_native_scratch import owned
    item=owned("container",app,token);no_ports(item)
    from tests.deploy.current115_product_test_post_start_a01_native_effective_config import validate_effective_config,validate_endpoint,reviewer_environment
    image=owned("image",policy["app_image"],token)
    mounts=(("bind",str(dir),str(MATERIAL),False),("bind",str(state),str(STATE.parent),True))
    validate_effective_config(item,image,kind="reviewer",image_id=policy["app_image_id"],image_ref=policy["app_image"],
        network=policy["ui_network"],environment=reviewer_environment(),mounts=mounts,reviewer_pins=(identity_public_sha,identity_instruction_sha))
    nets=item["NetworkSettings"]["Networks"];need(set(nets)=={policy["ui_network"]})
    validate_endpoint(item,name=policy["ui_network"],network_id=policy["ui_network_id"],ip=slot["reviewer_ip"],running=running)
    expected={prefix+"-issuer":policy["issuer_ui_ip"]}
    if running:expected[app]=slot["reviewer_ip"]
    exact_network(policy["ui_network"],policy["ui_network_id"],token,policy["ui_cidr"],expected)
    return item

def _owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,*,running):
    """Existing in-process actual scope; common actual public config helper."""
    _parent_gate();s=native["prepared"].resource
    from tests.deploy.current115_product_test_native_scratch_operator import read_policy
    v,root=read_policy(s.work/"operator-policy.json",native["operator_policy_sha"])
    need(root==s.work and v["token"]==s.token and v["app_image"]==native["prepared"].reviewer_image and v["app_image_id"]==native["prepared"].reviewer_image_id and
        v["ui_network"]==native["ui_network"] and v["ui_network_id"]==native["ui_network_id"] and v["ui_cidr"]==native["ui_cidr"] and
        v["issuer_ui_ip"]==native["issuer_ip"] and fixed_native_slots(v["db_cidr"],v["ui_cidr"])["reviewer_ip"]==native["reviewer_ip"])
    return _owned_reviewer_public(token=s.token,policy=v,dir=dir,state=state,identity_public_sha=identity_public_sha,identity_instruction_sha=identity_instruction_sha,running=running)

def _verify_db_issuer_config(v,root,token,issuer,approval,projection):
    """Independent pinned image + actual effective config; read-only."""
    gate()
    db=owned("container",v["db_name"],token)
    need(db["Id"]==v["db_id"] and db["Config"]["Image"]==PG)
    # Fixed read-only digest reference, not a caller-selected command or tag.
    q=subprocess.run(["docker","image","inspect",PG],capture_output=True,timeout=8);need(q.returncode==0 and len(q.stdout)<=262144)
    rows=json.loads(q.stdout);need(type(rows) is list and len(rows)==1);pg=rows[0]
    need(pg["Id"]==db["Image"] and any(x in (PG,"docker.io/library/"+PG) for x in pg["RepoDigests"]))
    volume=owned("volume",v["volume"],token);need(volume["Name"]==v["volume_id"]==v["volume"] and volume["Driver"]=="local")
    dbdir=root/"identity-db";dbmounts=(("volume",v["volume"],"/var/lib/postgresql/data",True),
        ("bind",str(dbdir),"/run/product-test-idp-db",False),("bind",str(dbdir/"init.sql"),"/docker-entrypoint-initdb.d/00-product-test.sql",False))
    from internal.runtime.current115_product_test_native_identity import IDENTITY_DB_ADMIN
    validate_effective_config(db,pg,kind="db",image_id=pg["Id"],image_ref=PG,network=v["db_network"],environment=db_environment(IDENTITY_DB_ADMIN),mounts=dbmounts)
    need(set(db["NetworkSettings"]["Networks"])=={v["db_network"]})
    validate_endpoint(db,name=v["db_network"],network_id=v["db_network_id"],ip=v["db_ip"],running=True)
    image=owned("image",v["issuer_image"],token);need(image["Id"]==v["issuer_image_id"])
    imounts=(("bind",str(root/"issuer"),"/run/smarton-product-test-idp",False),
        ("bind",str(root/"active-realm.json"),"/opt/keycloak/data/import/smarton-product-review-test-realm.json",False))
    validate_effective_config(issuer,image,kind="issuer",image_id=v["issuer_image_id"],image_ref=v["issuer_image"],network=v["db_network"],
        environment=issuer_environment(approval.digest,digest(projection)),mounts=imounts)
    need(set(issuer["NetworkSettings"]["Networks"])=={v["db_network"],v["ui_network"]})
    validate_endpoint(issuer,name=v["db_network"],network_id=v["db_network_id"],ip=v["issuer_db_ip"],running=True)
    validate_endpoint(issuer,name=v["ui_network"],network_id=v["ui_network_id"],ip=v["issuer_ui_ip"],running=True)
    return db["Id"],volume["Name"]

def _same_mount_records(first,second):
    """Compare every actual mount field independent of Docker list order.

    Both lists still separately undergo the exact effective-config recipe
    validation. Destination must be unique; no extra row or omitted field.
    """
    def by_destination(rows):
        need(type(rows) is list)
        result={}
        for row in rows:
            need(type(row) is dict and type(row.get("Destination")) is str and bool(row["Destination"]) and row["Destination"] not in result)
            result[row["Destination"]]=row
        # Canonical bytes preserve every JSON value and distinguish typed
        # booleans from integers, while sorting only the outer mount rows.
        return canonical([result[name] for name in sorted(result)])
    return by_destination(first)==by_destination(second)


def _batch_child_policy_images(token):
    """Exact reviewed batched typed inventory+inspect for two fixed images."""
    gate()
    from tests.deploy.current115_product_test_native_scratch import LABEL
    need(type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
    prefix="smarton-product-native-"+token
    names=(prefix+"-issuer:review",prefix+"-app:review")
    listed=subprocess.run(["docker","image","ls","--all","--format","{{json .}}"],capture_output=True,timeout=10)
    need(listed.returncode==0 and not listed.stderr and type(listed.stdout) is bytes and len(listed.stdout)<=4194304)
    counts={name:0 for name in names}
    for line in listed.stdout.splitlines():
        row=json.loads(line);need(type(row) is dict and type(row.get("Repository")) is str and type(row.get("Tag")) is str)
        name=row["Repository"]+":"+row["Tag"]
        if name in counts:counts[name]+=1
    need(all(n==1 for n in counts.values()))
    result=subprocess.run(["docker","image","inspect",*names],capture_output=True,timeout=10)
    need(result.returncode==0 and not result.stderr and type(result.stdout) is bytes and len(result.stdout)<=len(names)*1048576)
    rows=json.loads(result.stdout);need(type(rows) is list and len(rows)==len(names))
    out={}
    for name,item in zip(names,rows):
        need(type(item) is dict and type(item.get("RepoTags")) is list and name in item["RepoTags"] and
            type(item.get("Id")) is str and re.fullmatch(r"sha256:[0-9a-f]{64}",item["Id"]) is not None and type(item.get("Config")) is dict)
        labels=item["Config"].get("Labels");need(type(labels) is dict and labels.get(LABEL)==token)
        out[name]=item
    need(set(out)==set(names));return out

def _read_child_issuer_policy(path,sha):
    gate()
    from tests.deploy.current115_product_test_native_scratch_operator import FIELDS
    raw=protected_read(path,16384);need(digest(raw)==sha)
    def pairs(items):
        out={}
        for k,v in items:need(k not in out);out[k]=v
        return out
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==FIELDS and raw==canonical(v))
    need(v["purpose"]=="SMARTON_CURRENT115_PRODUCT_NATIVE_PRECURSOR_OPERATOR_POLICY_V1" and type(v["token"]) is str and re.fullmatch(r"[a-f0-9]{12}",v["token"]) is not None)
    prefix="smarton-product-native-"+v["token"]
    need((v["db_name"],v["db_network"],v["ui_network"],v["volume"],v["issuer_image"],v["app_image"])==(prefix+"-db",prefix+"-dbnet",prefix+"-uinet",prefix+"-identity",prefix+"-issuer:review",prefix+"-app:review"))
    images=_batch_child_policy_images(v["token"])
    need(images[v["issuer_image"]]["Id"]==v["issuer_image_id"] and images[v["app_image"]]["Id"]==v["app_image_id"])
    root=Path(v["work"]);need(root.is_absolute() and root.resolve()==root and root.name==prefix and path==root/"operator-policy.json")
    rs=root.lstat();need(rs.st_uid==0 and rs.st_gid==0 and (rs.st_mode&0o777)==0o700)
    need(type(v["expires_at"]) is int and int(time.time())<v["expires_at"]<=int(time.time())+600)
    return v,root

def _verify_child_db_issuer_config(v,root,token,issuer,approval,projection):
    """Independent pinned image + actual effective config; read-only."""
    gate()
    db=owned("container",v["db_name"],token)
    need(db["Id"]==v["db_id"] and db["Config"]["Image"]==PG)
    # Fixed read-only digest reference, not a caller-selected command or tag.
    # Exact owned issuer tag inventory, then one inspect for the two images.
    from tests.deploy.current115_product_test_native_scratch import LABEL
    ri=subprocess.run(["docker","image","ls","--all","--format","{{json .}}"],capture_output=True,timeout=10)
    need(ri.returncode==0 and not ri.stderr and type(ri.stdout) is bytes and len(ri.stdout)<=4194304)
    count=0
    for line in ri.stdout.splitlines():
        row=json.loads(line);need(type(row) is dict and type(row.get("Repository")) is str and type(row.get("Tag")) is str)
        if row["Repository"]+":"+row["Tag"]==v["issuer_image"]:count+=1
    need(count==1)
    q=subprocess.run(["docker","image","inspect",PG,v["issuer_image"]],capture_output=True,timeout=8)
    need(q.returncode==0 and not q.stderr and type(q.stdout) is bytes and len(q.stdout)<=2097152)
    rows=json.loads(q.stdout);need(type(rows) is list and len(rows)==2 and all(type(r) is dict for r in rows));pg,image=rows
    need(type(image.get("RepoTags")) is list and v["issuer_image"] in image["RepoTags"] and type(image.get("Config")) is dict and type(image["Config"].get("Labels")) is dict and image["Config"]["Labels"].get(LABEL)==token)
    need(pg["Id"]==db["Image"] and any(x in (PG,"docker.io/library/"+PG) for x in pg["RepoDigests"]))
    volume=owned("volume",v["volume"],token);need(volume["Name"]==v["volume_id"]==v["volume"] and volume["Driver"]=="local")
    dbdir=root/"identity-db";dbmounts=(("volume",v["volume"],"/var/lib/postgresql/data",True),
        ("bind",str(dbdir),"/run/product-test-idp-db",False),("bind",str(dbdir/"init.sql"),"/docker-entrypoint-initdb.d/00-product-test.sql",False))
    from internal.runtime.current115_product_test_native_identity import IDENTITY_DB_ADMIN
    validate_effective_config(db,pg,kind="db",image_id=pg["Id"],image_ref=PG,network=v["db_network"],environment=db_environment(IDENTITY_DB_ADMIN),mounts=dbmounts)
    need(set(db["NetworkSettings"]["Networks"])=={v["db_network"]})
    validate_endpoint(db,name=v["db_network"],network_id=v["db_network_id"],ip=v["db_ip"],running=True)
    need(image["Id"]==v["issuer_image_id"])
    imounts=(("bind",str(root/"issuer"),"/run/smarton-product-test-idp",False),
        ("bind",str(root/"active-realm.json"),"/opt/keycloak/data/import/smarton-product-review-test-realm.json",False))
    validate_effective_config(issuer,image,kind="issuer",image_id=v["issuer_image_id"],image_ref=v["issuer_image"],network=v["db_network"],
        environment=issuer_environment(approval.digest,digest(projection)),mounts=imounts)
    need(set(issuer["NetworkSettings"]["Networks"])=={v["db_network"],v["ui_network"]})
    validate_endpoint(issuer,name=v["db_network"],network_id=v["db_network_id"],ip=v["issuer_db_ip"],running=True)
    validate_endpoint(issuer,name=v["ui_network"],network_id=v["ui_network_id"],ip=v["issuer_ui_ip"],running=True)
    return db["Id"],volume["Name"]

def _observe_independent_issuer_public(*,token,work_dev,work_ino,policy_sha,approval_sha,key_policy_sha,reviewer_ui_ca_sha,reviewer_ui_cert_sha,work_fd):
    """Private common actual read-only observer; no Supervisor/native object.

    Locator values are nonauthorizing comparison commitments; independent
    caller must first resolve the original current business state and public
    locator from its fixed protected path. No arbitrary paths/secret inputs.
    """
    _child_gate((3,4),work_fd);need(os.geteuid()==0 and type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
    prefix="smarton-product-native-"+token;work=Path("/tmp")/prefix
    def work_current():
        a=work.lstat();need(work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,work_dev,work_ino))
    work_current();policy_path=work/"operator-policy.json";pin=policy_sha;v,root=_read_child_issuer_policy(policy_path,pin)
    need(root==work and v["token"]==token)
    approval_path=work/"approved-precursor.json";keys_path=work/"approved-public-keys.json"
    raw=protected_read(approval_path,16384);approval=parse_approval(raw,expected_sha=approval_sha,now=int(time.time()));a=approval.record()
    need(db_observation(v)==a["identity_db_cluster"])
    need(all(a[k]==v[k] for k in ("tenant","actors","customer_external_sub","reviewer_external_sub","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip","expires_at")))
    reviewer_ip=fixed_native_slots(a["db_cidr"],a["ui_cidr"])["reviewer_ip"];need(reviewer_slot(approval,reviewer_ip)==reviewer_ip)
    # Actual rooted fresh realm commitment, exact same approved issuer material.
    realm=protected_read(work/"realm.json");r=json.loads(realm,object_pairs_hook=_pairs);users=r["users"]
    need(digest(realm)==a["realm_sha"] and canonical(r)==realm and type(users) is list and len(users)==2 and {u["id"] for u in users}=={a["customer_external_sub"],a["reviewer_external_sub"]})
    need(all(type(u["username"]) is str and re.fullmatch(r"product-test-"+("reviewer" if u["id"]==a["reviewer_external_sub"] else "customer")+r"-[a-f0-9]{12}",u["username"]) for u in users))
    need(_read_fixed_group_file(work/"active-realm.json",0,65536)==realm)
    issuer_name=prefix+"-issuer";item=owned("container",issuer_name,token);no_ports(item)
    need(item["State"]["Running"] is True and item["Image"]==v["issuer_image_id"] and
        set(item["NetworkSettings"]["Networks"])=={v["db_network"],v["ui_network"]})
    mounts=item["Mounts"];need(len(mounts)==2 and all(not x["RW"] and x["Type"]=="bind" for x in mounts) and
        {x["Destination"]:x["Source"] for x in mounts}=={"/run/smarton-product-test-idp":str(work/"issuer"),"/opt/keycloak/data/import/smarton-product-review-test-realm.json":str(work/"active-realm.json")})
    exact_network(v["db_network"],v["db_network_id"],token,v["db_cidr"],{v["db_name"]:v["db_ip"],issuer_name:v["issuer_db_ip"]})
    expected={issuer_name:v["issuer_ui_ip"]}
    exact_network(v["ui_network"],v["ui_network_id"],token,v["ui_cidr"],expected)
    ca=protected_read(work/"pki/issuer/ca.pem");cert=protected_read(work/"pki/issuer/server.pem");key=protected_read(work/"pki/issuer/server.key")
    rca=protected_read(work/"pki/reviewer/ca.pem");rcert=protected_read(work/"pki/reviewer/server.pem");rkey=protected_read(work/"pki/reviewer/server.key")
    need(digest(ca)==a["issuer_ca_sha"] and digest(cert)==a["issuer_cert_sha"] and digest(rca)!=digest(ca) and digest(rcert)!=digest(cert)
        and digest(rca)==reviewer_ui_ca_sha and digest(rcert)==reviewer_ui_cert_sha)
    now=int(time.time())
    tls_material(ca,cert,key,urlsplit(ISSUER).hostname,now,a["expires_at"])
    tls_material(rca,rcert,rkey,urlsplit(REVIEW_ORIGIN).hostname,now,a["expires_at"])
    from internal.runtime.current115_product_test_native_identity import issuer_projection
    projection=issuer_projection(approval,realm)
    issuer_dir=work/"issuer";d=issuer_dir.lstat();need(issuer_dir.resolve()==issuer_dir and stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,0,0o750))
    need(set(x.name for x in issuer_dir.iterdir())=={"identity-db-ca.pem","identity-db-password","issuer-ca.pem","issuer-tls-cert.pem","issuer-tls-key.pem","projection.txt"})
    need(_read_fixed_group_file(issuer_dir/"issuer-ca.pem",0,65536)==ca and _read_fixed_group_file(issuer_dir/"issuer-tls-cert.pem",0,65536)==cert and
        _read_fixed_group_file(issuer_dir/"issuer-tls-key.pem",0,65536)==key and _read_fixed_group_file(issuer_dir/"projection.txt",0,16384)==projection and
        _read_fixed_group_file(issuer_dir/"identity-db-ca.pem",0,65536)==protected_read(work/"pki/db/ca.pem") and
        _read_fixed_group_file(issuer_dir/"identity-db-password",0,120)==_read_fixed_group_file(work/"identity-db/identity-role-password",70,120))
    del key,rkey
    db_id,volume=_verify_child_db_issuer_config(v,root,token,item,approval,projection)
    before=protected_read(keys_path,16384)
    _tls_leaf(a["issuer_ui_ip"],urlsplit(ISSUER).hostname,ca,cert)
    document=issuer_doc(v,root,"/.well-known/openid-configuration")
    need((document["issuer"],document["authorization_endpoint"],document["token_endpoint"],document["jwks_uri"])==
        (ISSUER,ISSUER+"/protocol/openid-connect/auth",ISSUER+"/protocol/openid-connect/token",ISSUER+"/protocol/openid-connect/certs"))
    pub,spki=exact_approved_jwks(approval,before,issuer_doc(v,root,"/protocol/openid-connect/certs"),key_policy_sha)
    _tls_leaf(a["issuer_ui_ip"],urlsplit(ISSUER).hostname,ca,cert)
    exact_network(v["db_network"],v["db_network_id"],token,v["db_cidr"],{v["db_name"]:v["db_ip"],issuer_name:v["issuer_db_ip"]})
    exact_network(v["ui_network"],v["ui_network_id"],token,v["ui_cidr"],expected)
    again=owned("container",issuer_name,token);no_ports(again)
    need(_verify_child_db_issuer_config(v,root,token,again,approval,projection)==(db_id,volume))
    need(protected_read(keys_path,16384)==before)
    need(protected_read(approval_path,16384)==raw)
    need(_read_child_issuer_policy(policy_path,pin)==(v,root))
    need((again["Id"],again["Image"],again["State"]["Running"])==(item["Id"],item["Image"],True))
    need(_same_mount_records(item["Mounts"],again["Mounts"]))
    need(db_observation(v)==a["identity_db_cluster"])
    need(int(time.time())<a["expires_at"])
    work_current()
    return NativeIssuerObservation(approval,pin,key_policy_sha,pub,spki,item["Id"],item["Image"],v["ui_network_id"],
        a["ui_cidr"],a["issuer_ui_ip"],reviewer_ip,digest(rca),digest(rcert),a["expires_at"],db_id,v["db_network_id"],v["db_cidr"],v["db_ip"],v["issuer_db_ip"],volume)

def _observe_issuer_public(*,token,work_dev,work_ino,policy_sha,approval_sha,key_policy_sha,reviewer_ui_ca_sha,reviewer_ui_cert_sha,live_reviewer):
    """Private common actual read-only observer; no Supervisor/native object.

    Locator values are nonauthorizing comparison commitments; independent
    caller must first resolve the original current business state and public
    locator from its fixed protected path. No arbitrary paths/secret inputs.
    """
    gate();need(os.geteuid()==0 and type(live_reviewer) is bool and type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
    prefix="smarton-product-native-"+token;work=Path("/tmp")/prefix
    def work_current():
        a=work.lstat();need(work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,work_dev,work_ino))
    work_current();policy_path=work/"operator-policy.json";pin=policy_sha;v,root=read_policy(policy_path,pin)
    need(root==work and v["token"]==token)
    approval_path=work/"approved-precursor.json";keys_path=work/"approved-public-keys.json"
    raw=protected_read(approval_path,16384);approval=parse_approval(raw,expected_sha=approval_sha,now=int(time.time()));a=approval.record()
    need(db_observation(v)==a["identity_db_cluster"])
    need(all(a[k]==v[k] for k in ("tenant","actors","customer_external_sub","reviewer_external_sub","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip","expires_at")))
    reviewer_ip=fixed_native_slots(a["db_cidr"],a["ui_cidr"])["reviewer_ip"];need(reviewer_slot(approval,reviewer_ip)==reviewer_ip)
    # Actual rooted fresh realm commitment, exact same approved issuer material.
    realm=protected_read(work/"realm.json");r=json.loads(realm,object_pairs_hook=_pairs);users=r["users"]
    need(digest(realm)==a["realm_sha"] and canonical(r)==realm and type(users) is list and len(users)==2 and {u["id"] for u in users}=={a["customer_external_sub"],a["reviewer_external_sub"]})
    need(all(type(u["username"]) is str and re.fullmatch(r"product-test-"+("reviewer" if u["id"]==a["reviewer_external_sub"] else "customer")+r"-[a-f0-9]{12}",u["username"]) for u in users))
    need(_read_fixed_group_file(work/"active-realm.json",0,65536)==realm)
    issuer_name=prefix+"-issuer";item=owned("container",issuer_name,token);no_ports(item)
    need(item["State"]["Running"] is True and item["Image"]==v["issuer_image_id"] and
        set(item["NetworkSettings"]["Networks"])=={v["db_network"],v["ui_network"]})
    mounts=item["Mounts"];need(len(mounts)==2 and all(not x["RW"] and x["Type"]=="bind" for x in mounts) and
        {x["Destination"]:x["Source"] for x in mounts}=={"/run/smarton-product-test-idp":str(work/"issuer"),"/opt/keycloak/data/import/smarton-product-review-test-realm.json":str(work/"active-realm.json")})
    exact_network(v["db_network"],v["db_network_id"],token,v["db_cidr"],{v["db_name"]:v["db_ip"],issuer_name:v["issuer_db_ip"]})
    expected={issuer_name:v["issuer_ui_ip"]}
    if live_reviewer:expected[prefix+"-reviewer"]=reviewer_ip
    exact_network(v["ui_network"],v["ui_network_id"],token,v["ui_cidr"],expected)
    ca=protected_read(work/"pki/issuer/ca.pem");cert=protected_read(work/"pki/issuer/server.pem");key=protected_read(work/"pki/issuer/server.key")
    rca=protected_read(work/"pki/reviewer/ca.pem");rcert=protected_read(work/"pki/reviewer/server.pem");rkey=protected_read(work/"pki/reviewer/server.key")
    need(digest(ca)==a["issuer_ca_sha"] and digest(cert)==a["issuer_cert_sha"] and digest(rca)!=digest(ca) and digest(rcert)!=digest(cert)
        and digest(rca)==reviewer_ui_ca_sha and digest(rcert)==reviewer_ui_cert_sha)
    now=int(time.time())
    tls_material(ca,cert,key,urlsplit(ISSUER).hostname,now,a["expires_at"])
    tls_material(rca,rcert,rkey,urlsplit(REVIEW_ORIGIN).hostname,now,a["expires_at"])
    from internal.runtime.current115_product_test_native_identity import issuer_projection
    projection=issuer_projection(approval,realm)
    issuer_dir=work/"issuer";d=issuer_dir.lstat();need(issuer_dir.resolve()==issuer_dir and stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,0,0o750))
    need(set(x.name for x in issuer_dir.iterdir())=={"identity-db-ca.pem","identity-db-password","issuer-ca.pem","issuer-tls-cert.pem","issuer-tls-key.pem","projection.txt"})
    need(_read_fixed_group_file(issuer_dir/"issuer-ca.pem",0,65536)==ca and _read_fixed_group_file(issuer_dir/"issuer-tls-cert.pem",0,65536)==cert and
        _read_fixed_group_file(issuer_dir/"issuer-tls-key.pem",0,65536)==key and _read_fixed_group_file(issuer_dir/"projection.txt",0,16384)==projection and
        _read_fixed_group_file(issuer_dir/"identity-db-ca.pem",0,65536)==protected_read(work/"pki/db/ca.pem") and
        _read_fixed_group_file(issuer_dir/"identity-db-password",0,120)==_read_fixed_group_file(work/"identity-db/identity-role-password",70,120))
    del key,rkey
    db_id,volume=_verify_db_issuer_config(v,root,token,item,approval,projection)
    before=protected_read(keys_path,16384)
    _tls_leaf(a["issuer_ui_ip"],urlsplit(ISSUER).hostname,ca,cert)
    document=issuer_doc(v,root,"/.well-known/openid-configuration")
    need((document["issuer"],document["authorization_endpoint"],document["token_endpoint"],document["jwks_uri"])==
        (ISSUER,ISSUER+"/protocol/openid-connect/auth",ISSUER+"/protocol/openid-connect/token",ISSUER+"/protocol/openid-connect/certs"))
    pub,spki=exact_approved_jwks(approval,before,issuer_doc(v,root,"/protocol/openid-connect/certs"),key_policy_sha)
    _tls_leaf(a["issuer_ui_ip"],urlsplit(ISSUER).hostname,ca,cert)
    exact_network(v["db_network"],v["db_network_id"],token,v["db_cidr"],{v["db_name"]:v["db_ip"],issuer_name:v["issuer_db_ip"]})
    exact_network(v["ui_network"],v["ui_network_id"],token,v["ui_cidr"],expected)
    again=owned("container",issuer_name,token);no_ports(again)
    need(_verify_db_issuer_config(v,root,token,again,approval,projection)==(db_id,volume))
    need(protected_read(keys_path,16384)==before)
    need(protected_read(approval_path,16384)==raw)
    need(read_policy(policy_path,pin)==(v,root))
    need((again["Id"],again["Image"],again["State"]["Running"])==(item["Id"],item["Image"],True))
    need(_same_mount_records(item["Mounts"],again["Mounts"]))
    need(db_observation(v)==a["identity_db_cluster"])
    need(int(time.time())<a["expires_at"])
    work_current()
    return NativeIssuerObservation(approval,pin,key_policy_sha,pub,spki,item["Id"],item["Image"],v["ui_network_id"],
        a["ui_cidr"],a["issuer_ui_ip"],reviewer_ip,digest(rca),digest(rcert),a["expires_at"],db_id,v["db_network_id"],v["db_cidr"],v["db_ip"],v["issuer_db_ip"],volume)

def _observe_issuer(native,*,live_reviewer):
    """Existing in-process source path; common actual public core plus checks."""
    _parent_gate();need(os.geteuid()==0 and type(live_reviewer) is bool)
    from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages
    from tests.deploy.current115_product_test_native_scratch_supervisor import Supervisor
    need(type(native) is dict and type(native["prepared"]) is PreparedImages and type(native["prepared"].resource) is Supervisor)
    prepared=native["prepared"];s=prepared.resource;work=s.work
    need(work==Path("/tmp")/("smarton-product-native-"+s.token) and work.resolve()==work)
    a=work.lstat();v,root=read_policy(work/"operator-policy.json",native["operator_policy_sha"])
    need(root==work and v["token"]==s.token and v["issuer_image"]==prepared.issuer_image and v["issuer_image_id"]==prepared.issuer_image_id
        and v["app_image"]==prepared.reviewer_image and v["app_image_id"]==prepared.reviewer_image_id and v["expires_at"]==native["until"])
    need(native["approval_path"]==work/"approved-precursor.json" and native["keys_path"]==work/"approved-public-keys.json"
        and type(native["approval"]) is NativePrecursorApproval)
    need((native["issuer_ca"],native["issuer_cert"],native["reviewer_ca"],native["reviewer_cert"],native["reviewer_key"])==
        (work/"pki/issuer/ca.pem",work/"pki/issuer/server.pem",work/"pki/reviewer/ca.pem",work/"pki/reviewer/server.pem",work/"pki/reviewer/server.key"))
    rca=protected_read(native["reviewer_ca"]);rcert=protected_read(native["reviewer_cert"])
    observed=_observe_issuer_public(token=s.token,work_dev=a.st_dev,work_ino=a.st_ino,policy_sha=native["operator_policy_sha"],
        approval_sha=native["approval"].digest,key_policy_sha=native["key_sha"],reviewer_ui_ca_sha=digest(rca),reviewer_ui_cert_sha=digest(rcert),live_reviewer=live_reviewer)
    need(observed.approval==native["approval"] and observed.issuer_image_id==prepared.issuer_image_id and observed.reviewer_ip==native["reviewer_ip"] and
        observed.issuer_ip==native["issuer_ip"] and observed.ui_cidr==native["ui_cidr"] and observed.ui_network_id==native["ui_network_id"] and
        native["ui_network"]==v["ui_network"] and observed.expires_at==native["until"])
    realm=protected_read(work/"realm.json");need(digest(realm)==observed.approval.record()["realm_sha"])
    reviewer=native["reviewer"];need(type(reviewer) is SyntheticUser and reviewer.external_sub==observed.approval.record()["reviewer_external_sub"] and
        any((u["id"],u["username"])==(reviewer.external_sub,reviewer.username) for u in json.loads(realm,object_pairs_hook=_pairs)["users"]))
    need(check_cert(protected_read(native["issuer_ca"]),protected_read(native["issuer_cert"]),[urlsplit(ISSUER).hostname])==native["issuer_pin"] and
        check_cert(rca,rcert,[urlsplit(REVIEW_ORIGIN).hostname])==native["reviewer_pin"] and read_policy(work/"operator-policy.json",native["operator_policy_sha"])==(v,root))
    return observed

def observe_preliminary_issuer(native):
    """Issuer-only actual topology; independent retired runtime observer separate."""
    _parent_gate();return _observe_issuer(native,live_reviewer=False)

def observe_stopped_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha):
    """Actual separately signed preliminary instruction, stopped app only."""
    _parent_gate()
    issuer=_observe_issuer(native,live_reviewer=False);di,si=_dirs(native,dir,state);need(not any(state.iterdir()))
    item=_owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,running=False)
    material=_material(dir,STOPPED_MATERIAL);_compare_native_material(native,issuer,material)
    pub=material["identity-public.key"];raw=material["identity-instruction.json"];sig=material["identity-instruction.sig"]
    need(len(pub)==32 and digest(pub)==identity_public_sha and digest(raw)==identity_instruction_sha and len(sig)==64)
    Ed25519PublicKey.from_public_bytes(pub).verify(sig,INSTRUCTION_DOMAIN+raw)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs);need(type(v) is dict and set(v)==INSTRUCTION_FIELDS and canonical(v)==raw)
    a=issuer.approval.record()
    need((v["purpose"],v["action"],v["public_sha"],v["tenant"],v["actor_map"],v["reviewer_actor"],v["external_sub"],
        v["fresh_identity_approval_sha"],v["fresh_native_key_policy_sha"])==(INSTRUCTION_PURPOSE,INSTRUCTION_ACTION,identity_public_sha,
        a["tenant"],a["actors"],a["actors"]["metadata_reviewer_actor"],a["reviewer_external_sub"],issuer.approval.digest,issuer.native_key_policy_sha))
    need(v["fixture_only"] is True and v["identity_only"] is True and all(v[k] is False for k in ("reviewer_consent","product_owner_authenticated",
        "request_resubmission","execution_authorized","start_authorized","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
        and type(v["generation"]) is int and v["generation"]==0 and type(v["expires_at"]) is int and type(v["original_deadline_us"]) is int
        and int(time.time())<v["expires_at"]<=issuer.expires_at and v["expires_at"]*1000000<=v["original_deadline_us"]
        and type(v["independent_authorizer_actor"]) is str and bool(v["independent_authorizer_actor"]) and v["independent_authorizer_actor"] not in set(a["actors"].values())|{a["tenant"]})
    need(_dirs(native,dir,state)==(di,si) and not any(state.iterdir()) and
        _owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,running=False)["Id"]==item["Id"])
    # Custody still independently verifies exact phase1/current retirement,
    # instruction one-shot and root-key provenance; not proved by this check.
    return StoppedReviewerObservation(issuer,item["Id"],item["Image"],issuer.ui_network_id,issuer.reviewer_ip,
        issuer.reviewer_ui_ca_sha,issuer.reviewer_ui_cert_sha,identity_public_sha,identity_instruction_sha,di,si)

def observe_live_reviewer_transport(native,dir,state,identity_public_sha,identity_instruction_sha,expected_app_id):
    """Actual transport/issuer/app metadata only, not browser or MFA proof."""
    _parent_gate()
    issuer=_observe_issuer(native,live_reviewer=True);di,si=_dirs(native,dir,state)
    item=_owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,running=True);need(item["Id"]==expected_app_id)
    material=_material(dir,MOUNTS);_compare_native_material(native,issuer,material)
    scope=verify_child_metadata(material,expected_identity_public_sha=identity_public_sha,expected_identity_instruction_sha=identity_instruction_sha,now=int(time.time()))
    r=json.loads(scope.scope);need(scope.execution_authorized is False and
        (r["reviewer_app_id"],r["reviewer_image_id"],r["ui_network_id"],r["reviewer_ip"],r["reviewer_ui_ca_sha"],r["reviewer_ui_cert_sha"])==
        (item["Id"],item["Image"],issuer.ui_network_id,issuer.reviewer_ip,issuer.reviewer_ui_ca_sha,issuer.reviewer_ui_cert_sha))
    _tls_leaf(issuer.reviewer_ip,urlsplit(REVIEW_ORIGIN).hostname,material["ui-ca.pem"],material["ui-cert.pem"])
    need(_dirs(native,dir,state)==(di,si) and _owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,running=True)["Id"]==item["Id"])
    # No resume, login, nonce, actual actor or consent evidence returned.
    return LiveReviewerTransportObservation(issuer,item["Id"],item["Image"],scope.scope_sha,identity_public_sha,identity_instruction_sha,di,si)

def _read_relative(work_fd,work_path,name,limit=8192):
    """Fixed original root-owned directory FD, never arbitrary locator path."""
    gate()
    need(type(work_path) is Path or isinstance(work_path,Path))
    need(work_path.is_absolute() and work_path.resolve()==work_path and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work_path.name) is not None)
    a=work_path.lstat();b=os.fstat(work_fd)
    ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and ident(a)==ident(b))
    need(name in (LOCATOR_NAME,ops.OWNER_RECORD))
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=work_fd)
    try:
        f=os.fstat(fd);need(stat.S_ISREG(f.st_mode) and (f.st_uid,f.st_gid,stat.S_IMODE(f.st_mode),f.st_nlink)==(0,0,0o400,1) and 0<f.st_size<=limit)
        raw=os.pread(fd,limit+1,0);g=os.fstat(fd);need(len(raw)==f.st_size and ident(f)==ident(g))
        need((a.st_dev,a.st_ino)==(work_path.lstat().st_dev,work_path.lstat().st_ino)==(os.fstat(work_fd).st_dev,os.fstat(work_fd).st_ino))
        return raw
    finally:os.close(fd)

def _child_current(work_fd,retired):
    _child_gate((3,4),work_fd)
    from tests.deploy.current115_product_test_phase2_child_runtime_locator import ChildRetirementObservation
    from tests.deploy.current115_product_test_phase2_preliminary_child_observers import verify_preliminary_child_current_again
    need(type(retired) is ChildRetirementObservation and retired.execution_authorized is False)
    current=verify_preliminary_child_current_again(work_fd,retired)
    need(type(current) is ChildRetirementObservation and current.execution_authorized is False and
        (current.binding_sha,current.scratch_sha,current.retirement_sha,current.phase1,current.work.path)==
        (retired.binding_sha,retired.scratch_sha,retired.retirement_sha,retired.phase1,retired.work.path))
    return current

def _read_locator(work_fd,current):
    gate()
    raw=_read_relative(work_fd,current.work.path,LOCATOR_NAME)
    return parse_metadata(raw,binding_sha=current.binding_sha,scratch_sha=current.scratch_sha,phase1_commitment=current.phase1.commitment,
        retirement_sha=current.retirement_sha,original_deadline_us=current.phase1.deadline_us,now=int(time.time()))

def publish_native_public_locator(*,s,binding,scratch,runtime,context,prepared,native):
    """One actual dual issuer read, then exact fixed public locator publication.

    Returned observation is comparison only, not authority. Separate parent
    provenance and child independent actual observations remain mandatory.
    """
    _parent_gate()
    first=observe_dual_issuer_only(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native)
    need(type(first) is DualTopologyObservation and first.stage==ISSUER_ONLY and first.execution_authorized is False)
    phase=first.original;observed=first.native
    need(type(observed) is obs.NativeIssuerObservation and observed.execution_authorized is False)
    n=native["prepared"].resource;work=Path("/tmp")/("smarton-product-native-"+n.token);a=work.lstat()
    need(n.work==work and work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    meta=dict(purpose=PURPOSE,binding_sha=binding.digest,scratch_sha=binding.record()["scratch_identity_commitment_sha"],phase1_commitment=phase.commitment,
        retirement_sha=context.phase1.retirement_sha,original_deadline_us=phase.deadline_us,native_token=n.token,native_work_dev=a.st_dev,native_work_ino=a.st_ino,
        operator_policy_sha=observed.operator_policy_sha,approval_sha=observed.approval.digest,native_key_policy_sha=observed.native_key_policy_sha,
        reviewer_ui_ca_sha=observed.reviewer_ui_ca_sha,reviewer_ui_cert_sha=observed.reviewer_ui_cert_sha,execution_authorized=False)
    raw=canonical(meta);parse_metadata(raw,binding_sha=binding.digest,scratch_sha=meta["scratch_sha"],phase1_commitment=phase.commitment,
        retirement_sha=meta["retirement_sha"],original_deadline_us=phase.deadline_us,now=int(time.time()))
    need(verify_retired_identity_only_current(s,binding,scratch,runtime,context)==phase)
    write(s.work/LOCATOR_NAME,raw) # fixed O_EXCL root0400 public evidence only
    need(protected_read(s.work/LOCATOR_NAME,8192)==raw)
    return first

def _native_work(locator):
    gate();need(type(locator) is LocatorMetadata and locator.execution_authorized is False)
    v=locator.record();work=Path("/tmp")/("smarton-product-native-"+v["native_token"]);a=work.lstat()
    need(work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,v["native_work_dev"],v["native_work_ino"]))
    return work

def _actual_issuer(locator,*,live):
    gate();need(live is False);v=locator.record();work=_native_work(locator)
    result=_observe_issuer_public(token=v["native_token"],work_dev=v["native_work_dev"],work_ino=v["native_work_ino"],policy_sha=v["operator_policy_sha"],
        approval_sha=v["approval_sha"],key_policy_sha=v["native_key_policy_sha"],reviewer_ui_ca_sha=v["reviewer_ui_ca_sha"],reviewer_ui_cert_sha=v["reviewer_ui_cert_sha"],live_reviewer=live)
    need(type(result) is obs.NativeIssuerObservation and result.execution_authorized is False and result.expires_at*1000000<=v["original_deadline_us"] and _native_work(locator)==work)
    return result

@dataclass(frozen=True,slots=True,repr=False)
class IndependentIssuerCurrentObservation:
    current:"ChildRetirementObservation"
    issuer:NativeIssuerObservation
    execution_authorized:bool=False

def observe_independent_issuer(work_fd,retired):
    """Fixed child issuer-only snapshot batching; no cached transition."""
    _child_gate((3,4),work_fd);first=_child_current(work_fd,retired);loc=_read_locator(work_fd,first)
    v=loc.record();work=_native_work(loc)
    issuer=_observe_independent_issuer_public(token=v["native_token"],work_dev=v["native_work_dev"],work_ino=v["native_work_ino"],
        policy_sha=v["operator_policy_sha"],approval_sha=v["approval_sha"],key_policy_sha=v["native_key_policy_sha"],
        reviewer_ui_ca_sha=v["reviewer_ui_ca_sha"],reviewer_ui_cert_sha=v["reviewer_ui_cert_sha"],work_fd=work_fd)
    need(type(issuer) is NativeIssuerObservation and issuer.execution_authorized is False and issuer.expires_at*1000000<=v["original_deadline_us"] and _native_work(loc)==work)
    after=_child_current(work_fd,retired);need(first==after==retired and _read_locator(work_fd,after)==loc)
    _child_gate((3,4),work_fd)
    return IndependentIssuerCurrentObservation(after,issuer)

def _public_custody(work_fd,current,locator,issuer,*,sealed):
    """Public fixed custody files only; no signing-private file read.

    Independent custody operations still must prove actual issuance lineage,
    one-shot and process exclusion; this is local observed equality.
    """
    gate();need(sealed is False)
    raw=_read_relative(work_fd,current.work.path,ops.OWNER_RECORD)
    v=json.loads(raw,object_pairs_hook=_pairs);need(type(v) is dict and set(v)==ops.OWNER_FIELDS and canonical(v)==raw and v["purpose"]==ops.OWNER_PURPOSE)
    w=os.fstat(work_fd);need((v["binding_sha"],v["scratch_sha"],v["work_dev"],v["work_ino"])==(current.binding_sha,current.scratch_sha,w.st_dev,w.st_ino))
    p=custody.CUSTODY;directory=p.lstat();need(p.resolve()==p and stat.S_ISDIR(directory.st_mode) and (directory.st_uid,directory.st_gid,stat.S_IMODE(directory.st_mode),directory.st_dev,directory.st_ino)==(0,0,0o700,v["custody_dev"],v["custody_ino"]))
    expected=custody.SCOPE_SEALED if sealed else custody.INSTRUCTION_ISSUED
    need(frozenset(os.listdir(p))==expected)
    if sealed:need(not os.path.lexists(p/ops.PRIVATE))
    names=("identity-public.key","identity-instruction.json","identity-instruction.sig")+ (("scope.json","scope.sig") if sealed else ())
    out={name:protected_read(p/name,32 if name=="identity-public.key" else 64 if name.endswith(".sig") else 8192) for name in names}
    pub=out["identity-public.key"];raw=out["identity-instruction.json"];sig=out["identity-instruction.sig"];need(len(pub)==32 and len(sig)==64)
    public_key=Ed25519PublicKey.from_public_bytes(pub);public_key.verify(sig,child.INSTRUCTION_DOMAIN+raw)
    instruction=child._record(raw,child.INSTRUCTION_FIELDS);loc=locator.record();a=issuer.approval.record()
    need((instruction["purpose"],instruction["action"],instruction["public_sha"],instruction["binding_sha"],instruction["scratch_sha"],
        instruction["phase1_commitment"],instruction["retirement_sha"],instruction["original_deadline_us"],instruction["a01_job"],instruction["generation"],
        instruction["tenant"],instruction["actor_map"],instruction["reviewer_actor"],instruction["external_sub"],instruction["fresh_identity_approval_sha"],
        instruction["fresh_native_key_policy_sha"])==(child.INSTRUCTION_PURPOSE,child.INSTRUCTION_ACTION,digest(pub),current.binding_sha,current.scratch_sha,
        current.phase1.commitment,current.retirement_sha,current.phase1.deadline_us,current.phase1.a01_job,0,a["tenant"],a["actors"],a["actors"]["metadata_reviewer_actor"],
        a["reviewer_external_sub"],issuer.approval.digest,issuer.native_key_policy_sha))
    policy=dict(purpose=child.IDENTITY_PURPOSE,binding_sha=current.binding_sha,phase1_commitment=current.phase1.commitment,original_deadline_us=current.phase1.deadline_us,
        a01_job=current.phase1.a01_job,generation=0,approval_sha=issuer.approval.digest,issuer=ISSUER,audience=AUDIENCE,tenant=a["tenant"],reviewer_actor=a["actors"]["metadata_reviewer_actor"],
        external_sub=a["reviewer_external_sub"],public=dict(issuer.public_spki),expires_at=issuer.expires_at,identity_only=True,consent=False)
    need((instruction["issuer"],instruction["audience"])==(ISSUER,AUDIENCE))
    need(digest(canonical(policy))==instruction["fresh_reviewer_policy_sha"] and custody.scope_reference_sha(instruction)==v["scope_commitment_sha"])
    need(instruction["fixture_only"] is True and instruction["identity_only"] is True and type(instruction["generation"]) is int and
        all(instruction[k] is False for k in ("reviewer_consent","product_owner_authenticated","request_resubmission","start_authorized","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized","execution_authorized"))
        and type(instruction["expires_at"]) is int and int(time.time())<instruction["expires_at"]<=issuer.expires_at and
        instruction["expires_at"]*1000000<=current.phase1.deadline_us and instruction["independent_authorizer_actor"]==custody.OPERATOR)
    if sealed:
        need(len(out["scope.sig"])==64);public_key.verify(out["scope.sig"],child.DOMAIN+out["scope.json"])
    b=p.lstat();need(p.resolve()==p and stat.S_ISDIR(b.st_mode) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode),b.st_dev,b.st_ino)==(0,0,0o700,directory.st_dev,directory.st_ino) and frozenset(os.listdir(p))==expected and _read_relative(work_fd,current.work.path,ops.OWNER_RECORD)==canonical(v))
    return out

def _material_equality(work,issuer,material):
    """Local, fresh synthetic exact comparisons. No secret returned/exported."""
    gate()
    realm=protected_read(work/"realm.json");need(digest(realm)==issuer.approval.record()["realm_sha"])
    r=json.loads(realm,object_pairs_hook=_pairs);need(canonical(r)==realm)
    clients=[q for q in r["clients"] if q["clientId"]==AUDIENCE]
    need(len(clients)==1 and type(clients[0]["secret"]) is str)
    expected={"identity-approval.json":issuer.approval.raw,"keys.json":canonical(dict(issuer.public_keys)),
        "issuer-ca.pem":protected_read(work/"pki/issuer/ca.pem"),"issuer-cert.pem":protected_read(work/"pki/issuer/server.pem"),
        "reviewer-client-secret":clients[0]["secret"].encode("ascii"),"ui-ca.pem":protected_read(work/"pki/reviewer/ca.pem"),
        "ui-cert.pem":protected_read(work/"pki/reviewer/server.pem"),"ui-key.pem":protected_read(work/"pki/reviewer/server.key")}
    need(set(expected)==obs.BASE_MATERIAL and all(material[k]==v for k,v in expected.items()))
    del expected,clients,r,realm

def _app_dirs(work):
    gate();dir=work/"phase2-reviewer";state=work/"phase2-reviewer-state";a=dir.lstat();b=state.lstat()
    need(dir.resolve()==dir and state.resolve()==state and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,65534,0o750)
        and stat.S_ISDIR(b.st_mode) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode))==(65534,65534,0o700))
    return dir,state,(a.st_dev,a.st_ino),(b.st_dev,b.st_ino)

def _observe_reviewer(work_fd,retired,*,live):
    gate();need(live is False)
    first=_child_current(work_fd,retired);locator=_read_locator(work_fd,first);v=locator.record();work=_native_work(locator)
    issuer=_actual_issuer(locator,live=live);public=_public_custody(work_fd,first,locator,issuer,sealed=live)
    public_sha=digest(public["identity-public.key"]);instruction_sha=digest(public["identity-instruction.json"])
    policy,root=read_policy(work/"operator-policy.json",v["operator_policy_sha"]);need(root==work)
    dir,state,di,si=_app_dirs(work)
    item=_owned_reviewer_public(token=v["native_token"],policy=policy,dir=dir,state=state,identity_public_sha=public_sha,identity_instruction_sha=instruction_sha,running=live)
    material=obs._material(dir,child.MOUNTS if live else obs.STOPPED_MATERIAL);_material_equality(work,issuer,material)
    need(all(material[k]==x for k,x in public.items()))
    if live:
        scope=child.verify_child_metadata(material,expected_identity_public_sha=public_sha,expected_identity_instruction_sha=instruction_sha,now=int(time.time()))
        rec=json.loads(scope.scope)
        need(scope.execution_authorized is False and (rec["reviewer_app_id"],rec["reviewer_image_id"],rec["ui_network_id"],rec["reviewer_ip"],rec["reviewer_ui_ca_sha"],rec["reviewer_ui_cert_sha"])==
            (item["Id"],item["Image"],issuer.ui_network_id,issuer.reviewer_ip,issuer.reviewer_ui_ca_sha,issuer.reviewer_ui_cert_sha))
        obs._tls_leaf(issuer.reviewer_ip,urlsplit(REVIEW_ORIGIN).hostname,material["ui-ca.pem"],material["ui-cert.pem"])
    else:
        need(not any(state.iterdir()))
    del material
    after=_child_current(work_fd,retired);need(_read_locator(work_fd,after)==locator and _actual_issuer(locator,live=live)==issuer)
    need(_public_custody(work_fd,after,locator,issuer,sealed=live)==public and _app_dirs(work)==(dir,state,di,si)
        and read_policy(work/"operator-policy.json",v["operator_policy_sha"])==(policy,root)
        and _owned_reviewer_public(token=v["native_token"],policy=policy,dir=dir,state=state,identity_public_sha=public_sha,identity_instruction_sha=instruction_sha,running=live)["Id"]==item["Id"])
    if live:return obs.LiveReviewerTransportObservation(issuer,item["Id"],item["Image"],scope.scope_sha,public_sha,instruction_sha,di,si)
    need(not any(state.iterdir()))
    return obs.StoppedReviewerObservation(issuer,item["Id"],item["Image"],issuer.ui_network_id,issuer.reviewer_ip,
        issuer.reviewer_ui_ca_sha,issuer.reviewer_ui_cert_sha,public_sha,instruction_sha,di,si)

def observe_independent_stopped_reviewer(work_fd,retired):
    _child_gate((4,),work_fd);result=_observe_reviewer(work_fd,retired,live=False)
    _child_gate((4,),work_fd);return result

def observe_independent_live_reviewer_transport(work_fd,retired):
    """No live child read after the preliminary signer must have retired."""
    need(False)

def _finish(s,binding,scratch,runtime,context,prepared,native,stage,first,initial_inventory,observation):
    need(type(first) is PhaseOne and first.execution_authorized is False)
    inventory=_prepared_inventory(prepared,native,stage);need(inventory==initial_inventory)
    _exact_native_topology(scratch,context,prepared,native,stage,observation,inventory)
    after=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    need(after==first and after.execution_authorized is False and _prepared_inventory(prepared,native,stage)==inventory)
    _exact_native_topology(scratch,context,prepared,native,stage,observation,inventory)
    return DualTopologyObservation(stage,after,observation,prepared.resource.token,inventory)

def observe_dual_issuer_only(*,s,binding,scratch,runtime,context,prepared,native):
    _parent_gate();first=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    inventory=_prepared_inventory(prepared,native,ISSUER_ONLY)
    observation=observe_preliminary_issuer(native)
    return _finish(s,binding,scratch,runtime,context,prepared,native,ISSUER_ONLY,first,inventory,observation)

def observe_dual_stopped_reviewer(*,controller,s,binding,scratch,runtime,context,prepared,native,dir,state,identity_public_sha,identity_instruction_sha):
    _parent_gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_public_quiescent
    from tests.deploy.current115_product_test_post_start_a01_identity_custody_lock import hold_operation_lock,assert_current
    with hold_operation_lock(s,binding,scratch,runtime) as lease:
        assert_current(lease);need(verify_preliminary_public_quiescent(controller,s.work,sealed=False) is True)
        result=_dual_stopped_reviewer(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,dir=dir,state=state,identity_public_sha=identity_public_sha,identity_instruction_sha=identity_instruction_sha)
        need(verify_preliminary_public_quiescent(controller,s.work,sealed=False) is True);assert_current(lease)
        return result

def _dual_stopped_reviewer(*,s,binding,scratch,runtime,context,prepared,native,dir,state,identity_public_sha,identity_instruction_sha):
    _parent_gate();first=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    inventory=_prepared_inventory(prepared,native,STOPPED)
    observation=observe_stopped_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha)
    return _finish(s,binding,scratch,runtime,context,prepared,native,STOPPED,first,inventory,observation)

def observe_dual_live_transport(*,controller,s,binding,scratch,runtime,context,prepared,native,dir,state,identity_public_sha,identity_instruction_sha,expected_app_id):
    _parent_gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_signer_absent
    need(verify_preliminary_signer_absent(controller,s.work) is True)
    first=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    inventory=_prepared_inventory(prepared,native,LIVE)
    observation=observe_live_reviewer_transport(native,dir,state,identity_public_sha,identity_instruction_sha,expected_app_id)
    result=_finish(s,binding,scratch,runtime,context,prepared,native,LIVE,first,inventory,observation)
    need(verify_preliminary_signer_absent(controller,s.work) is True)
    return result

def observe_after_identity_cleanup(*,controller,s,binding,scratch,runtime,context,prepared,last):
    """Actual absence after independent cleanup; no assertion of MFA/issuance."""
    _parent_gate()
    from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages,Supervisor
    from tests.deploy.current115_product_test_post_start_a01_identity_custody import CUSTODY
    from tests.deploy.current115_product_test_phase1_retired_revalidation import _container_ids
    need(type(prepared) is PreparedImages and type(prepared.resource) is Supervisor and type(last) is DualTopologyObservation and last.execution_authorized is False and last.stage==LIVE and last.original==context.phase1.phase1)
    n=prepared.resource
    need(n.token==last.identity_token and set((k,p) for k,p,_ in last.resources)==_expected_resources(n.token,LIVE))
    need(n.work==Path("/tmp")/n.prefix and n.browser_dir==Path("/tmp")/(n.prefix+"-browser") and not n.reserved and not n.work_created and not os.path.lexists(n.work) and not os.path.lexists(n.browser_dir))
    need(not os.path.lexists(CUSTODY) and not _label_inventory(n.token) and all(inspect_resource(k,p) is None for k,p,_ in last.resources))
    need(not (_container_ids()&{v for k,p,v in last.resources if k=="container"}))
    after=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    need(after==last.original and after.execution_authorized is False)
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_child_absent,verify_preliminary_custody_absent
    need(controller.process.poll() is not None and verify_preliminary_child_absent(s.work) is True and verify_preliminary_custody_absent(s.work) is True)
    need(verify_retired_identity_only_current(s,binding,scratch,runtime,context)==after)
    return after

