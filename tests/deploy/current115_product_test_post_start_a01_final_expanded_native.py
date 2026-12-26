"""Dormant final-only expanded native transport reader.

Separate future source graph; archived preliminary/Strict39 blobs unchanged.
Actual protected final locator only; independent resident stage4 state,
not caller transport metadata. No provider/action/credential export.
"""
from pathlib import Path
from urllib.parse import urlsplit
from ipaddress import IPv4Network
import json,os,re,stat,time,subprocess
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,parse_approval,need,canonical,digest,ISSUER,AUDIENCE
from internal.runtime.current115_product_test_profile import CUSTOMER_ORIGIN,REVIEW_ORIGIN
from tests.deploy.current115_product_test_native_scratch import owned,no_ports,exact_network,protected_read,PG
from tests.deploy.current115_product_test_native_scratch_operator import read_policy,db_observation,issuer_doc
from tests.deploy.current115_product_test_post_start_a01_native_observer import (_pairs,_read_fixed_group_file,_tls_leaf,exact_approved_jwks,NativeIssuerObservation,LiveReviewerTransportObservation)
from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import ROOT as MATERIAL,STATE,MOUNTS,reviewer_slot,tls_material,verify_child_metadata,fixed_native_slots
from tests.deploy.current115_product_test_post_start_a01_native_effective_config import validate_effective_config,validate_endpoint,db_environment,issuer_environment
from tests.deploy import current115_product_test_post_start_a01_native_observer as obs
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as child
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody
from tests.deploy import current115_product_test_post_start_a01_identity_custody_operations as ops
from tests.deploy import current115_product_test_post_start_a01_final_history as resident
from tests.deploy import current115_product_test_phase2_dual_topology_observer as dual
from tests.deploy.current115_product_test_post_start_a01_native_locator import LocatorMetadata,FIELDS

LOCATOR_NAME="final-native-public-locator.json"
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FINAL_NATIVE_RESOURCE_LOCATOR_V1"

def gate():
    resident.require_final_history_origin((4,5,6))

def parse_metadata(raw,*,binding_sha,scratch_sha,phase1_commitment,retirement_sha,original_deadline_us,now):
    """Pure canonical linkage only; comparison inputs are not actual proof."""
    need(type(raw) is bytes and 0<len(raw)<=8192 and type(now) is int and type(original_deadline_us) is int and now*1000000<original_deadline_us)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs)
    need(type(v) is dict and set(v)==FIELDS and canonical(v)==raw and v["purpose"]==PURPOSE and v["execution_authorized"] is False)
    need((v["binding_sha"],v["scratch_sha"],v["phase1_commitment"],v["retirement_sha"],v["original_deadline_us"])==
        (binding_sha,scratch_sha,phase1_commitment,retirement_sha,original_deadline_us) and type(v["original_deadline_us"]) is int)
    need(all(type(v[k]) is str and re.fullmatch(r"[a-f0-9]{64}",v[k]) is not None for k in ("binding_sha","scratch_sha","phase1_commitment","retirement_sha",
        "operator_policy_sha","approval_sha","native_key_policy_sha","reviewer_ui_ca_sha","reviewer_ui_cert_sha")))
    need(type(v["native_token"]) is str and re.fullmatch(r"[a-f0-9]{12}",v["native_token"]) is not None and
        type(v["native_work_dev"]) is int and v["native_work_dev"]>=0 and type(v["native_work_ino"]) is int and v["native_work_ino"]>0 and v["reviewer_ui_ca_sha"]!=v["reviewer_ui_cert_sha"])
    return LocatorMetadata(raw,digest(raw))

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
        raw=os.pread(fd,limit+1,0);g=os.fstat(fd);need(len(raw)==f.st_size and ident(f)==ident(g)==ident(os.stat(name,dir_fd=work_fd,follow_symlinks=False)))
        need((a.st_dev,a.st_ino)==(work_path.lstat().st_dev,work_path.lstat().st_ino)==(os.fstat(work_fd).st_dev,os.fstat(work_fd).st_ino))
        return raw
    finally:os.close(fd)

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

def _observe_issuer_public(*,token,work_dev,work_ino,policy_sha,approval_sha,key_policy_sha,reviewer_ui_ca_sha,reviewer_ui_cert_sha):
    """Private common actual read-only observer; no Supervisor/native object.

    Locator values are nonauthorizing comparison commitments; independent
    caller must first resolve the original current business state and public
    locator from its fixed protected path. No arbitrary paths/secret inputs.
    """
    gate();customer=resident.native_customer_peer();live_reviewer=True
    need(os.geteuid()==0 and type(live_reviewer) is bool and type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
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
    if customer is not None:
        name,customer_id,customer_image=customer;need(name not in expected and v["app_ui_ip"] not in expected.values())
        from tests.deploy.current115_product_test_native_scratch import inspect_resource
        peer=inspect_resource("container",name);need(peer is not None and (peer["Id"],peer["Image"],peer["State"]["Running"])==(customer_id,customer_image,True));no_ports(peer)
        endpoint=peer["NetworkSettings"]["Networks"][v["ui_network"]];need((endpoint["NetworkID"],endpoint["IPAddress"])==(v["ui_network_id"],v["app_ui_ip"]))
        expected[name]=v["app_ui_ip"]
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
    need(protected_read(keys_path,16384)==before and protected_read(approval_path,16384)==raw and
        read_policy(policy_path,pin)==(v,root) and (again["Id"],again["Image"],again["State"]["Running"],again["Mounts"])==(item["Id"],item["Image"],True,item["Mounts"])
        and db_observation(v)==a["identity_db_cluster"] and int(time.time())<a["expires_at"])
    work_current()
    return NativeIssuerObservation(approval,pin,key_policy_sha,pub,spki,item["Id"],item["Image"],v["ui_network_id"],
        a["ui_cidr"],a["issuer_ui_ip"],reviewer_ip,digest(rca),digest(rcert),a["expires_at"],db_id,v["db_network_id"],v["db_cidr"],v["db_ip"],v["issuer_db_ip"],volume)

def _owned_reviewer_public(*,token,policy,dir,state,identity_public_sha,identity_instruction_sha):
    """Common private actual config observation; policy re-read by caller."""
    gate();customer=resident.native_customer_peer();running=True
    need(type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None and type(policy) is dict and policy["token"]==token)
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
    if customer is not None:
        name,_,_=customer;need(name not in expected and policy["app_ui_ip"] not in expected.values());expected[name]=policy["app_ui_ip"]
    exact_network(policy["ui_network"],policy["ui_network_id"],token,policy["ui_cidr"],expected)
    return item

def _public_custody(work_fd,current,locator,issuer):
    """Public fixed custody files only; no signing-private file read.

    Independent custody operations still must prove actual issuance lineage,
    one-shot and process exclusion; this is local observed equality.
    """
    gate();sealed=True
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
    gate()
    dir=work/"phase2-reviewer";state=work/"phase2-reviewer-state";a=dir.lstat();b=state.lstat()
    need(dir.resolve()==dir and state.resolve()==state and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,65534,0o750)
        and stat.S_ISDIR(b.st_mode) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode))==(65534,65534,0o700))
    return dir,state,(a.st_dev,a.st_ino),(b.st_dev,b.st_ino)

def _inventory(token):
    gate();expected=dual._expected_resources(token,dual.LIVE);need(dual._label_inventory(token)==expected)
    rows=[]
    for kind,name in sorted(expected):
        item=owned(kind,name,token);identity=item["Name"] if kind=="volume" else item["Id"]
        need(type(identity) is str and bool(identity));rows.append((kind,name,identity))
    need(dual._label_inventory(token)==expected)
    return tuple(rows)

def _compare_fresh_fingerprints(fresh_tls,fresh_jwt,old_tls,old_jwt,signed_rows):
    """Exact five signed native rows, plus final reviewer-only extras."""
    names=("db_ca_sha","issuer_ca_sha","issuer_cert_sha","ui_ca_sha","ui_cert_sha","reviewer_ui_ca_sha","reviewer_ui_cert_sha")
    need(type(fresh_tls) is tuple and tuple(x[0] for x in fresh_tls)==names)
    need(type(old_tls) is tuple and tuple(x[0] for x in old_tls)==names[:5])
    need(all(type(x) is tuple and len(x)==3 and all(type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None for v in x[1:]) for x in fresh_tls+old_tls))
    need(type(fresh_jwt) is type(old_jwt) is tuple and bool(fresh_jwt) and bool(old_jwt))
    need(all(type(x) is tuple and len(x)==2 and type(x[0]) is str and type(x[1]) is str and re.fullmatch(r"[a-f0-9]{64}",x[1]) is not None for x in fresh_jwt+old_jwt))
    need(type(signed_rows) is bytes and signed_rows==canonical([list(x) for x in fresh_tls[:5]]))
    old_set={x[2] for x in old_tls}|{x[1] for x in old_jwt};new_tls={x[2] for x in fresh_tls};new_jwt={x[1] for x in fresh_jwt}
    need(len(new_tls)==len(fresh_tls) and len(new_jwt)==len(fresh_jwt) and new_tls.isdisjoint(new_jwt) and (new_tls|new_jwt).isdisjoint(old_set))
    need({x[1] for x in fresh_tls}.isdisjoint({x[1] for x in old_tls}))
    return True

def _fresh_tls(root,issuer,old_tls,old_jwt,projection,origin):
    gate();a=issuer.approval.record()
    specs=(("db_ca_sha","db/ca.pem"),("issuer_ca_sha","issuer/ca.pem"),("issuer_cert_sha","issuer/server.pem"),
           ("ui_ca_sha","ui/ca.pem"),("ui_cert_sha","ui/server.pem"),("reviewer_ui_ca_sha","reviewer/ca.pem"),("reviewer_ui_cert_sha","reviewer/server.pem"))
    want=dict(a);want.update(reviewer_ui_ca_sha=issuer.reviewer_ui_ca_sha,reviewer_ui_cert_sha=issuer.reviewer_ui_cert_sha)
    public={k:protected_read(root/"pki"/name) for k,name in specs}
    fp=tuple((k,digest(public[k]),digest(x509.load_pem_x509_certificate(public[k]).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))) for k,_ in specs)
    need(all(rawsha==want[k] for k,rawsha,_ in fp) and len({x[1] for x in fp})==len(fp) and len({x[2] for x in fp})==len(fp))
    need(not ({x[1] for x in fp}&{x[1] for x in old_tls.fingerprints}) and not ({x[2] for x in fp}&{x[2] for x in old_tls.fingerprints}))
    app=origin.work.path/"fresh-customer-app"
    from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as host
    from tests.deploy.current115_product_test_post_start_a01_fresh_customer_listener import verify_material_manifest
    fd=host._protected_dir(app,0,65534,0o750)
    try:
        before=host._directory_identity(fd,app,0,65534,0o750)
        manifest=host._stable_material_file(fd,"app-material.json",16384,0,65534,0o440)
        record=verify_material_manifest(manifest,expected_sha=projection.app_material_sha)
        signed_rows=host._stable_material_file(fd,"fresh-tls-fingerprints.json",16384,0,65534,0o440)
        need(digest(signed_rows)==record["files"]["fresh-tls-fingerprints.json"] and _compare_fresh_fingerprints(fp,issuer.public_spki,old_tls.fingerprints,old_jwt,signed_rows) is True)
        for name,key in (("customer-ui-ca.pem","ui_ca_sha"),("customer-ui-cert.pem","ui_cert_sha")):
            raw=host._stable_material_file(fd,name,65536,0,65534,0o440)
            need(raw==public[key] and digest(raw)==record["files"][name])
        need(host._stable_material_file(fd,"app-material.json",16384,0,65534,0o440)==manifest and host._stable_material_file(fd,"fresh-tls-fingerprints.json",16384,0,65534,0o440)==signed_rows and host._directory_identity(fd,app,0,65534,0o750)==before)
    finally:os.close(fd)
    _tls_leaf(a["app_ui_ip"],urlsplit(CUSTOMER_ORIGIN).hostname,public["ui_ca_sha"],public["ui_cert_sha"])
    need(all(protected_read(root/"pki"/name)==public[k] for k,name in specs))
    return fp

def observe_expanded_final_native(work_fd):
    """Fixed final child independently reads actual expanded native resources."""
    gate()
    origin,retired,binding,scratch,old_identity,history,old_live,old_tls,projection,host_scope_sha,host_public_sha,intent=resident.retained_native_inputs(work_fd)
    raw=_read_relative(work_fd,origin.work.path,LOCATOR_NAME)
    lm=parse_metadata(raw,binding_sha=retired.binding_sha,scratch_sha=retired.scratch_sha,phase1_commitment=retired.phase1.commitment,retirement_sha=retired.retirement_sha,original_deadline_us=retired.phase1.deadline_us,now=int(time.time()))
    v=lm.record();token=v["native_token"];prefix="smarton-product-native-"+token;root=Path("/tmp")/prefix
    need(token!=history.native_locator[0] and root!=retired.pre.native_root and (v["approval_sha"],v["native_key_policy_sha"])==(projection.fresh_identity_sha,projection.native_policy_sha))
    before=_inventory(token)
    issuer=_observe_issuer_public(token=token,work_dev=v["native_work_dev"],work_ino=v["native_work_ino"],policy_sha=v["operator_policy_sha"],approval_sha=v["approval_sha"],key_policy_sha=v["native_key_policy_sha"],reviewer_ui_ca_sha=v["reviewer_ui_ca_sha"],reviewer_ui_cert_sha=v["reviewer_ui_cert_sha"])
    need(type(issuer) is NativeIssuerObservation and issuer.execution_authorized is False)
    old=history.native_public;b=binding.record();a=issuer.approval.record()
    need((old_live.approval_sha,old_live.dual_policy_sha,old_live.public_map_sha,old_live.public_spki,old_live.work_inode,old_live.resources)==(old.approval_sha,old.dual_policy_sha,old.public_map_sha,old.public_spki,old.work_inode,retired.pre.native_resources))
    need(issuer.approval.digest!=old.approval_sha and issuer.native_key_policy_sha!=old.dual_policy_sha and (a["tenant"],a["actors"])==(b["tenant"],b["actors"]))
    need(len({a["customer_external_sub"],a["reviewer_external_sub"],b["customer_external_sub"],b["reviewer_external_sub"]})==4)
    need(a["identity_db_cluster"] not in (old_live.identity_db_cluster,scratch["cluster_identifier"]) and a["issuer_ca_sha"]!=old_live.issuer_ca_sha and a["issuer_cert_sha"]!=old_live.issuer_cert_sha)
    need(bool(old.public_spki) and bool(issuer.public_spki) and not ({k for k,_ in old.public_spki}&{k for k,_ in issuer.public_spki}) and not ({p for _,p in old.public_spki}&{p for _,p in issuer.public_spki}))
    need(issuer.expires_at==a["expires_at"] and issuer.expires_at<=retired.phase1.deadline_us//1000000 and int(time.time())<projection.expires_at<=min(issuer.expires_at,intent.expires_at,history.old_public_expiry,retired.phase1.deadline_us//1000000))
    public=_public_custody(work_fd,retired,lm,issuer)
    public_sha=digest(public["identity-public.key"]);instruction_sha=digest(public["identity-instruction.json"])
    public_spki=digest(Ed25519PublicKey.from_public_bytes(public["identity-public.key"]).public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
    need(public_sha not in {host_public_sha}|{x[1] for x in history.public.fingerprints} and public_spki not in {x[2] for x in history.public.fingerprints})
    instruction=child._record(public["identity-instruction.json"],child.INSTRUCTION_FIELDS);need(instruction["phase1_permit_sha"]==history.public.owner_permission_sha)
    policy,policy_root=read_policy(root/"operator-policy.json",v["operator_policy_sha"]);need(policy_root==root)
    directory,state,di,si=_app_dirs(root)
    item=_owned_reviewer_public(token=token,policy=policy,dir=directory,state=state,identity_public_sha=public_sha,identity_instruction_sha=instruction_sha)
    material=obs._material(directory,child.MOUNTS);_material_equality(root,issuer,material)
    need(all(material[k]==value for k,value in public.items()))
    scope=verify_child_metadata(material,expected_identity_public_sha=public_sha,expected_identity_instruction_sha=instruction_sha,now=int(time.time()))
    rec=child._record(scope.scope,child.FIELDS)
    need(scope.execution_authorized is False and (rec["reviewer_app_id"],rec["reviewer_image_id"],rec["ui_network_id"],rec["reviewer_ip"],rec["reviewer_ui_ca_sha"],rec["reviewer_ui_cert_sha"])==(item["Id"],item["Image"],issuer.ui_network_id,issuer.reviewer_ip,issuer.reviewer_ui_ca_sha,issuer.reviewer_ui_cert_sha))
    need(rec["expires_at"]<=min(projection.expires_at,issuer.expires_at,intent.expires_at))
    _tls_leaf(issuer.reviewer_ip,urlsplit(REVIEW_ORIGIN).hostname,material["ui-ca.pem"],material["ui-cert.pem"])
    del material
    fp=_fresh_tls(root,issuer,old_tls,old.public_spki,projection,origin)
    prior={(k,n):ident for k,n,ident in retired.pre.native_resources};current={(k,n):ident for k,n,ident in before}
    need(not (set(prior)&set(current)) and (issuer.db_id,issuer.issuer_id,issuer.db_network_id,issuer.ui_network_id,issuer.identity_volume,issuer.issuer_image_id,item["Id"],item["Image"])==(current[("container",prefix+"-db")],current[("container",prefix+"-issuer")],current[("network",prefix+"-dbnet")],current[("network",prefix+"-uinet")],current[("volume",prefix+"-identity")],current[("image",prefix+"-issuer:review")],current[("container",prefix+"-reviewer")],current[("image",prefix+"-app:review")]))
    old_ids={ident for kind,name,ident in retired.pre.native_resources if kind in ("container","network","volume")}|{ident for name,ident in retired.pre.old_business_containers}
    live_ids={issuer.db_id,issuer.issuer_id,issuer.db_network_id,issuer.ui_network_id,issuer.identity_volume,item["Id"]}
    need(len(live_ids)==6 and not live_ids&(old_ids|{scratch["target_container_id"],scratch["source_container_id"],scratch["network_id"],scratch["target_volume"],scratch["source_volume"]}))
    business=IPv4Network(scratch["private_cidr"],strict=True);db=IPv4Network(issuer.db_cidr,strict=True);ui=IPv4Network(issuer.ui_cidr,strict=True)
    need(not business.overlaps(db) and not business.overlaps(ui) and not db.overlaps(ui))
    # Reobserve actual exact 3-peer network, public material and original
    # root locator. Full native issuer read retained from same resident path.
    customer_name,_,_=resident.native_customer_peer()
    exact_network(policy["ui_network"],issuer.ui_network_id,token,issuer.ui_cidr,{prefix+"-issuer":issuer.issuer_ip,prefix+"-reviewer":issuer.reviewer_ip,customer_name:a["app_ui_ip"]})
    need(_read_relative(work_fd,origin.work.path,LOCATOR_NAME)==raw and _inventory(token)==before and _public_custody(work_fd,retired,lm,issuer)==public and _app_dirs(root)==(directory,state,di,si))
    need(read_policy(root/"operator-policy.json",v["operator_policy_sha"])==(policy,root) and _owned_reviewer_public(token=token,policy=policy,dir=directory,state=state,identity_public_sha=public_sha,identity_instruction_sha=instruction_sha)["Id"]==item["Id"])
    need(_fresh_tls(root,issuer,old_tls,old.public_spki,projection,origin)==fp and resident.retained_native_inputs(work_fd)==(origin,retired,binding,scratch,old_identity,history,old_live,old_tls,projection,host_scope_sha,host_public_sha,intent))
    return LiveReviewerTransportObservation(issuer,item["Id"],item["Image"],scope.scope_sha,public_sha,instruction_sha,di,si),token
