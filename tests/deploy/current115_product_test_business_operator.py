"""Independent synthetic customer-only scratch operator.
Verifies actual stopped source/archive, NEW target local peer and reserved
TLS runtime, fresh native identity public policy. Signs only customer request
scope. No START/claim/receipt/provider, no actual user. Source gate empty.
"""
from pathlib import Path
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_der_public_key
import argparse,base64,json,os,re,stat,time
from internal.runtime.current115_product_test_native_identity import parse_approval,need,canonical,digest,CUSTOMER_AUDIENCE
from internal.runtime.current115_product_test_canonical_binding import parse_native,parse_binding,reviewer_policy_inputs,BIND_PURPOSE,DB_HOST,SCOPE,PLAN,PURPOSE,PROFILE
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE,CUSTOMER_ORIGIN,REVIEW_ORIGIN,INSTALLER,INSTALLER_TREE
from current115_product_test_business_scratch import failure_category,guard,ROOT,SHARED_POLICY,SHARED_POLICY_BLOB,BUSINESS_LABEL,OPERATOR_PURPOSE,SIGN_DOMAIN,SCHEMA,sha_scratch,business_catalog,read_only,zero_execution
from current115_product_test_native_scratch import inspect_resource,no_ports,protected_read,write,owned
from customer_current115_native_backup_restore_ci import verified_record,stopped_cluster
OPERATOR_STAGES=frozenset(("entry","policy_read","source_inspect","source_archive","target_inspect","target_network","target_catalog","native_identity","native_approval","shared_policy","binding","sign"))
STAGE="entry"
def stage(v):
    global STAGE
    need(v in OPERATOR_STAGES);STAGE=v
FIELDS=frozenset(("purpose","token","work","source_container_id","source_volume","source_image_id","source_archive_sha","source_archive_manifest","policy_container","policy_container_id","target_container","target_container_id","target_volume","target_image_id","network_name","network_id","private_cidr","db_ip","customer_business_ip","reviewer_business_ip","customer_ui_ip","reviewer_ui_ip","identity_approval_path","identity_approval_sha","native_key_policy_sha","keys_path","customer_ui_ca_sha","customer_ui_cert_sha","reviewer_ui_ca_sha","reviewer_ui_cert_sha","request_key","expires_at","signing_public_sha"))
def inspect_owned(kind,name,token):
    v=inspect_resource(kind,name);need(v is not None)
    labels=v["Config"]["Labels"] if kind in ("container","image") else v["Labels"];need(labels.get(BUSINESS_LABEL)==token);return v
def operator(policy_path,expected_sha,private_fd,expected_public):
    stage("policy_read");guard();raw=protected_read(policy_path,16384);need(digest(raw)==expected_sha)
    def pairs(items):
        o={}
        for k,v in items:need(k not in o);o[k]=v
        return o
    p=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(p) is dict and set(p)==FIELDS and raw==canonical(p))
    need(p["purpose"]=="SMARTON_CURRENT115_PRODUCT_TEST_CUSTOMER_ONLY_PREP_POLICY_V1" and re.fullmatch(r"[a-f0-9]{12}",p["token"]) is not None)
    prefix="smarton-product-business-"+p["token"];work=Path(p["work"]);need(work.is_absolute() and work.resolve()==work and work.name==prefix and policy_path==work/"operator-policy.json" and work.stat().st_uid==0 and work.stat().st_mode&0o777==0o700)
    need((p["policy_container"],p["target_container"],p["target_volume"],p["network_name"])==(prefix+"-policy",prefix+"-runtime",prefix+"-data",prefix+"-network"))
    need(p["signing_public_sha"]==expected_public and type(p["expires_at"]) is int and int(time.time())<p["expires_at"]<=int(time.time())+600)
    need(re.fullmatch(r"[a-f0-9]{48}",p["request_key"]) is not None)
    # Original installer Compose project source, immutable stopped exact volume.
    need(re.fullmatch(r"[a-f0-9]{64}",p["source_container_id"]) is not None and re.fullmatch(r"[a-f0-9]{64}",p["target_container_id"]) is not None)
    stage("source_inspect");original=inspect_resource("container",p["source_container_id"])
    # inspect_resource typed name API is name-based; source ID verified via direct
    # exact Docker inspect under separately known installer label in host config.
    if original is None:
        from current115_product_test_business_scratch import cmd
        original=json.loads(cmd("docker","container","inspect",p["source_container_id"]))[0]
    need(original["Id"]==p["source_container_id"] and original["Image"]==p["source_image_id"] and original["State"]["Running"] is False and original["Config"]["Image"]=="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93")
    need(any(x["Type"]=="volume" and x["Name"]==p["source_volume"] and x["Destination"]=="/var/lib/postgresql/data" for x in original["Mounts"]))
    need(original["Config"]["Labels"].get("com.docker.compose.service")=="prospective-business-db" and original["Config"]["Labels"].get("com.docker.compose.project","").startswith("smarton-prospective115-"))
    stage("source_archive");record={"purpose":"SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_ARCHIVE_V1","source":p["source_volume"],"image":p["source_image_id"],"cluster":stopped_cluster(p["source_image_id"],p["source_volume"]),"archive":work/"source.tar","sha256":p["source_archive_sha"],"manifest":tuple(p["source_archive_manifest"])}
    need(verified_record(record,record["purpose"],p["source_archive_sha"]))
    stage("target_inspect");policy=inspect_owned("container",p["policy_container"],p["token"]);target=inspect_owned("container",p["target_container"],p["token"]);network=inspect_owned("network",p["network_name"],p["token"]);volume=inspect_owned("volume",p["target_volume"],p["token"])
    need(policy["Id"]==p["policy_container_id"] and policy["Image"]==p["source_image_id"] and policy["State"]["Running"] is True and policy["HostConfig"]["NetworkMode"]=="none" and target["Id"]==p["target_container_id"] and target["Image"]==p["target_image_id"] and target["State"]["Running"] is False)
    from current115_product_test_business_scratch import cmd
    image=json.loads(cmd("docker","image","inspect",p["target_image_id"]))[0];need(image["Id"]==p["target_image_id"] and image["Config"]["Labels"].get(BUSINESS_LABEL)==p["token"] and image["Config"]["Entrypoint"]==["/usr/local/bin/smarton-product-test-business-runtime"])
    no_ports(policy);no_ports(target);need(p["target_volume"]!=p["source_volume"] and volume["Name"]==p["target_volume"] and volume["Driver"]=="local")
    for c in (policy,target):need(any(x["Type"]=="volume" and x["Name"]==p["target_volume"] and x["Destination"]=="/var/lib/postgresql/data" for x in c["Mounts"]))
    need({x["Destination"]:(x["Type"],x["RW"]) for x in target["Mounts"] if x["Type"]!="tmpfs"}=={"/var/lib/postgresql/data":("volume",True),"/run/smarton-product-test-business-runtime":("bind",False)})
    stage("target_network");need(target["HostConfig"]["NetworkMode"]==p["network_name"] and network["Id"]==p["network_id"] and network["Internal"] is True and network["Driver"]=="bridge")
    need(len(network["IPAM"]["Config"])==1 and network["IPAM"]["Config"][0]["Subnet"]==p["private_cidr"])
    n=target["NetworkSettings"]["Networks"];need(set(n)=={p["network_name"]} and (n[p["network_name"]].get("IPAMConfig") or {}).get("IPv4Address")==p["db_ip"])
    stage("target_catalog");cluster,journal,plan=business_catalog(p["policy_container"]);need(cluster==record["cluster"])
    need(read_only(p["policy_container"],"SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_request)||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_principal)||'|'||(SELECT count(*) FROM snapshot_v1.tenant)||'|'||(SELECT count(*) FROM snapshot_v1.membership)||'|'||(SELECT count(*) FROM snapshot_v1.queue_grant)||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_limit)")=="0|0|0|0|0|0");zero_execution(p["policy_container"])
    need(read_only(p["policy_container"],"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
    # Actual fresh independent identity-only approval/public keys. No actual
    # precursor receipt or previous role identity accepted or supplied.
    stage("native_identity");identity=parse_approval(protected_read(Path(p["identity_approval_path"]),16384),expected_sha=p["identity_approval_sha"],now=int(time.time()))
    i=identity.record();need(cluster!=i["identity_db_cluster"] and p["expires_at"]<=i["expires_at"])
    keys=json.loads(protected_read(Path(p["keys_path"]),16384));need(type(keys) is dict and 1<=len(keys)<=4)
    public={kid:digest(base64.b64decode(der,validate=True)) for kid,der in keys.items()}
    policy_key={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":identity.digest,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[i["customer_external_sub"],i["reviewer_external_sub"]],"public":public}
    need(digest(canonical(policy_key))==p["native_key_policy_sha"])
    stage("native_approval");request_sha=digest(p["request_key"].encode("ascii"))
    native_raw=("\n".join((SCOPE,cluster,journal,PLAN,p["private_cidr"],request_sha,str(p["expires_at"]),PURPOSE))+"\n").encode("ascii")
    native=parse_native(native_raw,expected_sha=digest(native_raw),now=int(time.time()))
    projection=("\n".join(("SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_RUNTIME_V1",native.digest,p["customer_business_ip"],str(p["expires_at"])))+"\n").encode("ascii")
    env=dict(x.split("=",1) for x in target["Config"]["Env"] if "=" in x)
    need(env.get("SMARTON_PRODUCT_TEST_BUSINESS_NATIVE_APPROVAL_SHA256")==native.digest and env.get("SMARTON_PRODUCT_TEST_BUSINESS_PROJECTION_SHA256")==digest(projection) and env.get("SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_RUNTIME_ENABLE")=="1")
    scratch={k:p[k] for k in ("source_container_id","source_volume","source_image_id","source_archive_sha","target_container_id","target_volume","target_image_id","network_id","network_name","private_cidr","db_ip","customer_business_ip","reviewer_business_ip")}
    scratch.update(cluster_identifier=cluster,journal_sha=journal,plan_sha=PLAN,approval_mount_sha=native.digest);s_sha=sha_scratch(scratch)
    # Exact separately reviewed shared pure commitment; deliberately HOLD until
    # the exact shared source exists/adopted. Never substitute an invented hash.
    stage("shared_policy");from hashlib import sha1
    source=(ROOT/SHARED_POLICY).read_bytes();need(sha1(b"blob "+str(len(source)).encode()+b"\0"+source).hexdigest()==SHARED_POLICY_BLOB)
    from tests.deploy.current115_product_test_active_scope_contract import product_test_reviewer_policy_commitment
    a=i["actors"];mapped={"subject":a["customer_subject"],"owner_actor":a["owner_actor"],"operator_actor":a["operator_actor"],"worker_actor":a["worker_actor"],"launch_reviewer_actor":a["launch_reviewer_actor"],"configuration_reviewer_actor":a["configuration_reviewer_actor"],"proposed_metadata_reviewer_actor":a["metadata_reviewer_actor"],"proposed_broker_actor":a["broker_actor"]}
    rp=product_test_reviewer_policy_commitment(native_identity_approval_sha=identity.digest,native_key_policy_sha=p["native_key_policy_sha"],business_native_approval_sha=native.digest,scratch_sha=s_sha,request_sha=request_sha,reviewer_external_sub=i["reviewer_external_sub"],tenant_id=i["tenant"],actors=mapped,public_spki=public)
    b=dict(purpose=BIND_PURPOSE,native_purpose=PURPOSE,profile=PROFILE,issuer=ISSUER,customer_origin=CUSTOMER_ORIGIN,review_origin=REVIEW_ORIGIN,customer_audience=CUSTOMER_AUDIENCE,reviewer_audience=AUDIENCE,installer_commit=INSTALLER,installer_tree=INSTALLER_TREE,native_approval_sha=native.digest,native_request_sha=request_sha,identity_approval_sha=identity.digest,native_key_policy_sha=p["native_key_policy_sha"],product_identity_policy_sha=rp,business_cluster=cluster,profile_scope=SCOPE,profile_plan_sha=PLAN,profile_journal_sha=journal,business_cidr=p["private_cidr"],business_db_host=DB_HOST,business_db_ip=p["db_ip"],customer_business_ip=p["customer_business_ip"],customer_ui_ip=p["customer_ui_ip"],reviewer_ui_ip=p["reviewer_ui_ip"],customer_ui_ca_sha=p["customer_ui_ca_sha"],customer_ui_cert_sha=p["customer_ui_cert_sha"],reviewer_ui_ca_sha=p["reviewer_ui_ca_sha"],reviewer_ui_cert_sha=p["reviewer_ui_cert_sha"],source_archive_sha=p["source_archive_sha"],scratch_identity_commitment_sha=s_sha,product_environment_sha=s_sha,tenant=i["tenant"],actors=a,customer_external_sub=i["customer_external_sub"],reviewer_external_sub=i["reviewer_external_sub"],request_key=p["request_key"],expires_at=p["expires_at"],fixture_only=True,provider_transport=False,product_receipt_authorized=False)
    stage("binding");braw=canonical(b);binding=parse_binding(braw,expected_sha=digest(braw),native=native,identity=identity,expected_native_policy_sha=p["native_key_policy_sha"],expected_reviewer_policy_sha=rp,expected_scratch_sha=s_sha,now=int(time.time()))
    packet=canonical(dict(purpose=OPERATOR_PURPOSE,binding_sha=binding.digest,scratch_sha=s_sha,native_approval_sha=native.digest,approved_until=b["expires_at"],customer_request_only=True,owner_start=False,claim=False,product_receipt=False,provider=False))
    # Independent process only receives protected root-owned raw private FD.
    stage("sign");import fcntl
    s=os.fstat(private_fd);need(fcntl.fcntl(private_fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY and stat.S_ISREG(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_nlink,s.st_size)==(0,0,0o400,1,32))
    key=Ed25519PrivateKey.from_private_bytes(os.pread(private_fd,33,0));public_key=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);need(digest(public_key)==expected_public)
    for name,data in (("native-approval.txt",native_raw),("binding.json",braw),("scratch.json",canonical(scratch)),("customer-only-packet.json",packet),("customer-only-packet.sig",key.sign(SIGN_DOMAIN+packet))):write(work/name,data)
    return binding.digest
if __name__=="__main__":
    try:
        p=argparse.ArgumentParser();p.add_argument("--policy",type=Path,required=True);p.add_argument("--sha",required=True);p.add_argument("--private-fd",type=int,required=True);p.add_argument("--public-sha",required=True);a=p.parse_args();print(operator(a.policy,a.sha,a.private_fd,a.public_sha),flush=True)
    except Exception as e:
        cat,err=failure_category(e);print("PRODUCT_TEST_BUSINESS_OPERATOR_DIAGNOSTIC "+json.dumps({"stage":STAGE,"category":cat,"errno":err},sort_keys=True),file=__import__("sys").stderr,flush=True);raise SystemExit(78)
