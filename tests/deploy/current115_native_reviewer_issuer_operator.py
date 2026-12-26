"""Independent synthetic reviewer issuer operator process; no metadata approval.

Separate root process reads reviewed fixed policy and actual scratch identity
DB/network/TLS/realm witness; writes one root0400 issuer-only descriptor.
No app/browser/worker authority, no role/grant/DB write, epoch or provider.
Default HOLD until independent exact review.
"""
import argparse,json,os,re,stat,subprocess,time
from pathlib import Path
from hashlib import sha1,sha256
from current115_native_metadata_reviewer_activation import (
    root_readonly_fd,parse_parent,parse_issuer,ISSUER_PURPOSE,IDENTITY_DB_NAME,IDENTITY_DB_LOCAL_ADMIN,
)
from internal.runtime.current115_metadata_reviewer_native_identity import ReviewerBinding
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_ISSUER_OPERATOR_PINS=()
PURPOSE="SMARTON_CURRENT115_METADATA_REVIEWER_ISSUER_OPERATOR_FIXTURE_V1"
FIELDS=frozenset(("purpose","fixture_only","parent_approval_sha","binding","root_issuer_operator_actor",
    "reviewer_db_container_id","reviewer_db_network","reviewer_ui_network","reviewer_db_ip","issuer_db_ip","issuer_ui_ip","reviewer_ui_ip",
    "realm_path","db_ca_path","db_cert_path","issuer_ca_path","issuer_cert_path","ui_ca_path","ui_cert_path","operator_until","output_dir"))
class Hold(RuntimeError):pass
def need(ok):
    if ok is not True:raise Hold("independent reviewer issuer operator HOLD")
def canon(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
def sha(raw):return sha256(raw).hexdigest()
def guard():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_ISSUER_OPERATOR_PINS))
    for p,d in REVIEWED_ISSUER_OPERATOR_PINS:
        raw=(ROOT/p).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==d)
def call(*argv):
    p=subprocess.run(argv,capture_output=True,timeout=15)
    need(p.returncode==0);return p.stdout
def artifact(path):
    p=Path(path);need(p.is_absolute() and p.resolve()==p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and stat.S_IMODE(a.st_mode)&0o077==0 and 0<a.st_size<=65536)
        raw=os.pread(fd,65537,0);b=os.fstat(fd)
        need(len(raw)==a.st_size and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns));return raw
    finally:os.close(fd)
def main():
    guard()
    a=argparse.ArgumentParser();a.add_argument("--policy-fd",type=int,required=True);a.add_argument("--native-fd",type=int,required=True);a.add_argument("--expected-policy-sha",required=True);args=a.parse_args()
    raw=root_readonly_fd(args.policy_fd);need(sha(raw)==args.expected_policy_sha)
    p=json.loads(raw);need(type(p) is dict and set(p)==FIELDS and raw==canon(p) and p["purpose"]==PURPOSE and p["fixture_only"] is True)
    now=int(time.time());parent=parse_parent(root_readonly_fd(args.native_fd),expected_sha=p["parent_approval_sha"],now=now)
    binding=ReviewerBinding(**p["binding"])
    need(p["root_issuer_operator_actor"]=="fixture-independent-reviewer-issuer-operator" and p["root_issuer_operator_actor"] not in (binding.reviewer_actor,binding.owner_actor,binding.operator_actor,binding.customer_subject,binding.worker_actor,binding.launch_reviewer_actor,binding.a15_reviewer_actor,binding.proposed_broker_actor))
    need(now<p["operator_until"]<=parent.expires_at)
    target=json.loads(call("docker","inspect",p["reviewer_db_container_id"]))[0]
    need(target["Id"]==p["reviewer_db_container_id"] and target["State"]["Running"] and not target["HostConfig"]["PortBindings"] and target["Config"]["Labels"].get("smarton.scratch.metadata-reviewer-identity")=="db")
    need(set(target["NetworkSettings"]["Networks"])=={p["reviewer_db_network"]} and target["NetworkSettings"]["Networks"][p["reviewer_db_network"]]["IPAddress"]==p["reviewer_db_ip"])
    db,ui=[json.loads(call("docker","network","inspect",p[k]))[0] for k in ("reviewer_db_network","reviewer_ui_network")]
    need(db["Internal"] is ui["Internal"] is True and db["Id"]!=ui["Id"])
    # Actual local peer DB identity: no remote admin, no writes.
    system=call("docker","exec","-u","postgres",target["Id"],"psql","-XAtw","-d",IDENTITY_DB_NAME,"-U",IDENTITY_DB_LOCAL_ADMIN,"-c","SELECT system_identifier::text||'|'||(inet_client_addr() IS NULL)::text FROM pg_control_system()").decode().strip().split("|")
    need(len(system)==2 and system[1]=="true")
    realm_raw=artifact(p["realm_path"]);realm=json.loads(realm_raw)
    need(realm["realm"]=="smarton-metadata-reviewers-fixture" and realm["enabled"] is True and len(realm["users"])==len(realm["clients"])==1)
    user=realm["users"][0];client=realm["clients"][0]
    need(user["id"]==binding.external_sub and re.fullmatch(r"fixture-metadata-reviewer-[a-f0-9]{12}",user["username"]) is not None and not any(k in user for k in ("roles","realmRoles","clientRoles","attributes","groups")))
    need(client["clientId"]=="smarton-metadata-review-v1" and client["consentRequired"] is False and client["redirectUris"]==["https://metadata-reviewer.smarton.invalid/review/oidc/callback"])
    v=dict(purpose=ISSUER_PURPOSE,fixture_only=True,parent_approval_sha=parent.digest,native_request_sha=parent.request_sha,parent_cluster=parent.system_identifier,
        reviewer_db_cluster=system[0],reviewer_actor=binding.reviewer_actor,reviewer_external_sub=binding.external_sub,
        reviewer_db_cidr=db["IPAM"]["Config"][0]["Subnet"],reviewer_ui_cidr=ui["IPAM"]["Config"][0]["Subnet"],
        reviewer_db_ip=p["reviewer_db_ip"],issuer_db_ip=p["issuer_db_ip"],issuer_ui_ip=p["issuer_ui_ip"],reviewer_ui_ip=p["reviewer_ui_ip"],
        active_realm_sha=sha(realm_raw),reviewer_db_ca_sha=sha(artifact(p["db_ca_path"])),reviewer_db_cert_sha=sha(artifact(p["db_cert_path"])),
        issuer_ca_sha=sha(artifact(p["issuer_ca_path"])),issuer_cert_sha=sha(artifact(p["issuer_cert_path"])),ui_ca_sha=sha(artifact(p["ui_ca_path"])),ui_cert_sha=sha(artifact(p["ui_cert_path"])),expires_at=p["operator_until"])
    result=canon(v);parse_issuer(result,expected_sha=sha(result),parent=parent,binding=binding,now=now)
    out=Path(p["output_dir"]);need(out.is_absolute() and out.resolve()==out)
    st=out.stat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700)
    fd=os.open(out/"reviewer-issuer-approval.txt",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    try:need(os.write(fd,result)==len(result));os.fsync(fd)
    finally:os.close(fd)
    print(sha(result),flush=True)
if __name__=="__main__":
    try:main()
    except Exception:
        print("INDEPENDENT_REVIEWER_ISSUER_OPERATOR_HOLD",flush=True);raise SystemExit(78)
