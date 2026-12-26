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
REVIEWED_ISSUER_OPERATOR_PINS=(("internal/runtime/current115_metadata_reviewer_native_identity.py","4989ce737f96f71e48c5ab327cb7e21dd0b45a14"),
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
