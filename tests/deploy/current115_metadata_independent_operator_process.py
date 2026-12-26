"""Independent synthetic metadata operator process, source review only.

Receives root-approved fixed policy/config/private signing-key FDs, never
from app/browser/runtime. Reads its own actual locked root-peer witness;
no DB writes, no role/grant, review/action/epoch/transport. Emits detached
signed canonical scope into a protected one-shot directory. Default HOLD.
"""
import argparse,json,os,re,stat,subprocess,time
from hashlib import sha1,sha256
from pathlib import Path
import psycopg
from internal.runtime.current115_metadata_operator_scope_signature import (
    policy_from_fd,build_scope,sign_scope,
)
from internal.runtime.current115_metadata_review_scope import native_from_fd,_read_fd
from current115_metadata_review_scope_host import locked_root_context,inspect_scratch

ROOT=Path(__file__).resolve().parents[2]
# Root independently accepts exact source pins before this process may issue
# anything. Do not turn on by a caller or app/worker flag.
REVIEWED_OPERATOR_PINS=(("internal/runtime/current115_metadata_reviewer_native_identity.py","4989ce737f96f71e48c5ab327cb7e21dd0b45a14"),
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
CONFIG_PURPOSE="SMARTON_CURRENT115_METADATA_INDEPENDENT_OPERATOR_PROCESS_V1"
CONFIG_FIELDS=frozenset(("purpose","socketdir","native_approval_path","native_approval_sha","expected_native_request_sha",
    "expected_policy_sha","expected_public_sha","container_id","source_container_id","source_archive_path","network_name","private_ip","output_dir"))
def need(v):
    if v is not True:raise ValueError("independent synthetic operator HOLD")
def sha(raw):return sha256(raw).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def unique(items):
    d={}
    for k,v in items:need(k not in d);d[k]=v
    return d

def require_reviewed_operator():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton")
    need(os.getenv("SMARTON_CURRENT115_METADATA_INDEPENDENT_OPERATOR_ONLY")=="yes")
    need(bool(REVIEWED_OPERATOR_PINS))
    for path,digest in REVIEWED_OPERATOR_PINS:
        content=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(content)).encode()+b"\0"+content).hexdigest()==digest)

def load_config(fd,expected_sha):
    raw=_read_fd(fd,8192);need(sha(raw)==expected_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=unique);need(type(v) is dict and set(v)==CONFIG_FIELDS and raw==canonical(v)+b"\n")
    need(v["purpose"]==CONFIG_PURPOSE)
    need(all(type(v[k]) is str and re.fullmatch("[a-f0-9]{64}",v[k]) is not None for k in ("native_approval_sha","expected_native_request_sha","expected_policy_sha","expected_public_sha","container_id","source_container_id")))
    need(v["container_id"]!=v["source_container_id"] and type(v["network_name"]) is str and re.fullmatch("[a-z0-9][a-z0-9_.-]{0,127}",v["network_name"]) is not None)
    for k in ("socketdir","native_approval_path","source_archive_path","output_dir"):
        p=Path(v[k]);need(p.is_absolute() and not p.is_symlink() and p.exists())
    need(Path(v["native_approval_path"]).name=="approval.txt")
    out=Path(v["output_dir"]).lstat();need(stat.S_ISDIR(out.st_mode) and out.st_uid==0 and stat.S_IMODE(out.st_mode)==0o700)
    return v

class ReadOnlyOperatorPanel:
    """Exact read-only Docker inspect interface; no shell/general command."""
    def __init__(self,c):
        self.container=c["container_id"];self.native_approval_path=Path(c["native_approval_path"]);self.native_approval_sha=c["native_approval_sha"]
        self.ip=c["private_ip"];self._source=c["source_container_id"];self._network=c["network_name"]
    def cmd(self,*args):
        need(args in (("docker","inspect",self.container),("docker","inspect",self._source),("docker","network","inspect",self._network)))
        r=subprocess.run(args,capture_output=True,timeout=5);need(r.returncode==0)
        return r.stdout

def write_once(directory,name,body):
    # Root-reviewed directory exact, no replacement or symlink, private file.
    need(name in ("review-scope.json","review-scope.sig"))
    fd=os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    try:
        need(os.write(fd,body)==len(body));os.fsync(fd)
        s=os.fstat(fd);need((s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_nlink)==(0,0,0o400,1))
    finally:os.close(fd)

def issue(args):
    require_reviewed_operator()
    cfg=load_config(args.config_fd,args.expected_config_sha)
    native=native_from_fd(args.native_fd,expected_sha=cfg["native_approval_sha"],expected_request_sha=cfg["expected_native_request_sha"],now=int(time.time()))
    policy=policy_from_fd(args.policy_fd,expected_sha=cfg["expected_policy_sha"],expected_public_sha=cfg["expected_public_sha"],native=native,now=int(time.time()))
    p=json.loads(policy.canonical_record)
    panel=ReadOnlyOperatorPanel(cfg)
    scratch=inspect_scratch(panel,native_fd=args.native_fd,native=native,source_container_id=cfg["source_container_id"],source_archive_path=cfg["source_archive_path"])
    # Actual independent peer read under original current lease; no fabricated
    # metadata/owner/launch/attempt/action/epoch or signature derived from UI.
    with psycopg.connect(host=cfg["socketdir"],port=5432,dbname="smarton",user="smarton_admin",connect_timeout=3) as c:
        ctx=locked_root_context(c,tenant=p["tenant_id"],subject=p["subject"],request_key=p["request_key"],job_id=p["job_id"])
        raw=build_scope(policy=policy,native=native,actual_context=ctx,actual_scratch=scratch,now=int(time.time()))
        signature=sign_scope(raw,private_fd=args.private_fd,expected_public_sha=cfg["expected_public_sha"])
        out=Path(cfg["output_dir"])
        write_once(out,"review-scope.json",raw);write_once(out,"review-scope.sig",signature)
    # No raw protected descriptor, key, nonce or identity token on stdout.
    print(json.dumps({"independent_operator_scope_signed":True,"scope_sha":sha(raw),"enrollment":False,"transport":False,"production":False},sort_keys=True),flush=True)

if __name__=="__main__":
    ap=argparse.ArgumentParser(add_help=False)
    for n in ("config-fd","native-fd","policy-fd","private-fd"):ap.add_argument("--"+n,type=int,required=True)
    ap.add_argument("--expected-config-sha",required=True)
    try:issue(ap.parse_args())
    except Exception:
        print("independent synthetic operator scope HOLD",flush=True);raise SystemExit(78)
