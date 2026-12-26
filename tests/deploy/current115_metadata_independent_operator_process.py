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
REVIEWED_OPERATOR_PINS=()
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
