"""Protected root supervisor preparation for independent synthetic operator.

Prepares test-only key and independently approved fixed policy before claim,
then passes private FD solely to separate actual root operator process.
No approval scope issuance by supervisor, app, browser, reviewer or worker.
Default HOLD, no role/realm grant, real credential/provider or epoch.
"""
from dataclasses import dataclass
from hashlib import sha256
import json,os,stat,subprocess,sys,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,PublicFormat,NoEncryption
from internal.runtime.current115_metadata_review_scope import native_from_fd
from internal.runtime.current115_metadata_operator_scope_signature import POLICY_PURPOSE,parse_policy
from current115_metadata_review_scope_host import require_reviewed_scope_adapter,inspect_scratch

ROOT=Path(__file__).resolve().parents[2]
CONFIG_PURPOSE="SMARTON_CURRENT115_METADATA_INDEPENDENT_OPERATOR_PROCESS_V1"
def need(v):
    if v is not True:raise ValueError("independent operator setup HOLD")
def sha(raw):return sha256(raw).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def protected(path,content):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    try:
        need(os.write(fd,content)==len(content));os.fsync(fd)
        s=os.fstat(fd);need((s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_nlink)==(0,0,0o400,1))
    finally:os.close(fd)
def open_protected(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_nlink)==(0,0,0o400,1));return fd
    except Exception:os.close(fd);raise

@dataclass(frozen=True,slots=True,repr=False)
class OperatorSetup:
    native_path:Path;native_sha:str;config_path:Path;config_sha:str;policy_path:Path;policy_sha:str
    private_path:Path;public_path:Path;public_sha:str;output_dir:Path;scratch_sha:str
@dataclass(frozen=True,slots=True,repr=False)
class SignedOperatorResult:
    scope_path:Path;scope_sha:str;signature_path:Path;policy_path:Path;policy_sha:str;public_path:Path;public_sha:str

def prepare_operator_setup(panel,*,native_fd,expected_native_sha,tenant,subject,request_key,job_id,worker_actor,owner_actor,operator_actor,
                           launch_reviewer_actor,configuration_reviewer_actor,proposed_reviewer,proposed_broker,identity_policy_sha,nonce_sha,
                           source_container_id,source_archive_path,operator_dir,root_operator_actor="synthetic-independent-metadata-root-approver"):
    """Reviewed fixed root supervisor BEFORE original fresh claim.

    Actual signed native manifest and prepared mapping/actor evidence only;
    dedicated approved identity policy and nonce must be independently supplied.
    No scope approval, no actual reviewer decision.
    """
    require_reviewed_scope_adapter()
    native=native_from_fd(native_fd,expected_sha=expected_native_sha,expected_request_sha=sha(request_key.encode("ascii")),now=int(time.time()))
    need(panel.admin("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL")==[("smarton","smarton_admin","smarton_admin",True)])
    rows=panel.admin("""SELECT m.owner_actor,m.operator_actor,cb.reviewer_actor,q.state,q.generation
      FROM snapshot_v1.customer_strategy_manifest m JOIN snapshot_v1.customer_strategy_run u USING(tenant_id,subject,request_key)
      JOIN snapshot_v1.customer_strategy_run_job x USING(tenant_id,subject,request_key)
      JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key)
      JOIN snapshot_v1.managed_openai_a01_review_binding cb ON (cb.tenant_id,cb.subject,cb.request_key,cb.job_id)=(m.tenant_id,m.subject,m.request_key,q.request_key)
      WHERE (m.tenant_id,m.subject,m.request_key,q.request_key,x.stage)=(%s,%s,%s,%s,'A01')
      AND m.operator_actor=u.operator AND m.expires_at>clock_timestamp()""",(tenant,subject,request_key,job_id))
    need(rows==[(owner_actor,operator_actor,configuration_reviewer_actor,"PLANNED",0)])
    need(panel.admin("""SELECT count(*) FROM snapshot_v1.membership WHERE tenant_id=%s AND active AND
      ((subject=%s AND member_role='artifact_producer_A01') OR (subject=%s AND member_role='customer_strategy_launch_approver') OR
       (subject=%s AND member_role='artifact_reviewer_A15'))""",(tenant,worker_actor,launch_reviewer_actor,configuration_reviewer_actor))==[(3,)])
    need(panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt)+(SELECT count(*) FROM snapshot_v1.manifest_launch_approval)+(SELECT count(*) FROM current115_metadata_review_scope_v1.approved_scope)")==[(0,)])
    scratch=inspect_scratch(panel,native_fd=native_fd,native=native,source_container_id=source_container_id,source_archive_path=source_archive_path)
    scratch_sha=sha(canonical(scratch))
    folder=Path(operator_dir);need(folder.is_absolute() and not folder.exists() and folder.parent.is_dir() and not folder.parent.is_symlink())
    parent=folder.parent.lstat();need(parent.st_uid==0 and stat.S_IMODE(parent.st_mode)&0o077==0)
    folder.mkdir(mode=0o700);out=folder/"signed";out.mkdir(mode=0o700)
    private=folder/"operator-private";public=folder/"operator-public";policy=folder/"operator-policy.json";config=folder/"operator-config.json"
    key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    pub_sha=sha(pub)
    p=dict(purpose=POLICY_PURPOSE,native_approval_sha=native.digest,native_request_sha=native.native_request_sha,scratch_sha=scratch_sha,
        tenant_id=tenant,subject=subject,request_key=request_key,job_id=job_id,worker_actor=worker_actor,owner_actor=owner_actor,operator_actor=operator_actor,
        launch_reviewer_actor=launch_reviewer_actor,configuration_reviewer_actor=configuration_reviewer_actor,proposed_metadata_reviewer_actor=proposed_reviewer,
        proposed_broker_actor=proposed_broker,identity_policy_sha=identity_policy_sha,nonce_sha=nonce_sha,root_operator_actor=root_operator_actor,
        operator_max_until=native.expires_at,review_window_seconds=35,signing_public_sha=pub_sha,reviewer_decision_only=True,enrollment_authorized=False,transport_authorized=False)
    policy_raw=canonical(p)+b"\n";policy_sha=sha(policy_raw)
    parse_policy(policy_raw,expected_sha=policy_sha,expected_public_sha=pub_sha,native=native,now=int(time.time()))
    target=json.loads(panel.cmd("docker","inspect",panel.container))[0];netname=next(iter(target["NetworkSettings"]["Networks"]))
    cfg=dict(purpose=CONFIG_PURPOSE,socketdir=str(panel.socketdir),native_approval_path=str(panel.native_approval_path),native_approval_sha=native.digest,
        expected_native_request_sha=native.native_request_sha,expected_policy_sha=policy_sha,expected_public_sha=pub_sha,container_id=panel.container,
        source_container_id=source_container_id,source_archive_path=str(source_archive_path),network_name=netname,private_ip=panel.ip,output_dir=str(out))
    config_raw=canonical(cfg)+b"\n"
    try:
        protected(private,key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
        protected(public,pub);protected(policy,policy_raw);protected(config,config_raw)
    except Exception:
        private.unlink(missing_ok=True);raise
    return OperatorSetup(Path(panel.native_approval_path),native.digest,config,sha(config_raw),policy,policy_sha,private,public,pub_sha,out,scratch_sha)

def retire_operator_private(setup):
    need(type(setup) is OperatorSetup)
    if os.path.lexists(setup.private_path):
        a=setup.private_path.lstat()
        need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and stat.S_IMODE(a.st_mode)==0o400)
        setup.private_path.unlink()
    need(not os.path.lexists(setup.private_path))

def invoke_independent_operator(setup):
    """After fresh genuine launch/PRESEND; no retry/lease extension."""
    need(type(setup) is OperatorSetup);fds=[]
    try:
        require_reviewed_scope_adapter()
        for p in (setup.config_path,setup.native_path,setup.policy_path,setup.private_path):fds.append(open_protected(p))
        env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"PYTHONPATH":str(ROOT),"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton",
            "SMARTON_CURRENT115_METADATA_INDEPENDENT_OPERATOR_ONLY":"yes","LC_ALL":"C.UTF-8"}
        args=[sys.executable,"-B",str(ROOT/"tests/deploy/current115_metadata_independent_operator_process.py"),
            "--config-fd",str(fds[0]),"--native-fd",str(fds[1]),"--policy-fd",str(fds[2]),"--private-fd",str(fds[3]),
            "--expected-config-sha",setup.config_sha]
        proc=subprocess.run(args,cwd=ROOT,env=env,pass_fds=tuple(fds),stdin=subprocess.DEVNULL,capture_output=True,timeout=12)
        need(proc.returncode==0)
        lines=proc.stdout.decode("ascii").strip().splitlines();need(len(lines)==1)
        result=json.loads(lines[0]);need(result.get("independent_operator_scope_signed") is True and result.get("enrollment") is result.get("transport") is result.get("production") is False)
        scope=setup.output_dir/"review-scope.json";sig=setup.output_dir/"review-scope.sig"
        fd=open_protected(scope)
        try:need(sha(os.pread(fd,16385,0))==result["scope_sha"])
        finally:os.close(fd)
        fd=open_protected(sig)
        try:need(os.fstat(fd).st_size==64)
        finally:os.close(fd)
        return SignedOperatorResult(scope,result["scope_sha"],sig,setup.policy_path,setup.policy_sha,setup.public_path,setup.public_sha)
    finally:
        for fd in fds:os.close(fd)
        # No reusable independent synthetic private key after one process.
        retire_operator_private(setup)
