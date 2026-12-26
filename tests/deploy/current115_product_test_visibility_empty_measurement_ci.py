"""CI-only one protected signed EMPTY measurement, no product activation.

Root setup provisions a disposable independent operator key/policy.
Separate signer subprocess re-observes exact actual scratch; install host
receives only public/policy/approval/signature protected FDs. No scope,
identity, reviewer role, claim, receipt, enrollment, epoch or provider.
"""
import json,os,secrets,stat,subprocess,sys,time
from dataclasses import asdict
from hashlib import sha1
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from tests.deploy import current115_product_test_visibility_host as host
from tests.deploy.current115_product_test_visibility_empty_operator_ci import CONFIG_PURPOSE
from tests.deploy.current115_product_test_profile_compiler import compile_product_test_sources
from tests.deploy.current115_product_test_current_proof_compiler import compile_current_proof
from tests.deploy.current115_metadata_admission_probe import snapshot
from customer_prospective115_host_compose_ci import main
ROOT=Path(__file__).resolve().parents[2]
SIGNER=ROOT/"tests/deploy/current115_product_test_visibility_empty_operator_ci.py"
REVIEWED_CLOSED_HOST_BLOB="d2ebb07c0a6e1d3d8c224f9a4b2166530bf0efa9"
def need(ok):
    if ok is not True:raise AssertionError("EMPTY visibility measurement unavailable")
def blob(raw):return sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def write_once(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    with os.fdopen(fd,"wb",closefd=True) as f:f.write(raw);f.flush();os.fsync(f.fileno())
def read_protected(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        from internal.runtime.current115_metadata_review_scope import _read_fd
        return _read_fd(fd,16384)
    finally:os.close(fd)

def run(root,project,db,sql,dc,creds,profile,check):
    need(os.getenv("SMARTON_PRODUCT_TEST_VISIBILITY_EMPTY_HOST_DISPOSABLE_ONLY")=="yes")
    # Only the CI-only fixed reviewed source pins are populated. Confirm
    # exact original independently reviewed closed host bytes otherwise.
    raw=Path(host.__file__).read_text()
    start=raw.index("REVIEWED_EMPTY_HOST_PINS=(");end=raw.index("\nPOLICY_FIELDS=",start)
    closed=raw[:start]+"REVIEWED_EMPTY_HOST_PINS=()"+raw[end:]
    check("empty_host_exact_closed_source_except_fixed_ci_pins",blob(closed.encode())==REVIEWED_CLOSED_HOST_BLOB and bool(host.REVIEWED_EMPTY_HOST_PINS))
    host.require_reviewed_empty_host()
    admin="smarton_admin";before=snapshot(sql,admin)
    archive=Path(os.environ["SMARTON_PROSPECTIVE_INSTALLER_SOURCE"])
    for source in compile_product_test_sources().values():sql(admin,source)
    sql(admin,compile_current_proof(archive))
    check("empty_host_generated_dormant_baseline_unchanged",snapshot(sql,admin)==before)
    # Independent root setup prepares synthetic operator policy (no customer
    # approval or authority); separate signer independently observes again.
    observed=host.observed_empty_scratch(root,project,db,sql,profile)
    operator_dir=root/"empty-visibility-operator";operator_dir.mkdir(mode=0o700)
    paths={name:operator_dir/name for name in ("policy.txt","private.bin","public.bin","config.txt","approval.txt","signature.bin")}
    try:
        key=Ed25519PrivateKey.generate()
        public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        secret=key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())
        write_once(paths["private.bin"],secret);del secret,key
        write_once(paths["public.bin"],public)
        scratch_sha=host.digest(host.canonical(asdict(observed)))
        policy=host.canonical(dict(purpose=host.OPERATOR_POLICY_PURPOSE,scratch_sha=scratch_sha,policy_map_sha=host.POLICY_MAP_SHA,
            install_sha=observed.install_sha,retire_sha=observed.retire_sha,operator_actor="synthetic-independent-empty-visibility-operator",
            operator_max_until=int(time.time())+120,signing_public_sha=host.digest(public)))
        write_once(paths["policy.txt"],policy)
        config=host.canonical(dict(purpose=CONFIG_PURPOSE,root=str(root),project=project,container_id=db,archive=str(archive),
            output_dir=str(operator_dir),policy_sha=host.digest(policy),public_sha=host.digest(public)))
        write_once(paths["config.txt"],config)
        fds=[os.open(paths[n],os.O_RDONLY|os.O_NOFOLLOW) for n in ("config.txt","policy.txt","private.bin")]
        try:
            # Private synthetic key FD is passed only to independent signer
            # process, never to the install/retire host function.
            result=subprocess.run([sys.executable,"-B",str(SIGNER),"--config-fd",str(fds[0]),
                "--policy-fd",str(fds[1]),"--private-fd",str(fds[2]),"--config-sha",host.digest(config)],
                pass_fds=tuple(fds),capture_output=True,timeout=30)
            need(result.returncode==0 and result.stdout.decode().splitlines()==["INDEPENDENT_EMPTY_VISIBILITY_OPERATOR_SIGNATURE_ISSUED"])
        finally:
            for fd in fds:os.close(fd)
            paths["private.bin"].unlink(missing_ok=True);paths["config.txt"].unlink(missing_ok=True)
        check("empty_host_independent_operator_signed_and_private_retired",not paths["private.bin"].exists())
        approval_sha=host.digest(read_protected(paths["approval.txt"]))
        fds=[os.open(paths[n],os.O_RDONLY|os.O_NOFOLLOW) for n in ("policy.txt","approval.txt","signature.bin","public.bin")]
        try:
            catalogue_sha=host.install_retire_empty(root,project,db,sql,profile,policy_fd=fds[0],approval_fd=fds[1],signature_fd=fds[2],public_fd=fds[3],
                expected_policy_sha=host.digest(policy),expected_approval_sha=approval_sha,expected_public_sha=host.digest(public),check=check)
        finally:
            for fd in fds:os.close(fd)
        check("empty_host_actual_measured_inventory_not_authority",host.hexn(catalogue_sha,64) and host.empty_state(sql))
        print(json.dumps(dict(empty_visibility_measurement_only=True,policy_inventory_sha=catalogue_sha,policy_map_sha=host.POLICY_MAP_SHA,
            actual_scope=False,actual_identity=False,receipt=False,enrollment=False,epoch=False,provider=False,production=False),sort_keys=True),flush=True)
    finally:
        for p in paths.values():p.unlink(missing_ok=True)
        operator_dir.rmdir()
        check("empty_host_independent_operator_artifacts_destroyed",not operator_dir.exists())
    check("empty_host_final_original_catalogue",snapshot(sql,admin)==before)
    print("ACTUAL_ARCHIVED_PG16_PROTECTED_EMPTY_VISIBILITY_INSTALL_RETIRE_NO_AUTHORITY",flush=True)
if __name__=="__main__":main(run)
