"""Independent synthetic EMPTY operator subprocess; CI-only review source.

Receives only protected configuration/policy/private-key FDs. Independently
reconstructs the actual isolated empty scratch and signs exact descriptor.
No host installation, permission, scope, receipt or credential/provider.
"""
import argparse,json,os,stat,sys,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_visibility_host import (
 EMPTY_PURPOSE,OPERATOR_POLICY_PURPOSE,SIG_DOMAIN,POLICY_FIELDS,POLICY_MAP_SHA,
 canonical,digest,parse,need,hexn,observed_empty_scratch,require_reviewed_empty_host,
)
from customer_prospective115_host_compose_ci import cmd
from dataclasses import asdict
CONFIG_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_VISIBILITY_EMPTY_OPERATOR_PROCESS_V1"
CONFIG_FIELDS=frozenset(("purpose","root","project","container_id","archive","output_dir","policy_sha","public_sha"))

def write_once(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    try:
        with os.fdopen(fd,"wb",closefd=True) as out:out.write(raw);out.flush();os.fsync(out.fileno())
    except Exception:raise

def main():
    require_reviewed_empty_host()
    parser=argparse.ArgumentParser()
    parser.add_argument("--config-fd",type=int,required=True);parser.add_argument("--policy-fd",type=int,required=True)
    parser.add_argument("--private-fd",type=int,required=True);parser.add_argument("--config-sha",required=True)
    args=parser.parse_args()
    c=parse(_read_fd(args.config_fd,8192),args.config_sha,CONFIG_FIELDS)
    need(c["purpose"]==CONFIG_PURPOSE and hexn(c["policy_sha"],64) and hexn(c["public_sha"],64))
    root=Path(c["root"]);out=Path(c["output_dir"]);archive=Path(c["archive"])
    need(root.is_absolute() and out==root/"empty-visibility-operator" and out.resolve()==out and archive.is_absolute())
    st=out.lstat();need(stat.S_ISDIR(st.st_mode) and not out.is_symlink() and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,0,0o700))
    need(str(archive)==os.environ["SMARTON_PROSPECTIVE_INSTALLER_SOURCE"])
    sys.path.insert(0,str(archive))
    from deploy.smarton import customer_strategy_openai_a14_corrected_dormant_install_review as profile
    db=c["container_id"]
    def sql(actor,q):
        need(actor=="smarton_admin")
        return cmd("docker","exec","-u","postgres",db,"psql","-XAtw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U",actor,"-c",q).decode().strip()
    # Independent operator process observes its own actual local peer scratch,
    # not a host-provided witness dict or synthetic authority record.
    observed=observed_empty_scratch(root,c["project"],db,sql,profile)
    p=parse(_read_fd(args.policy_fd,8192),c["policy_sha"],POLICY_FIELDS)
    scratch=asdict(observed);scratch_sha=digest(canonical(scratch));now=int(time.time())
    need(p["purpose"]==OPERATOR_POLICY_PURPOSE and p["scratch_sha"]==scratch_sha and p["policy_map_sha"]==POLICY_MAP_SHA)
    need((p["install_sha"],p["retire_sha"],p["signing_public_sha"])==(observed.install_sha,observed.retire_sha,c["public_sha"]))
    need(type(p["operator_max_until"]) is int and now+15<p["operator_max_until"]<=now+600)
    key=Ed25519PrivateKey.from_private_bytes(_read_fd(args.private_fd,32))
    public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    need(digest(public)==c["public_sha"])
    raw=canonical(dict(purpose=EMPTY_PURPOSE,scratch=scratch,scratch_sha=scratch_sha,
        policy_map_sha=POLICY_MAP_SHA,install_sha=observed.install_sha,retire_sha=observed.retire_sha,
        operator_actor=p["operator_actor"],operator_until=min(p["operator_max_until"],now+90),empty_only=True,
        visibility_authorized=False,scope_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False))
    write_once(out/"approval.txt",raw);write_once(out/"signature.bin",key.sign(SIG_DOMAIN+raw))
    print("INDEPENDENT_EMPTY_VISIBILITY_OPERATOR_SIGNATURE_ISSUED",flush=True)
if __name__=="__main__":main()
