"""Dormant publisher for the resident final-stage exact synthetic source policy.

Only a separately approved protected projection is published. It is not
constructed from caller claims or fetched from actual public websites.
Independent publisher origin, real live phase witness and one-shot private
custody/retirement still need review; hard gate precedes reads and signing.
"""
import json,os,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy import current115_product_test_post_start_a01_final_source_policy as reader
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne,need
from tests.deploy.current115_product_test_post_start_a01_final_decision_custody import FinalIntent

def gate():
    # Independently pinned live publisher origin, immutable approved
    # projection FD pin, and single-use private custody absent.
    need(False)

def approved_projection(raw,*,approved_sha,binding,phase1,intent,until_cap,now):
    """Pure exact input validation only. Caller-provided hash is not approval.
    Actual publisher must obtain approved_sha independently in its origin.
    """
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and type(intent) is FinalIntent)
    need(phase1.binding_sha==binding.digest and phase1.execution_authorized is intent.execution_authorized is False)
    need(type(raw) is bytes and 0<len(raw)<=8192 and reader.digest(raw)==approved_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=reader._pairs)
    need(type(v) is dict and set(v)==reader.FIELDS and reader.canonical(v)==raw and v["purpose"]==reader.PURPOSE)
    need(v["fixture_only"] is True and v["execution_authorized"] is v["production_authorized"] is v["provider_authorized"] is False)
    need((v["binding_sha"],v["phase1_commitment"])==(binding.digest,phase1.commitment))
    need(type(now) is type(until_cap) is type(v["issued_at"]) is type(v["expires_at"]) is int)
    need(now-120<=v["issued_at"]<=now<v["expires_at"]<=min(until_cap,intent.expires_at,phase1.deadline_us//1000000,now+120))
    reader._material(v,binding,phase1,now)
    return raw

def _write_fixed(work_fd,name,raw):
    gate()
    need(name in reader.NAMES and type(raw) is bytes and 0<len(raw)<=8192)
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400,dir_fd=work_fd)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
        need(os.write(fd,raw)==len(raw));os.fsync(fd)
        b=os.fstat(fd);need((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) and b.st_size==len(raw))
        loc=os.stat(name,dir_fd=work_fd,follow_symlinks=False)
        need((loc.st_dev,loc.st_ino,loc.st_size)==(b.st_dev,b.st_ino,len(raw)))
    finally:os.close(fd)
    os.fsync(work_fd)

def publish(*,work_fd,approved_fd,private_fd,approved_sha,binding,phase1,intent,history,old_tls,until_cap):
    """Fixed future stage5 publisher, one-shot protected key only.
    No actual entry exists. On any failure the independently reviewed host
    must destroy private custody and discard scratch; do not retry/repair.
    """
    gate()
    from internal.runtime.current115_metadata_review_scope import _read_fd
    from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
    from tests.deploy.current115_product_test_post_start_a01_final_observer_profile import common
    origin=require_final_history_origin((5,),work_fd=work_fd)
    work=common._scope_fd(work_fd)
    need(all(n not in os.listdir(work_fd) for n in reader.NAMES))
    raw=_read_fd(approved_fd,8192)
    approved_projection(raw,approved_sha=approved_sha,binding=binding,phase1=phase1,intent=intent,until_cap=until_cap,now=int(time.time()))
    seed=_read_fd(private_fd,32);need(len(seed)==32)
    signer=Ed25519PrivateKey.from_private_bytes(seed)
    public=signer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    need(reader.digest(public)==intent.fresh_source_policy_public_sha and intent.fresh_source_policy_public_sha!=intent.fresh_auth_host_public_sha)
    reader.host._host_signer_disjoint(history,old_tls,public)
    need(require_final_history_origin((5,),work_fd=work_fd)==origin and common._scope_fd(work_fd)==work and _read_fd(approved_fd,8192)==raw)
    approved_projection(raw,approved_sha=approved_sha,binding=binding,phase1=phase1,intent=intent,until_cap=until_cap,now=int(time.time()))
    signature=signer.sign(reader.DOMAIN+raw)
    reader.verify_signed_source_policy(raw,signature,public,binding=binding,phase1=phase1,intent=intent,history=history,old_tls=old_tls,until_cap=until_cap,now=int(time.time()))
    # Private destruction and publication ownership must be established in the
    # independent host gate before this code can be activated.
    for name,content in zip(reader.NAMES,(raw,signature,public)):_write_fixed(work_fd,name,content)
    need(require_final_history_origin((5,),work_fd=work_fd)==origin and common._scope_fd(work_fd)==work)
    return reader.digest(raw)
