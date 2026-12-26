"""Dormant final reviewer exact read-only witness.

No preliminary child origin, caller identity object, old durable receipt or
retired Strict39 result can authorize final decision. New final transport
must independently observe the expanded auth-only topology.
"""
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
import json,os,re,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,need,parse
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as child
from tests.deploy import current115_product_test_post_start_a01_native_observer as native
from tests.deploy.current115_product_test_phase2_child_runtime_locator import ChildRetirementObservation
from tests.deploy.current115_product_test_reviewer_native import ReviewerPolicy,InitialIdentityObservation,observe_initial_identity

LOCATOR="final-reviewer-live-public.json"
LOCATOR_FIELDS=frozenset(("purpose","binding_sha","phase1_commitment","native_token","scope_sha","app_id","app_image_id","session_sha","browser_pid","browser_startticks","browser_uid","browser_gid","plan_sha","plan_dev","plan_ino","browser_dir_dev","browser_dir_ino"))
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FINAL_LIVE_REVIEWER_PUBLIC_LOCATOR_V1"

@dataclass(frozen=True,slots=True,repr=False)
class FinalReviewerWitness:
    phase1_commitment:str
    approval_sha:str
    scope_sha:str
    commitment:str
    preliminary_public_sha:str
    preliminary_spki_sha:str
    expires_at:int
    execution_authorized:bool=False

def gate():
    # Dedicated independent final host profile, live expanded topology and
    # retained history observation not yet reviewed. No real reads.
    need(False)

def _read_public_locator(origin):
    gate()
    need(type(origin) is profile.FinalOrigin and origin.execution_authorized is False)
    work=origin.work;fd=origin.fds[2]
    need(profile.common._scope_fd(fd)==(work.path,(work.dev,work.ino)))
    a=os.stat(LOCATOR,dir_fd=fd,follow_symlinks=False)
    readfd=os.open(LOCATOR,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    try:
        ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        b=os.fstat(readfd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=8192 and ident(a)==ident(b))
        raw=os.pread(readfd,8193,0)
        need(len(raw)==a.st_size and ident(a)==ident(os.fstat(readfd))==ident(os.stat(LOCATOR,dir_fd=fd,follow_symlinks=False)))
    finally:os.close(readfd)
    need(profile.common._scope_fd(fd)==(work.path,(work.dev,work.ino)))
    return parse(raw,digest(raw),LOCATOR_FIELDS)

def _observe_browser(v,root):
    # Exact live kernel identity, fixed plan, nonsecret hash only. The
    # independently retained final browser event must also be checked by
    # the final host; a protected locator alone is never event provenance.
    gate();pid=v["browser_pid"];uid=v["browser_uid"];gid=v["browser_gid"]
    need(all(type(x) is int and x>0 for x in (pid,uid,gid,v["browser_startticks"],v["plan_dev"],v["plan_ino"],v["browser_dir_dev"],v["browser_dir_ino"])))
    need(uid!=65534 and re.fullmatch(r"[a-f0-9]{64}",v["plan_sha"]) is not None)
    d=Path("/tmp")/(root.name+"-browser");plan=d/"reviewer-plan.json"
    a=d.lstat();b=plan.lstat()
    need(d.resolve()==d and plan.resolve()==plan and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,gid,0o750,v["browser_dir_dev"],v["browser_dir_ino"]))
    need(stat.S_ISREG(b.st_mode) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode),b.st_nlink,b.st_dev,b.st_ino)==(0,gid,0o440,1,v["plan_dev"],v["plan_ino"]) and 0<b.st_size<=4096)
    fd=os.open(plan,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        identity=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(identity(os.fstat(fd))==identity(b))
        raw=os.pread(fd,4097,0);need(len(raw)==b.st_size and digest(raw)==v["plan_sha"] and identity(os.fstat(fd))==identity(b)==identity(plan.lstat()))
    finally:os.close(fd)
    p=Path("/proc")/str(pid);first=profile.common._proc_stat((p/"stat").read_bytes(),pid)
    need(first[1]==v["browser_startticks"])
    status=(p/"status").read_text().splitlines()
    for name,want in (("Uid:",uid),("Gid:",gid)):
        rows=[x.split()[1:] for x in status if x.startswith(name)];need(rows==[[str(want)]*4])
    browser=profile.ROOT/"tests/deploy/current115_product_test_reviewer_initial_browser_child.py"
    import sys
    need((p/"cmdline").read_bytes()==b"\0".join(os.fsencode(x) for x in (sys.executable,"-B",str(browser),str(plan),v["plan_sha"]))+b"\0")
    need(profile.common._proc_stat((p/"stat").read_bytes(),pid)==first and identity(plan.lstat())==identity(b) and (d.lstat().st_dev,d.lstat().st_ino)==(a.st_dev,a.st_ino))
    return (pid,first[1],uid,gid,a.st_dev,a.st_ino,b.st_dev,b.st_ino,v["plan_sha"])

def _observe_transport_and_current(origin):
    """Only future fixed independent final host implementation.
    Must independently retain old history, measure restored original state
    with new auth-only peers, verify full actual native live transport and
    exact independent browser event. No caller transport accepted.
    """
    gate();need(False)

def browser_event_sha(session_sha):
    from tests.deploy.current115_product_test_reviewer_initial_browser_child import EVENT
    need(type(session_sha) is str and re.fullmatch(r"[a-f0-9]{64}",session_sha) is not None)
    return digest(EVENT+session_sha.encode("ascii")+b"\n")

def observe_final_reviewer_session(work_fd,intent_fd,intent_pin_fd):
    gate();origin,intent=profile.observe_final_intent(work_fd,intent_fd,intent_pin_fd)
    retired,transport,event_sha=_observe_transport_and_current(origin)
    need(type(retired) is ChildRetirementObservation and retired.execution_authorized is False and retired.phase1.execution_authorized is False)
    need(type(transport) is native.LiveReviewerTransportObservation and transport.execution_authorized is False and type(transport.issuer) is native.NativeIssuerObservation and transport.issuer.execution_authorized is False)
    v=_read_public_locator(origin)
    need(v["purpose"]==PURPOSE and (v["binding_sha"],v["phase1_commitment"],v["scope_sha"],v["app_id"],v["app_image_id"])==(retired.binding_sha,retired.phase1.commitment,transport.scope_sha,transport.app_id,transport.app_image_id))
    need(re.fullmatch(r"[a-f0-9]{12}",v["native_token"]) is not None and re.fullmatch(r"[a-f0-9]{64}",v["session_sha"]) is not None)
    need(event_sha==browser_event_sha(v["session_sha"]))
    root=Path("/tmp")/("smarton-product-native-"+v["native_token"]);dir=root/"phase2-reviewer";state=root/"phase2-reviewer-state"
    need(dir.resolve()==dir and state.resolve()==state and (dir.lstat().st_dev,dir.lstat().st_ino)==transport.material_inode and (state.lstat().st_dev,state.lstat().st_ino)==transport.state_inode)
    # Only public mounted scope, signature and public key read; no private
    # key, client secret or raw native credential leaves the actual reader.
    public=native._read_fixed_group_file(dir/"identity-public.key",65534,32)
    raw=native._read_fixed_group_file(dir/"scope.json",65534,8192)
    sig=native._read_fixed_group_file(dir/"scope.sig",65534,64)
    need(len(public)==32 and len(sig)==64 and (digest(public),digest(raw))==(transport.identity_public_sha,transport.scope_sha))
    key=Ed25519PublicKey.from_public_bytes(public);key.verify(sig,child.DOMAIN+raw)
    scope=parse(raw,digest(raw),child.FIELDS)
    need(scope["purpose"]==child.PURPOSE and scope["identity_instruction_sha"]==transport.identity_instruction_sha and scope["public_sha"]==transport.identity_public_sha and scope["execution_authorized"] is False and scope["identity_only"] is True and scope["reviewer_consent"] is False)
    need((scope["binding_sha"],scope["scratch_sha"],scope["phase1_commitment"],scope["retirement_sha"],scope["original_deadline_us"],scope["fresh_identity_approval_sha"],scope["fresh_native_key_policy_sha"])==(retired.binding_sha,retired.scratch_sha,retired.phase1.commitment,retired.retirement_sha,retired.phase1.deadline_us,transport.issuer.approval.digest,transport.issuer.native_key_policy_sha))
    keys=child._keys(canonical(dict(transport.issuer.public_keys)))
    need(type(scope["expires_at"]) is int and int(time.time())<scope["expires_at"]<=transport.issuer.expires_at)
    policy=ReviewerPolicy(transport.scope_sha,scope["fresh_reviewer_policy_sha"],scope["tenant"],scope["reviewer_actor"],scope["external_sub"],scope["expires_at"],MappingProxyType(keys))
    browser=_observe_browser(v,root);p=state/"initial.sqlite";a=p.lstat();inode=(a.st_dev,a.st_ino)
    identity=observe_initial_identity(p,policy,v["session_sha"],file_identity=inode,now=int(time.time()))
    need(type(identity) is InitialIdentityObservation and (identity.binding_sha,identity.policy_sha,identity.session_sha)==(transport.scope_sha,policy.identity_policy_sha,v["session_sha"]) and int(time.time())<identity.expires_at<=min(policy.expires_at,intent.expires_at) and identity.expires_at*1000000<=retired.phase1.deadline_us)
    need(_observe_transport_and_current(origin)==(retired,transport,event_sha) and _read_public_locator(origin)==v and _observe_browser(v,root)==browser)
    need(observe_initial_identity(p,policy,v["session_sha"],file_identity=inode,now=int(time.time()))==identity and profile.observe_final_intent(work_fd,intent_fd,intent_pin_fd)==(origin,intent))
    commitment=digest(canonical(dict(purpose="SMARTON_POST_START_A01_FINAL_REVIEWER_WITNESS_V1",binding_sha=retired.binding_sha,phase1_commitment=retired.phase1.commitment,retirement_sha=retired.retirement_sha,approval_sha=transport.issuer.approval.digest,scope_sha=transport.scope_sha,policy_sha=identity.policy_sha,session_sha=identity.session_sha,nonce_sha=identity.nonce_sha,browser=browser,event_sha=event_sha,expires_at=identity.expires_at)))
    return FinalReviewerWitness(retired.phase1.commitment,transport.issuer.approval.digest,transport.scope_sha,commitment,digest(public),digest(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)),identity.expires_at)
