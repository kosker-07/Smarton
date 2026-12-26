"""Dormant strict40 independent child preliminary identity-only custody adapter.

Actual historical/public observations stay inside one dedicated child. No
parent LiveContext, native dictionary, session, old private key or caller
hash provides authority. Actual observer/lock/issuer gates are HOLD.
"""
from dataclasses import dataclass
from pathlib import Path
from ipaddress import IPv4Network
from contextlib import contextmanager
import fcntl,json,os,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from internal.runtime.current115_metadata_review_scope import _read_fd
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,parse_approval
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,hexn,need
from tests.deploy.current115_product_test_native_scratch import protected_read
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
from tests.deploy.current115_product_test_post_start_a01_identity import FreshPolicyMetadata,IDENTITY_PURPOSE
from tests.deploy.current115_product_test_old_public_custody import require_new_public_disjoint
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody
from tests.deploy import current115_product_test_post_start_a01_identity_custody_operations as ops
from tests.deploy import current115_product_test_post_start_a01_identity_custody_lock as lock
from tests.deploy import current115_product_test_post_start_a01_identity_provenance as provenance
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as native

REVIEWED_STRICT40_CHILD_CUSTODY_PINS=(
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("tests/deploy/current115_product_test_old_public_custody.py","de4949163897116789cfa3717574079ae8abec25"),
    ("tests/deploy/current115_product_test_post_start_a01.py","94344301abc0b722661c4369bab986f86023989a"),
    ("tests/deploy/current115_product_test_post_start_a01_identity.py","27eb1a2d691d553d9913797a070f5af506385669"),
    ("tests/deploy/current115_product_test_post_start_a01_identity_custody.py","d6659998ccd93d915cf0f8367f5a3b22bab222e3"),
    ("tests/deploy/current115_product_test_post_start_a01_identity_custody_lock.py","f3e6a9158f70623731cc3117b46696e080e00784"),
    ("tests/deploy/current115_product_test_post_start_a01_identity_custody_operations.py","0f7ef299bde24660f332d3495318c56f70c8d27b"),
    ("tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","6410d32ceb5c3c1b5662a53d9342c23ef0ed31a2"),
)

def _reviewed_leaf_sources():
    from hashlib import sha1
    from pathlib import Path
    import re
    root=Path(__file__).resolve().parents[2]
    pins=REVIEWED_STRICT40_CHILD_CUSTODY_PINS
    required=frozenset(["internal/runtime/current115_metadata_review_scope.py","tests/deploy/current115_product_test_old_public_custody.py","tests/deploy/current115_product_test_post_start_a01.py","tests/deploy/current115_product_test_post_start_a01_identity.py","tests/deploy/current115_product_test_post_start_a01_identity_custody.py","tests/deploy/current115_product_test_post_start_a01_identity_custody_lock.py","tests/deploy/current115_product_test_post_start_a01_identity_custody_operations.py","tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py"])
    need(type(pins) is tuple and len(pins)==len(required) and all(type(x) is tuple and len(x)==2 and type(x[0]) is type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==required and tuple(sorted(pins))==pins)
    for name,want in pins:
        p=root/name;need(p.is_file() and not p.is_symlink() and p.resolve()==p)
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def gate():
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("child",))
    _reviewed_leaf_sources()

@dataclass(frozen=True,slots=True,repr=False)
class OldIdentityPublicPolicy:
    approval_sha:str
    realm_sha:str
    cluster:str
    issuer_ca_sha:str
    issuer_cert_sha:str
    customer_sub:str
    reviewer_sub:str
    public_spki:tuple
    execution_authorized:bool=False

def capture_old_public_policy(work_fd,history,old_live):
    """Actual fixed old approved public record before retirement only."""
    gate()
    from tests.deploy.current115_product_test_phase2_public_history import PublicHistory
    from tests.deploy.current115_product_test_phase2_old_native_live_observer import OldNativeLivePublicObservation
    from tests.deploy.current115_product_test_phase2_child_runtime_locator import _resolve_work,_verified_scope
    from tests.deploy.current115_product_test_phase2_preliminary_observer import require_preliminary_child_origin
    require_preliminary_child_origin(stages=(1,),work_fd=work_fd)
    need(type(history) is PublicHistory and history.execution_authorized is False and type(old_live) is OldNativeLivePublicObservation and old_live.execution_authorized is False)
    work=_resolve_work(work_fd);b,_,_,_=_verified_scope(work,history)
    root=Path("/tmp")/("smarton-product-native-"+history.native_locator[0]);a=root.lstat()
    need(root.resolve()==root and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and (a.st_dev,a.st_ino)==history.native_public.work_inode==old_live.work_inode)
    raw=protected_read(root/"approved-precursor.json",16384)
    approval=parse_approval(raw,expected_sha=history.native_public.approval_sha,now=int(time.time()));v=approval.record()
    need(approval.digest==old_live.approval_sha==b["identity_approval_sha"] and history.native_public.dual_policy_sha==old_live.dual_policy_sha==b["native_key_policy_sha"])
    need(history.native_public.public_spki==old_live.public_spki and history.native_public.public_map_sha==old_live.public_map_sha)
    need((v["tenant"],v["actors"],v["customer_external_sub"],v["reviewer_external_sub"])==(b["tenant"],b["actors"],b["customer_external_sub"],b["reviewer_external_sub"]))
    need((v["identity_db_cluster"],v["issuer_ca_sha"],v["issuer_cert_sha"])==(old_live.identity_db_cluster,old_live.issuer_ca_sha,old_live.issuer_cert_sha))
    need(protected_read(root/"approved-precursor.json",16384)==raw and int(time.time())<v["expires_at"])
    z=root.lstat();need((a.st_dev,a.st_ino,a.st_uid,a.st_gid,a.st_mode)==(z.st_dev,z.st_ino,z.st_uid,z.st_gid,z.st_mode))
    return OldIdentityPublicPolicy(approval.digest,v["realm_sha"],v["identity_db_cluster"],v["issuer_ca_sha"],v["issuer_cert_sha"],v["customer_external_sub"],v["reviewer_external_sub"],old_live.public_spki)

def _policy_reference(b,phase,old,issuer,retired,now):
    """Pure exact metadata derivation. Caller-shaped values prove nothing."""
    from tests.deploy.current115_product_test_post_start_a01_native_observer import NativeIssuerObservation
    need(type(phase) is PhaseOne and phase.execution_authorized is False and type(old) is OldIdentityPublicPolicy and old.execution_authorized is False)
    need(type(issuer) is NativeIssuerObservation and issuer.execution_authorized is False and type(issuer.approval) is NativePrecursorApproval)
    approval=issuer.approval;v=approval.record()
    need(digest(approval.raw)==approval.digest and approval.digest!=old.approval_sha==b["identity_approval_sha"])
    need((v["tenant"],v["actors"])==(b["tenant"],b["actors"]) and (old.customer_sub,old.reviewer_sub)==(b["customer_external_sub"],b["reviewer_external_sub"]))
    need(v["identity_db_cluster"]!=old.cluster and v["realm_sha"]!=old.realm_sha and v["issuer_ca_sha"]!=old.issuer_ca_sha and v["issuer_cert_sha"]!=old.issuer_cert_sha)
    need(len({v["customer_external_sub"],v["reviewer_external_sub"]})==2 and not ({v["customer_external_sub"],v["reviewer_external_sub"]}&{old.customer_sub,old.reviewer_sub}))
    key_map=provenance._exact_pairs(issuer.public_keys);keys=native._keys(canonical(key_map));public=native._public(keys)
    need(public==provenance._exact_pairs(issuer.public_spki) and native.native_key_policy(approval,keys)==issuer.native_key_policy_sha)
    old_spki=provenance._exact_pairs(old.public_spki)
    old_dual=dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1",approval_sha=old.approval_sha,issuer=native.ISSUER,audiences=[native.CUSTOMER_AUDIENCE,native.AUDIENCE],subjects=[old.customer_sub,old.reviewer_sub],public=old_spki)
    need(digest(canonical(old_dual))==b["native_key_policy_sha"] and issuer.native_key_policy_sha!=b["native_key_policy_sha"] and not set(public)&set(old_spki) and not set(public.values())&set(old_spki.values()))
    until=v["expires_at"];need(type(now) is int and type(until) is int and now<until<=now+120 and until==issuer.expires_at and until*1000000<=phase.deadline_us)
    p=dict(purpose=IDENTITY_PURPOSE,binding_sha=phase.binding_sha,phase1_commitment=phase.commitment,original_deadline_us=phase.deadline_us,a01_job=phase.a01_job,generation=0,approval_sha=approval.digest,issuer=native.ISSUER,audience=native.AUDIENCE,tenant=b["tenant"],reviewer_actor=b["actors"]["metadata_reviewer_actor"],external_sub=v["reviewer_external_sub"],public=public,expires_at=until,identity_only=True,consent=False)
    policy=FreshPolicyMetadata(digest(canonical(p)),p["reviewer_actor"],p["external_sub"],until)
    common=dict(binding_sha=phase.binding_sha,scratch_sha=retired.scratch_sha,phase1_commitment=phase.commitment,retirement_sha=retired.retirement_sha,phase1_permit_sha=retired.history.public.owner_permission_sha,original_deadline_us=phase.deadline_us,a01_job=phase.a01_job,generation=0,tenant=b["tenant"],actor_map=b["actors"],reviewer_actor=policy.reviewer_actor,external_sub=policy.external_sub,fresh_identity_approval_sha=approval.digest,fresh_native_key_policy_sha=issuer.native_key_policy_sha,fresh_reviewer_policy_sha=policy.commitment,issuer=native.ISSUER,audience=native.AUDIENCE)
    need(set(common)==set(custody.SCOPE_REFERENCE_FIELDS) and custody.OPERATOR not in b["actors"].values())
    return policy,canonical(common)

def observe_child_before(work_fd,retired,old,intent_fd,intent_pin_fd):
    gate()
    from tests.deploy.current115_product_test_phase2_child_runtime_locator import ChildRetirementObservation,_resolve_work,_verified_scope
    from tests.deploy.current115_product_test_phase2_preliminary_child_observers import observe_preliminary_independent_issuer
    from tests.deploy.current115_product_test_phase2_strict40_native_observation import IndependentIssuerCurrentObservation
    from tests.deploy.current115_product_test_phase2_preliminary_observer import require_preliminary_child_origin
    need(type(retired) is ChildRetirementObservation and retired.execution_authorized is False and type(old) is OldIdentityPublicPolicy and old.execution_authorized is False)
    need(old.approval_sha==retired.history.native_public.approval_sha and old.public_spki==retired.history.native_public.public_spki)
    work=_resolve_work(work_fd);need(work==retired.work)
    b,sc,_,_=_verified_scope(work,retired.history)
    intent=provenance.read_reviewed_intent_fds(intent_fd,intent_pin_fd)
    observed=observe_preliminary_independent_issuer(work_fd,retired)
    need(type(observed) is IndependentIssuerCurrentObservation and observed.execution_authorized is False and observed.current==retired)
    current,issuer=observed.current,observed.issuer
    old_ids={v for k,n,v in current.pre.native_resources if k in ("container","network","volume")}|{v for n,v in current.pre.old_business_containers}
    live_ids={issuer.db_id,issuer.issuer_id,issuer.db_network_id,issuer.ui_network_id,issuer.identity_volume}
    need(len(live_ids)==5 and not live_ids&(old_ids|{sc["target_container_id"],sc["source_container_id"],sc["network_id"],sc["target_volume"],sc["source_volume"]}))
    need(issuer.approval.record()["identity_db_cluster"]!=sc["cluster_identifier"])
    business=IPv4Network(sc["private_cidr"],strict=True);db=IPv4Network(issuer.db_cidr,strict=True);ui=IPv4Network(issuer.ui_cidr,strict=True)
    need(not business.overlaps(db) and not business.overlaps(ui) and not db.overlaps(ui))
    policy,common=_policy_reference(b,current.phase1,old,issuer,current,int(time.time()))
    # All work/intent reads preceded the inner actual current/issuer/current.
    # Only pure policy derivation followed; no intervening mutable operation.
    need(int(time.time())<min(policy.expires_at,intent.expires_at));require_preliminary_child_origin(stages=(3,4),work_fd=work_fd)
    return provenance.BeforeInstructionObservation(intent,current.phase1,issuer,policy,common,custody.scope_reference_sha(json.loads(common)))

def _work(work_fd,retired):
    from tests.deploy.current115_product_test_phase2_child_runtime_locator import _resolve_work
    work=_resolve_work(work_fd);need(work==retired.work)
    return ops.DirectoryIdentity(work.path,*work.inode)

def _lock_work(work_fd,retired):
    work=_work(work_fd,retired)
    return lock.LockWork(work.path,work.dev,work.ino,retired.binding_sha,retired.scratch_sha)

def prepare_child_lock(work_fd,retired):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import require_preliminary_child_origin
    require_preliminary_child_origin(stages=(3,),work_fd=work_fd)
    from tests.deploy.current115_product_test_phase2_preliminary_child_observers import verify_preliminary_child_current_again
    need(verify_preliminary_child_current_again(work_fd,retired)==retired)
    work=_lock_work(work_fd,retired)
    with lock._work_fd(work) as fd:
        need(not (lock.NAMES|{"phase.lock"})&set(os.listdir(fd)))
        raw=lock._lock_payload(work);ident=lock._write_once_at(work,fd,lock.LOCK_NAME,raw)
        lock._write_once_at(work,fd,lock.PIN_NAME,lock._pin_payload(work,ident,raw))
        lease=lock._open_bound(work,fd)
        try:lock._assert_identity(lease)
        finally:os.close(lease.lock_fd)

@contextmanager
def _hold(work_fd,retired):
    gate();need(lock._HELD_OPERATION.get() is None)
    work=_lock_work(work_fd,retired)
    with lock._work_fd(work) as fd:
        lease=lock._open_bound(work,fd);acquired=False;token=None
        try:
            lock._assert_identity(lease)
            try:fcntl.flock(lease.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:raise ValueError("child preliminary operation lock HOLD") from None
            acquired=True;token=lock._HELD_OPERATION.set(lease);lock.assert_current(lease)
            try:yield lease
            finally:lock.assert_current(lease)
        finally:
            try:
                if token is not None:lock._HELD_OPERATION.reset(token)
            finally:
                try:
                    if acquired:fcntl.flock(lease.lock_fd,fcntl.LOCK_UN)
                finally:os.close(lease.lock_fd)

def _owner_raw(work,owned,retired,before):
    return canonical(dict(purpose=ops.OWNER_PURPOSE,binding_sha=retired.binding_sha,scratch_sha=retired.scratch_sha,intent_sha=before.intent.intent_sha,recipe_sha=before.intent.recipe_sha,scope_commitment_sha=before.scope_commitment_sha,work_dev=work.dev,work_ino=work.ino,custody_dev=owned.dev,custody_ino=owned.ino))

def _owned_historical(work,retired):
    # Expiry-independent exact owner/work/custody link; no new authority.
    # This must precede any fresh observation that could fail on expiry.
    with ops._dir_fd(work) as fd:
        raw=ops._read_at(work,fd,ops.OWNER_RECORD,8192);v=custody._record(raw,digest(raw),ops.OWNER_FIELDS)
        prepare=ops._read_at(work,fd,provenance.PREPARE_MARKER_NAME,8192)
    need(v["purpose"]==ops.OWNER_PURPOSE and (v["binding_sha"],v["scratch_sha"])==(retired.binding_sha,retired.scratch_sha))
    need(all(hexn(v[k],64) for k in ("intent_sha","recipe_sha","scope_commitment_sha")))
    need(all(type(v[k]) is int and v[k]>=0 for k in ("work_dev","work_ino","custody_dev","custody_ino")) and (v["work_dev"],v["work_ino"])==(work.dev,work.ino))
    need(prepare==canonical(dict(purpose=custody.PREPARE_BURN_PURPOSE,intent_sha=v["intent_sha"],reviewed_recipe_sha=v["recipe_sha"],scope_commitment_sha=v["scope_commitment_sha"])))
    owned=ops._directory(custody.CUSTODY);need((owned.dev,owned.ino)==(v["custody_dev"],v["custody_ino"]))
    return owned,raw

def _unsigned_instruction(before,public_sha,until,now):
    common=json.loads(before.scope_reference);need(custody.scope_reference_sha(common)==before.scope_commitment_sha)
    raw=canonical(dict(purpose=native.INSTRUCTION_PURPOSE,action=native.INSTRUCTION_ACTION,public_sha=public_sha,**common,independent_authorizer_actor=custody.OPERATOR,expires_at=until,fixture_only=True,identity_only=True,**{k:False for k in custody.FALSE_FLAGS}))
    custody._instruction(raw,intent=before.intent,expected_scope_sha=before.scope_commitment_sha,public_sha=public_sha,key_until=until,now=now)
    return raw

def prepare_and_issue_child_instruction(work_fd,retired,old,intent_fd,intent_pin_fd):
    """Future one-shot actual child-only instruction; gate is hard HOLD."""
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import require_preliminary_child_origin
    require_preliminary_child_origin(stages=(3,),work_fd=work_fd)
    before=observe_child_before(work_fd,retired,old,intent_fd,intent_pin_fd)
    prepare_child_lock(work_fd,retired)
    with _hold(work_fd,retired) as lease:
        lock.assert_current(lease)
        need(observe_child_before(work_fd,retired,old,intent_fd,intent_pin_fd)==before)
        work=_work(work_fd,retired);need(not os.path.lexists(custody.CUSTODY))
        old_public=retired.history.public
        with ops._dir_fd(work) as fd:
            need(not ops._names(work,fd)&ops.WORK_NAMES)
            ops._write_at(work,fd,provenance.PREPARE_MARKER_NAME,custody._burn(custody.PREPARE_BURN_PURPOSE,intent=before.intent,scope_sha=before.scope_commitment_sha))
        owned=None;key=None;complete=False
        try:
            lock.assert_current(lease)
            custody.CUSTODY.mkdir(mode=0o700);owned=ops._directory(custody.CUSTODY)
            with ops._dir_fd(work) as fd:ops._write_at(work,fd,ops.OWNER_RECORD,_owner_raw(work,owned,retired,before))
            until=ops._key_expiry(before,int(time.time()))
            lock.assert_current(lease)
            # New preliminary key only after durable external prepare burn.
            key=Ed25519PrivateKey.generate();public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
            public_sha,spki=require_new_public_disjoint(old_public,public)
            raw_intent=_read_fd(intent_fd,8192)
            need(custody.validate_intent(raw_intent,expected_intent_sha=before.intent.intent_sha,expected_recipe_sha=before.intent.recipe_sha,now=int(time.time()))==before.intent)
            policy=canonical(dict(purpose=custody.KEY_PURPOSE,intent_sha=before.intent.intent_sha,reviewed_recipe_sha=before.intent.recipe_sha,scope_commitment_sha=before.scope_commitment_sha,old_public_inventory_sha=digest(canonical(old_public.fingerprints)),public_sha=public_sha,public_spki_sha=spki,expires_at=until))
            with ops._dir_fd(owned) as fd:
                need(not ops._names(owned,fd))
                for name,raw in (("intent.json",raw_intent),("key-policy.json",policy),("policy-key.pin",(digest(policy)+"\n").encode("ascii")),("identity-public.key",public)):
                    ops._write_at(owned,fd,name,raw)
                lock.assert_current(lease);ops._write_at(owned,fd,ops.PRIVATE,key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
            prepared=ops._inventory(work,owned,before,old_public);need(prepared.stage=="PREPARED")
            need(observe_child_before(work_fd,retired,old,intent_fd,intent_pin_fd)==before)
            lock.assert_current(lease);now=int(time.time());need(now<until)
            raw=_unsigned_instruction(before,public_sha,until,now);sha=digest(raw)
            with ops._dir_fd(owned) as fd:
                need(ops._names(owned,fd)==custody.PREPARED)
                ops._write_at(owned,fd,"instruction-attempt-once",custody._burn(custody.INSTRUCTION_BURN_PURPOSE,intent=before.intent,scope_sha=before.scope_commitment_sha,identity_instruction_sha=sha,public_sha=public_sha))
                need(int(time.time())<until);lock.assert_current(lease)
                sig=key.sign(native.INSTRUCTION_DOMAIN+raw);ops._verify_signature(public,native.INSTRUCTION_DOMAIN,raw,sig)
                lock.assert_current(lease);ops._write_at(owned,fd,"identity-instruction.json",raw);ops._write_at(owned,fd,"identity-instruction.sig",sig)
            lock.assert_current(lease);issued=ops._inventory(work,owned,before,old_public);custody.validate_transition(prepared,issued)
            need((issued.instruction_sha,issued.public_sha)==(sha,public_sha))
            complete=True
            return ops.PreliminaryInstructionPublication(sha,public_sha)
        finally:
            del key
            if not complete and owned is not None:
                lock.assert_current(lease);ops._retire_private(owned)
                lock.assert_current(lease);ops._retire_directory(owned)

def _stopped_scope(work_fd,retired,old,intent_fd,intent_pin_fd,work,owned,before):
    from tests.deploy.current115_product_test_phase2_preliminary_child_observers import observe_preliminary_stopped_reviewer
    from tests.deploy.current115_product_test_post_start_a01_native_observer import StoppedReviewerObservation
    from tests.deploy.current115_product_test_phase2_preliminary_child_observers import verify_preliminary_child_current_again
    old_public=retired.history.public;seen=ops._inventory(work,owned,before,old_public);need(seen.stage=="INSTRUCTION_ISSUED")
    with ops._dir_fd(owned) as fd:
        raw=ops._read_at(owned,fd,"identity-instruction.json",8192)
        sig=ops._read_at(owned,fd,"identity-instruction.sig",64);public=ops._read_at(owned,fd,"identity-public.key",32)
    need((digest(raw),digest(sig),digest(public))==(seen.instruction_sha,seen.instruction_signature_sha,seen.public_sha))
    ops._verify_signature(public,native.INSTRUCTION_DOMAIN,raw,sig)
    stopped=observe_preliminary_stopped_reviewer(work_fd,retired)
    need(type(stopped) is StoppedReviewerObservation and stopped.execution_authorized is False and stopped.issuer==before.issuer)
    need((stopped.identity_public_sha,stopped.identity_instruction_sha)==(seen.public_sha,seen.instruction_sha))
    need((stopped.ui_network_id,stopped.reviewer_ip,stopped.reviewer_ui_ca_sha,stopped.reviewer_ui_cert_sha)==(before.issuer.ui_network_id,before.issuer.reviewer_ip,before.issuer.reviewer_ui_ca_sha,before.issuer.reviewer_ui_cert_sha))
    need(verify_preliminary_child_current_again(work_fd,retired)==retired and ops._inventory(work,owned,before,old_public)==seen)
    ins=native._record(raw,native.INSTRUCTION_FIELDS);now=int(time.time())
    until=min(ins["expires_at"],before.fresh_policy.expires_at,before.intent.expires_at)
    need(now<until and until*1000000<=before.phase1.deadline_us)
    common=json.loads(before.scope_reference);need(custody.scope_reference_sha(common)==before.scope_commitment_sha)
    scope=canonical(dict(purpose=native.PURPOSE,identity_instruction_sha=seen.instruction_sha,public_sha=seen.public_sha,**common,independent_authorizer_actor=custody.OPERATOR,ui_network_id=stopped.ui_network_id,ui_cidr=before.issuer.ui_cidr,reviewer_ip=stopped.reviewer_ip,reviewer_app_id=stopped.app_id,reviewer_image_id=stopped.app_image_id,reviewer_ui_ca_sha=stopped.reviewer_ui_ca_sha,reviewer_ui_cert_sha=stopped.reviewer_ui_cert_sha,expires_at=until,fixture_only=True,identity_only=True,**{k:False for k in custody.FALSE_FLAGS}))
    custody._scope(scope,instruction=ins,instruction_sha=seen.instruction_sha,public_sha=seen.public_sha,now=now)
    return seen,raw,public,scope

def issue_child_stopped_scope(work_fd,retired,old,intent_fd,intent_pin_fd):
    """Future exact stopped-app identity-only seal, private retirement first."""
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import require_preliminary_child_origin
    require_preliminary_child_origin(stages=(4,),work_fd=work_fd)
    with _hold(work_fd,retired) as lease:
        lock.assert_current(lease)
        # Use child-owned actual protected owner record, not parent context.
        work=_work(work_fd,retired)
        owned,owner_raw=_owned_historical(work,retired);key=None;old_public=retired.history.public
        try:
            before=observe_child_before(work_fd,retired,old,intent_fd,intent_pin_fd)
            need(owner_raw==_owner_raw(work,owned,retired,before))
            issued,raw,public,scope=_stopped_scope(work_fd,retired,old,intent_fd,intent_pin_fd,work,owned,before)
            ins=native._record(raw,native.INSTRUCTION_FIELDS);now=int(time.time())
            v=custody._scope(scope,instruction=ins,instruction_sha=issued.instruction_sha,public_sha=issued.public_sha,now=now);scope_sha=digest(scope)
            lock.assert_current(lease)
            with ops._dir_fd(owned) as fd:
                need(ops._names(owned,fd)==custody.INSTRUCTION_ISSUED)
                key=Ed25519PrivateKey.from_private_bytes(ops._read_at(owned,fd,ops.PRIVATE,32))
                need(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)==public)
                ops._write_at(owned,fd,"scope-attempt-once",custody._burn(custody.SCOPE_BURN_PURPOSE,intent=before.intent,scope_sha=before.scope_commitment_sha,identity_instruction_sha=issued.instruction_sha,reviewer_scope_sha=scope_sha,public_sha=issued.public_sha))
                need(int(time.time())<v["expires_at"]);lock.assert_current(lease)
                sig=key.sign(native.DOMAIN+scope);ops._verify_signature(public,native.DOMAIN,scope,sig)
                lock.assert_current(lease);ops._write_at(owned,fd,"scope.json",scope);ops._write_at(owned,fd,"scope.sig",sig)
        finally:
            del key
            lock.assert_current(lease);ops._retire_private(owned)
        lock.assert_current(lease)
        with ops._dir_fd(owned) as fd:
            need(ops._names(owned,fd)==custody.SCOPE_SEALED-{"complete.pin"} and ops.PRIVATE not in ops._names(owned,fd))
            sig=ops._read_at(owned,fd,"scope.sig",64);need(ops._read_at(owned,fd,"scope.json",8192)==scope and int(time.time())<v["expires_at"])
            ops._verify_signature(public,native.DOMAIN,scope,sig)
            complete=custody._burn(custody.COMPLETE_PURPOSE,intent=before.intent,scope_sha=before.scope_commitment_sha,identity_instruction_sha=issued.instruction_sha,identity_instruction_signature_sha=issued.instruction_signature_sha,reviewer_scope_sha=scope_sha,reviewer_scope_signature_sha=digest(sig),public_sha=issued.public_sha)
            lock.assert_current(lease);ops._write_at(owned,fd,"complete.pin",complete)
        lock.assert_current(lease);sealed=ops._inventory(work,owned,before,old_public);custody.validate_transition(issued,sealed)
        need((sealed.instruction_sha,sealed.public_sha,sealed.scope_sha)==(issued.instruction_sha,issued.public_sha,scope_sha))
        return ops.PreliminaryScopePublication(sealed.instruction_sha,sealed.public_sha,sealed.scope_sha)

def retire_child_owned_custody(work_fd,retired):
    """Expiry-independent exact owned failure cleanup, no new permission.

    An absent path does not prove prior successful scope. Unknown/foreign
    owner, lock or inode remains HOLD for separately verified parent cleanup.
    """
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import require_preliminary_cleanup_child_origin
    require_preliminary_cleanup_child_origin(work_fd)
    if not os.path.lexists(custody.CUSTODY):return
    with _hold(work_fd,retired) as lease:
        lock.assert_current(lease)
        work=_work(work_fd,retired);owned,_=_owned_historical(work,retired)
        lock.assert_current(lease);ops._retire_private(owned)
        lock.assert_current(lease);ops._retire_directory(owned)
        need(not os.path.lexists(custody.CUSTODY))
