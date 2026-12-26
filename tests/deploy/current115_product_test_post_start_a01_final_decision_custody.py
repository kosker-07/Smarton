"""Dormant direct post-MFA final A01 decision metadata custody.

The final key is distinct from retired old and preliminary identity-only
keys. Future independent same-live observer must measure both actual fresh
identities and canonical retired/current/source-policy evidence itself.
No caller facts, actual authority, role/claim/launch/provider. Hard HOLD.
"""
from dataclasses import dataclass
from pathlib import Path
from contextlib import contextmanager
import fcntl,json,os,re,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,hexn,need,parse
from tests.deploy import current115_product_test_post_start_a01 as decision
from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation,require_new_public_disjoint
from tests.deploy import current115_product_test_post_start_a01_identity_custody_operations as primitives

CUSTODY=Path("/run/smarton-current115-product-test-post-start-a01-final-decision")
INTENT_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_FINAL_DECISION_ROOT_INTENT_V1"
INTENT_ACTION="RECORD_ONE_STARTED_A01_SYNTHETIC_DECISION_METADATA_ONLY"
OPERATOR="synthetic-independent-post-start-a01-final-fixture-authorizer"
OWNER_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FINAL_DECISION_OWNED_DIRECTORY_V1"
LOCK_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FINAL_DECISION_OPERATION_LOCK_V1"
PREPARE_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FINAL_DECISION_PREPARE_ATTEMPT_V1"
SIGN_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FINAL_DECISION_SIGN_ATTEMPT_V1"
COMPLETE_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FINAL_DECISION_COMPLETE_V1"
FALSE_FLAGS=("reviewer_consent","product_owner_authenticated","source_authorized","funding_authorized","claim_authorized","launch_authorized","role_activation_authorized","request_resubmission","start_authorized","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized","execution_authorized")
INTENT_FIELDS=frozenset(("purpose","action","reviewed_recipe_sha","fresh_auth_host_public_sha","fresh_source_policy_public_sha","independent_authorizer_actor","tenant","expires_at","fixture_only","metadata_only","generation","owner_cap_micro","roles",*FALSE_FLAGS))
WORK_BURN="phase2-final-a01-prepare-attempt-once"
WORK_OWNER="phase2-final-a01-custody-owner.json"
WORK_LOCK="phase2-final-a01-custody.lock"
PRIVATE="final-private.key"
KNOWN=frozenset(("intent.json","final-public.key",PRIVATE,"sign-attempt-once","decision.json","decision.sig","complete.pin"))
WORK_NAMES=frozenset((WORK_BURN,WORK_OWNER,WORK_LOCK))
OWNER_FIELDS=frozenset(("purpose","binding_sha","scratch_sha","scope_sha","intent_sha","recipe_sha","work_dev","work_ino","custody_dev","custody_ino","lock_dev","lock_ino","lock_sha"))

@dataclass(frozen=True,slots=True,repr=False)
class FinalIntent:
    sha:str
    recipe_sha:str
    expires_at:int
    fresh_auth_host_public_sha:str
    fresh_source_policy_public_sha:str
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class FinalObservedScope:
    # Shape alone is NOT actual provenance. Only the future fixed independent
    # same-child observer may create/use this from actual protected reads.
    intent:FinalIntent
    phase1:decision.PhaseOne
    scratch_sha:str
    actor_map:tuple
    old:OldPublicCustodyObservation
    retirement_sha:str
    preliminary_public_sha:str
    preliminary_spki_sha:str
    reviewer_sha:str
    reviewer_until:int
    customer_sha:str
    customer_until:int
    source_policy_sha:str
    source_policy_until:int
    work:primitives.DirectoryIdentity
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class FinalDecisionPublication:
    decision_sha:str
    public_sha:str
    execution_authorized:bool=False

def gate():
    # No reviewed independent same-live post-MFA final observer, final root
    # launcher intent/recipe, exact process exclusion or custody graph.
    need(False)

def validate_final_intent(raw,*,expected_sha,expected_recipe_sha,now):
    v=parse(raw,expected_sha,INTENT_FIELDS)
    need((v["purpose"],v["action"],v["independent_authorizer_actor"],v["tenant"])==(INTENT_PURPOSE,INTENT_ACTION,OPERATOR,"product-test-tenant"))
    need(v["fixture_only"] is True and v["metadata_only"] is True and all(v[k] is False for k in FALSE_FLAGS))
    need(type(v["generation"]) is int and v["generation"]==0 and type(v["owner_cap_micro"]) is int and v["owner_cap_micro"]==50000 and v["roles"]==sorted(decision.PHASE2_ROLES))
    need(hexn(expected_recipe_sha,64) and v["reviewed_recipe_sha"]==expected_recipe_sha and type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=now+900)
    # Root protected final intent precommits the independent fresh host
    # signer before staging; never infer trust from the mounted public key.
    pins=(expected_recipe_sha,v["fresh_auth_host_public_sha"],v["fresh_source_policy_public_sha"])
    need(all(hexn(x,64) for x in pins) and len(set(pins))==3)
    return FinalIntent(expected_sha,expected_recipe_sha,v["expires_at"],v["fresh_auth_host_public_sha"],v["fresh_source_policy_public_sha"])

def _scope_record(scope):
    need(type(scope) is FinalObservedScope and scope.execution_authorized is False and type(scope.intent) is FinalIntent and scope.intent.execution_authorized is False)
    p=scope.phase1;need(type(p) is decision.PhaseOne and p.execution_authorized is False)
    need(type(scope.old) is OldPublicCustodyObservation and scope.old.execution_authorized is False and (p.binding_sha,scope.scratch_sha)==(scope.old.binding_sha,scope.old.scratch_sha))
    need(type(scope.actor_map) is tuple and all(type(v) is tuple and len(v)==2 and type(v[0]) is type(v[1]) is str for v in scope.actor_map))
    actors=dict(scope.actor_map);need(tuple(sorted(actors.items()))==scope.actor_map and all(x in actors for x in ("owner_actor","metadata_reviewer_actor","operator_actor","customer_subject")) and OPERATOR not in actors.values())
    hashes=(p.binding_sha,scope.scratch_sha,p.commitment,scope.old.owner_permission_sha,scope.retirement_sha,scope.preliminary_public_sha,scope.preliminary_spki_sha,scope.reviewer_sha,scope.customer_sha,scope.source_policy_sha,scope.intent.sha,scope.intent.recipe_sha)
    need(all(hexn(x,64) for x in hashes) and len({scope.old.owner_permission_sha,scope.retirement_sha,scope.reviewer_sha,scope.customer_sha,scope.source_policy_sha})==5)
    need(all(scope.preliminary_public_sha!=x[1] and scope.preliminary_spki_sha!=x[2] for x in scope.old.fingerprints))
    need(type(scope.work) is primitives.DirectoryIdentity and all(type(x) is int and x>0 for x in (scope.reviewer_until,scope.customer_until,scope.source_policy_until,p.deadline_us)))
    return dict(binding_sha=p.binding_sha,scratch_sha=scope.scratch_sha,phase1_commitment=p.commitment,original_deadline_us=p.deadline_us,a01_job=p.a01_job,generation=0,owner_actor=actors["owner_actor"],reviewer_actor=actors["metadata_reviewer_actor"],operator_actor=actors["operator_actor"],independent_authorizer_actor=OPERATOR,phase1_permit_sha=scope.old.owner_permission_sha,retirement_sha=scope.retirement_sha,fresh_identity_sha=scope.reviewer_sha,fresh_customer_session_sha=scope.customer_sha,source_policy_sha=scope.source_policy_sha)

def _scope_sha(scope):
    common=_scope_record(scope)
    return digest(canonical(dict(common=common,old_public=scope.old.fingerprints,preliminary_public_sha=scope.preliminary_public_sha,preliminary_spki_sha=scope.preliminary_spki_sha,reviewer_until=scope.reviewer_until,customer_until=scope.customer_until,source_policy_until=scope.source_policy_until,intent_sha=scope.intent.sha,recipe_sha=scope.intent.recipe_sha)))

def _final_public_disjoint(scope,public):
    """Same exact signer separation for publication and reaped readback."""
    raw_sha,spki=require_new_public_disjoint(scope.old,public)
    pins=(scope.intent.fresh_auth_host_public_sha,scope.intent.fresh_source_policy_public_sha)
    prior={scope.preliminary_public_sha,scope.preliminary_spki_sha,*[x for row in scope.old.fingerprints for x in row[1:]]}
    need(all(hexn(x,64) for x in pins) and len(set(pins))==2 and set(pins).isdisjoint(prior))
    need({raw_sha,spki}.isdisjoint(set(pins)|prior))
    return raw_sha,spki

def unsigned_final_decision(scope,public,now):
    """Pure metadata constructor; supplied scope is not an actual witness."""
    common=_scope_record(scope)
    raw_sha,spki=_final_public_disjoint(scope,public)
    need(type(now) is int)
    until=min(now+120,scope.intent.expires_at,scope.reviewer_until,scope.customer_until,scope.source_policy_until,scope.phase1.deadline_us//1000000)
    need(now<until and until*1000000<=scope.phase1.deadline_us)
    raw=canonical(dict(purpose=decision.PURPOSE,**common,public_sha=raw_sha,expires_at=until,owner_cap_micro=50000,roles=sorted(decision.PHASE2_ROLES),provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False,request_resubmission=False,start_authorized=False))
    need(set(json.loads(raw))==decision.FIELDS and digest(raw)!=scope.old.owner_permission_sha)
    return raw

def observe_actual_final_scope(work_fd,intent_fd,intent_pin_fd):
    """Fixed future actual child observer; never accept caller evidence.

    Must independently retain old public history before retirement, exact
    real START/current/retired PhaseOne, actual sealed preliminary key
    absence/reaped signer and both distinct fresh native MFA observations
    including actual customer PG session authority/current source policy.
    Missing exact adapters and external FD provenance: HOLD.
    """
    gate();need(False)

def _allowed(owner,name):
    need(name in (KNOWN if owner.path==CUSTODY else WORK_NAMES))

def _regular(owner,fd,name):
    _allowed(owner,name);primitives._check_dir(owner,fd)
    a=os.stat(name,dir_fd=fd,follow_symlinks=False)
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
    return (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)

def _write(owner,fd,name,raw):
    _allowed(owner,name);primitives._check_dir(owner,fd);need(type(raw) is bytes and 0<len(raw)<=8192)
    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400,dir_fd=fd)
    try:
        a=os.fstat(f);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
        need(os.write(f,raw)==len(raw));os.fsync(f);b=os.fstat(f)
        need((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) and b.st_size==len(raw))
        ident=(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
    finally:os.close(f)
    os.fsync(fd);need(_regular(owner,fd,name)==ident);return ident

def _read(owner,fd,name,limit):
    ident=_regular(owner,fd,name);need(0<ident[2]<=limit)
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    try:
        a=os.fstat(f);raw=os.pread(f,limit+1,0);b=os.fstat(f)
        get=lambda v:(v.st_dev,v.st_ino,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        need(get(a)==get(b)==ident==_regular(owner,fd,name) and len(raw)==a.st_size)
        return raw
    finally:os.close(f)

def _unlink(owner,fd,name):
    ident=_regular(owner,fd,name);need(_regular(owner,fd,name)==ident)
    os.unlink(name,dir_fd=fd);os.fsync(fd);need(name not in os.listdir(fd))

def _retire_private(owned):
    with primitives._dir_fd(owned) as fd:
        if PRIVATE in os.listdir(fd):_unlink(owned,fd,PRIVATE)
        need(PRIVATE not in os.listdir(fd))

def _retire_directory(owned):
    # Private first regardless of malformed public inventory.
    _retire_private(owned)
    with primitives._dir_fd(owned) as fd:
        names=set(os.listdir(fd));need(names<=KNOWN-{PRIVATE})
        for name in sorted(names):_regular(owned,fd,name)
        for name in sorted(names):_unlink(owned,fd,name)
        need(not os.listdir(fd))
    need(primitives._directory(CUSTODY)==owned);CUSTODY.rmdir();need(not os.path.lexists(CUSTODY))

def _lock_raw(scope):
    return canonical(dict(purpose=LOCK_PURPOSE,binding_sha=scope.phase1.binding_sha,scratch_sha=scope.scratch_sha,scope_sha=_scope_sha(scope),work_dev=scope.work.dev,work_ino=scope.work.ino))

@contextmanager
def _hold_lock(work,expected_raw):
    with primitives._dir_fd(work) as fd:
        ident=_regular(work,fd,WORK_LOCK);need(_read(work,fd,WORK_LOCK,8192)==expected_raw)
        lockfd=os.open(WORK_LOCK,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd);held=False
        try:
            a=os.fstat(lockfd);need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==ident)
            try:fcntl.flock(lockfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:raise ValueError("final decision lock HOLD") from None
            held=True
            def check():
                b=os.fstat(lockfd);need((b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)==ident==_regular(work,fd,WORK_LOCK))
                need(_read(work,fd,WORK_LOCK,8192)==expected_raw)
            check()
            try:yield check,ident
            finally:check()
        finally:
            try:
                if held:fcntl.flock(lockfd,fcntl.LOCK_UN)
            finally:os.close(lockfd)

def _owner_raw(scope,owned,lock_ident,lockraw):
    return canonical(dict(purpose=OWNER_PURPOSE,binding_sha=scope.phase1.binding_sha,scratch_sha=scope.scratch_sha,scope_sha=_scope_sha(scope),intent_sha=scope.intent.sha,recipe_sha=scope.intent.recipe_sha,work_dev=scope.work.dev,work_ino=scope.work.ino,custody_dev=owned.dev,custody_ino=owned.ino,lock_dev=lock_ident[0],lock_ino=lock_ident[1],lock_sha=digest(lockraw)))

def _burn(scope):
    return canonical(dict(purpose=PREPARE_PURPOSE,scope_sha=_scope_sha(scope),intent_sha=scope.intent.sha))

def issue_final_decision(work_fd,intent_fd,intent_pin_fd):
    """Future exact independent child only, one metadata signature."""
    gate()
    scope=observe_actual_final_scope(work_fd,intent_fd,intent_pin_fd);need(type(scope) is FinalObservedScope and scope.execution_authorized is False)
    raw_intent=_read_fd(intent_fd,8192)
    need(validate_final_intent(raw_intent,expected_sha=scope.intent.sha,expected_recipe_sha=scope.intent.recipe_sha,now=int(time.time()))==scope.intent)
    work=scope.work;lockraw=_lock_raw(scope)
    need(not os.path.lexists(CUSTODY))
    with primitives._dir_fd(work) as fd:
        need(not (set(os.listdir(fd))&WORK_NAMES))
        _write(work,fd,WORK_LOCK,lockraw)
    with _hold_lock(work,lockraw) as (check,lock_ident):
        check();need(observe_actual_final_scope(work_fd,intent_fd,intent_pin_fd)==scope)
        with primitives._dir_fd(work) as fd:_write(work,fd,WORK_BURN,_burn(scope))
        owned=None;key=None;completed=False
        try:
            check();CUSTODY.mkdir(mode=0o700);owned=primitives._directory(CUSTODY)
            with primitives._dir_fd(work) as fd:_write(work,fd,WORK_OWNER,_owner_raw(scope,owned,lock_ident,lockraw))
            check();key=Ed25519PrivateKey.generate();public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
            raw=unsigned_final_decision(scope,public,int(time.time()));v=json.loads(raw)
            sha=digest(raw);public_sha=digest(public)
            with primitives._dir_fd(owned) as fd:
                need(not os.listdir(fd))
                _write(owned,fd,"intent.json",raw_intent);_write(owned,fd,"final-public.key",public)
                _write(owned,fd,PRIVATE,key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
            need(observe_actual_final_scope(work_fd,intent_fd,intent_pin_fd)==scope)
            sign_burn=canonical(dict(purpose=SIGN_PURPOSE,scope_sha=_scope_sha(scope),intent_sha=scope.intent.sha,decision_sha=sha,public_sha=public_sha))
            with primitives._dir_fd(owned) as fd:
                need(set(os.listdir(fd))=={"intent.json","final-public.key",PRIVATE})
                _write(owned,fd,"sign-attempt-once",sign_burn)
                check();need(int(time.time())<v["expires_at"])
                signature=key.sign(decision.DOMAIN+raw)
                primitives._verify_signature(public,decision.DOMAIN,raw,signature)
                _write(owned,fd,"decision.json",raw);_write(owned,fd,"decision.sig",signature)
            del key;key=None
            check();_retire_private(owned)
            need(observe_actual_final_scope(work_fd,intent_fd,intent_pin_fd)==scope and int(time.time())<v["expires_at"])
            with primitives._dir_fd(owned) as fd:
                need(set(os.listdir(fd))==KNOWN-{PRIVATE,"complete.pin"})
                need(_read(owned,fd,"intent.json",8192)==raw_intent and _read(owned,fd,"final-public.key",32)==public and _read(owned,fd,"sign-attempt-once",8192)==sign_burn)
                need(_read(owned,fd,"decision.json",8192)==raw and _read(owned,fd,"decision.sig",64)==signature)
                primitives._verify_signature(public,decision.DOMAIN,raw,signature)
                complete=canonical(dict(purpose=COMPLETE_PURPOSE,scope_sha=_scope_sha(scope),intent_sha=scope.intent.sha,decision_sha=sha,public_sha=public_sha,signature_sha=digest(signature)))
                check();need(int(time.time())<v["expires_at"]);_write(owned,fd,"complete.pin",complete)
                need(set(os.listdir(fd))==KNOWN-{PRIVATE} and _read(owned,fd,"complete.pin",8192)==complete)
            check();completed=True
            return FinalDecisionPublication(sha,public_sha)
        finally:
            del key
            if owned is not None and not completed:
                check();_retire_directory(owned)

def observe_exact_reaped_final_work(work_fd):
    """Future fixed expiry-independent actual process/owned work resolver.

    Must prove exact final signer reaped and no competing mutable process
    from its actual parent registry and original owned work descriptor.
    No caller-supplied absence boolean or work path. Missing: HOLD.
    """
    gate()
    from tests.deploy.current115_product_test_post_start_a01_final_signer_process import observe_exact_reaped_final_work as actual
    return actual(work_fd)

def retire_final_owned_custody(work_fd):
    """Expiry-independent exact owner/lock cleanup, private first, no authority."""
    gate()
    work=observe_exact_reaped_final_work(work_fd);need(type(work) is primitives.DirectoryIdentity)
    if not os.path.lexists(CUSTODY):return
    with primitives._dir_fd(work) as fd:
        ownerraw=_read(work,fd,WORK_OWNER,8192);v=parse(ownerraw,digest(ownerraw),OWNER_FIELDS)
        need(v["purpose"]==OWNER_PURPOSE and all(hexn(v[x],64) for x in ("binding_sha","scratch_sha","scope_sha","intent_sha","recipe_sha","lock_sha")))
        need((v["work_dev"],v["work_ino"])==(work.dev,work.ino))
        lockraw=_read(work,fd,WORK_LOCK,8192)
        expected=canonical(dict(purpose=LOCK_PURPOSE,binding_sha=v["binding_sha"],scratch_sha=v["scratch_sha"],scope_sha=v["scope_sha"],work_dev=work.dev,work_ino=work.ino))
        need(lockraw==expected and digest(lockraw)==v["lock_sha"])
        need(_read(work,fd,WORK_BURN,8192)==canonical(dict(purpose=PREPARE_PURPOSE,scope_sha=v["scope_sha"],intent_sha=v["intent_sha"])))
    with _hold_lock(work,lockraw) as (check,ident):
        need((v["lock_dev"],v["lock_ino"])==ident[:2] and observe_exact_reaped_final_work(work_fd)==work)
        owned=primitives._directory(CUSTODY);need((owned.dev,owned.ino)==(v["custody_dev"],v["custody_ino"]))
        check();_retire_directory(owned)
        need(observe_exact_reaped_final_work(work_fd)==work and not os.path.lexists(CUSTODY))

def verify_completed_publication_metadata(scope,public,raw,signature,mark,burn,intent_raw,now):
    """Compare independently observed public inventory. Never confer authority."""
    common=_scope_record(scope)
    need(type(public) is bytes and len(public)==32 and type(signature) is bytes and len(signature)==64)
    public_sha,spki=_final_public_disjoint(scope,public)
    need(validate_final_intent(intent_raw,expected_sha=scope.intent.sha,expected_recipe_sha=scope.intent.recipe_sha,now=now)==scope.intent)
    sha=digest(raw);v=parse(raw,sha,decision.FIELDS)
    need(v["purpose"]==decision.PURPOSE and v["public_sha"]==public_sha and all(v[k]==x for k,x in common.items()))
    need(type(v["generation"]) is int and v["generation"]==0 and type(v["original_deadline_us"]) is int)
    need(type(v["owner_cap_micro"]) is int and v["owner_cap_micro"]==50000 and v["roles"]==sorted(decision.PHASE2_ROLES))
    need(all(v[k] is False for k in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized","request_resubmission","start_authorized")))
    until=v["expires_at"]
    need(type(now) is int and type(until) is int and now<until<=min(now+120,scope.intent.expires_at,scope.reviewer_until,scope.customer_until,scope.source_policy_until,scope.phase1.deadline_us//1000000))
    need(sha!=scope.old.owner_permission_sha)
    expected_burn=canonical(dict(purpose=SIGN_PURPOSE,scope_sha=_scope_sha(scope),intent_sha=scope.intent.sha,decision_sha=sha,public_sha=public_sha))
    expected_complete=canonical(dict(purpose=COMPLETE_PURPOSE,scope_sha=_scope_sha(scope),intent_sha=scope.intent.sha,decision_sha=sha,public_sha=public_sha,signature_sha=digest(signature)))
    need(burn==expected_burn and mark==expected_complete)
    primitives._verify_signature(public,decision.DOMAIN,raw,signature)
    return FinalDecisionPublication(sha,public_sha)

def observe_independent_publication_scope(work_fd,intent_fd,intent_pin_fd):
    """Resident actual reobservation after exact separate signer reap.

    No signer-returned scope or browser-event replay is accepted. The
    resident retains its own actual source and same-live browser/PG proof.
    """
    gate()
    work=observe_exact_reaped_final_work(work_fd)
    from tests.deploy.current115_product_test_post_start_a01_final_history import observe_actual_resident_scope
    scope=observe_actual_resident_scope(work_fd,intent_fd,intent_pin_fd)
    need(type(scope) is FinalObservedScope and scope.execution_authorized is False and scope.work==work)
    need(observe_exact_reaped_final_work(work_fd)==work)
    return scope

def observe_completed_final_publication(work_fd,intent_fd,intent_pin_fd):
    """Future parent-only, read-only final publication readback. No activation.

    Reap and independent live scope are checked before and after protected
    public reads; the private key must already have been destroyed. Any
    changed scope or owner, burn, lock, inventory, signature, expiry: HOLD.
    """
    gate()
    work=observe_exact_reaped_final_work(work_fd)
    scope=observe_independent_publication_scope(work_fd,intent_fd,intent_pin_fd)
    need(type(scope) is FinalObservedScope and scope.execution_authorized is False and work==scope.work)
    lockraw=_lock_raw(scope)
    owned=primitives._directory(CUSTODY)
    with _hold_lock(work,lockraw) as (check,ident):
        check();owner_raw=_owner_raw(scope,owned,ident,lockraw)
        with primitives._dir_fd(work) as fd:
            need(_read(work,fd,WORK_OWNER,8192)==owner_raw)
            need(_read(work,fd,WORK_BURN,8192)==_burn(scope))
        with primitives._dir_fd(owned) as fd:
            need(set(os.listdir(fd))==KNOWN-{PRIVATE})
            public=_read(owned,fd,"final-public.key",32)
            raw=_read(owned,fd,"decision.json",8192)
            signature=_read(owned,fd,"decision.sig",64)
            mark=_read(owned,fd,"complete.pin",8192)
            burn=_read(owned,fd,"sign-attempt-once",8192)
            intent_raw=_read(owned,fd,"intent.json",8192)
            result=verify_completed_publication_metadata(scope,public,raw,signature,mark,burn,intent_raw,int(time.time()))
            need(set(os.listdir(fd))==KNOWN-{PRIVATE})
        check()
        need(observe_exact_reaped_final_work(work_fd)==work)
        need(observe_independent_publication_scope(work_fd,intent_fd,intent_pin_fd)==scope)
        with primitives._dir_fd(work) as fd:
            need(_read(work,fd,WORK_OWNER,8192)==owner_raw and _read(work,fd,WORK_BURN,8192)==_burn(scope))
        with primitives._dir_fd(owned) as fd:
            need(set(os.listdir(fd))==KNOWN-{PRIVATE})
            for name,data in (("final-public.key",public),("decision.json",raw),("decision.sig",signature),("complete.pin",mark),("sign-attempt-once",burn),("intent.json",intent_raw)):
                need(_read(owned,fd,name,8192)==data)
        check()
        need(verify_completed_publication_metadata(scope,public,raw,signature,mark,burn,intent_raw,int(time.time()))==result)
        return result
