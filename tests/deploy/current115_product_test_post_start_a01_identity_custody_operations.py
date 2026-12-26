"""Dormant fixed preliminary identity-only custody operations.

No operational entry is approved. The actual independent issuer process and
measured same-live provenance bridge still require separate review. Public
entrypoints hard HOLD before any host/FD/key/write/delete operation. The
implementation below has no generic signer, caller-selected message, final
A01 instruction, role, cap, claim, credential transfer or provider route.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import json,os,re,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,PublicFormat,NoEncryption
from internal.runtime.current115_metadata_review_scope import _read_fd
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_business_scratch import sha_scratch
from tests.deploy.current115_product_test_live_owner_current_continuation import need,digest,canonical,hexn
from tests.deploy.current115_product_test_old_public_custody import require_new_public_disjoint
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody
from tests.deploy import current115_product_test_post_start_a01_identity_provenance as provenance
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as child
from tests.deploy import current115_product_test_post_start_a01_identity_custody_lock as operation_lock

OWNER_RECORD="phase2-identity-only-custody-owner.json"
OWNER_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_IDENTITY_ONLY_OWNED_DIRECTORY_V1"
OWNER_FIELDS=frozenset(("purpose","binding_sha","scratch_sha","intent_sha","recipe_sha","scope_commitment_sha",
    "work_dev","work_ino","custody_dev","custody_ino"))
PRIVATE="identity-private.key"
KNOWN=custody.PREPARED|custody.INSTRUCTION_ISSUED|custody.SCOPE_SEALED
WORK_NAMES=frozenset((provenance.PREPARE_MARKER_NAME,OWNER_RECORD))

@dataclass(frozen=True,slots=True,repr=False)
class DirectoryIdentity:
    path:Path
    dev:int
    ino:int

@dataclass(frozen=True,slots=True,repr=False)
class PreliminaryInstructionPublication:
    identity_instruction_sha:str
    identity_public_sha:str
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class PreliminaryScopePublication:
    identity_instruction_sha:str
    identity_public_sha:str
    identity_scope_sha:str
    execution_authorized:bool=False

def operational_gate():
    # Future separate independent custody entry/source pins and actual
    # observation route not reviewed for operation. No positive mode here.
    need(False)

def _directory(path):
    p=Path(path);a=p.lstat()
    need(p.is_absolute() and p.resolve()==p and stat.S_ISDIR(a.st_mode)
         and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    return DirectoryIdentity(p,a.st_dev,a.st_ino)

def _work(s,runtime):
    p=s.work;need(isinstance(p,Path) and type(s.prefix) is str and type(s.token) is str)
    need(re.fullmatch(r"[a-f0-9]{12}",s.token) is not None and s.prefix=="smarton-product-business-"+s.token and p.name==s.prefix and runtime==s.prefix+"-runtime")
    return _directory(p)

def _check_dir(expected,fd):
    need(type(expected) is DirectoryIdentity and _directory(expected.path)==expected)
    a=os.fstat(fd);need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,expected.dev,expected.ino))

@contextmanager
def _dir_fd(expected):
    fd=os.open(expected.path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        _check_dir(expected,fd);yield fd;_check_dir(expected,fd)
    finally:os.close(fd)

def _names(expected,fd):
    _check_dir(expected,fd);v=frozenset(os.listdir(fd));_check_dir(expected,fd);return v

def _allowed(expected,name):
    if expected.path==custody.CUSTODY:need(name in KNOWN)
    else:need(name in WORK_NAMES)

def _write_at(expected,fd,name,raw):
    """Fixed root0400 create-only equivalent of existing protected write."""
    _allowed(expected,name);_check_dir(expected,fd)
    need(type(raw) is bytes and 0<len(raw)<=8192)
    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400,dir_fd=fd)
    try:
        a=os.fstat(f);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
        need(os.write(f,raw)==len(raw));os.fsync(f)
        b=os.fstat(f);need((b.st_dev,b.st_ino)==(a.st_dev,a.st_ino) and b.st_size==len(raw))
        identity=(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
    finally:os.close(f)
    os.fsync(fd);_check_dir(expected,fd);need(_regular(expected,fd,name)==identity)

def _read_at(expected,fd,name,limit):
    _allowed(expected,name);_check_dir(expected,fd)
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
    try:return _read_fd(f,limit)
    finally:os.close(f);_check_dir(expected,fd)

def _regular(expected,fd,name):
    _allowed(expected,name);_check_dir(expected,fd);a=os.stat(name,dir_fd=fd,follow_symlinks=False)
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
    return (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)

def _unlink_exact(expected,fd,name,identity):
    need(_regular(expected,fd,name)==identity)
    os.unlink(name,dir_fd=fd);os.fsync(fd);_check_dir(expected,fd)
    need(name not in _names(expected,fd))

def _retire_private(expected):
    """Expiry independent, only exact owned new private filename."""
    with _dir_fd(expected) as fd:
        if PRIVATE in _names(expected,fd):
            _unlink_exact(expected,fd,PRIVATE,_regular(expected,fd,PRIVATE))
        need(PRIVATE not in _names(expected,fd))

def _retire_directory(expected):
    """Exact owned known files only, no blind directory deletion."""
    need(expected.path==custody.CUSTODY)
    with _dir_fd(expected) as fd:
        names=_names(expected,fd);need(names<=KNOWN)
        identities={name:_regular(expected,fd,name) for name in names}
        for name in sorted(names):_unlink_exact(expected,fd,name,identities[name])
        need(not _names(expected,fd))
    need(_directory(expected.path)==expected)
    expected.path.rmdir();need(not os.path.lexists(expected.path))

def _owner_raw(work,owned,binding,scratch,before):
    need(type(binding) is ProductTestCanonicalBinding and sha_scratch(scratch)==binding.record()["scratch_identity_commitment_sha"])
    return canonical(dict(purpose=OWNER_PURPOSE,binding_sha=binding.digest,scratch_sha=sha_scratch(scratch),intent_sha=before.intent.intent_sha,
        recipe_sha=before.intent.recipe_sha,scope_commitment_sha=before.scope_commitment_sha,work_dev=work.dev,work_ino=work.ino,custody_dev=owned.dev,custody_ino=owned.ino))

def _read_owner(work,binding,scratch):
    need(type(binding) is ProductTestCanonicalBinding and sha_scratch(scratch)==binding.record()["scratch_identity_commitment_sha"])
    with _dir_fd(work) as wfd:
        raw=_read_at(work,wfd,OWNER_RECORD,8192);v=custody._record(raw,digest(raw),OWNER_FIELDS)
        need(v["purpose"]==OWNER_PURPOSE and (v["binding_sha"],v["scratch_sha"])==(binding.digest,sha_scratch(scratch)))
        need(all(hexn(v[k],64) for k in ("intent_sha","recipe_sha","scope_commitment_sha")))
        need(all(type(v[k]) is int and v[k]>=0 for k in ("work_dev","work_ino","custody_dev","custody_ino"))
             and (v["work_dev"],v["work_ino"])==(work.dev,work.ino))
        prepare=canonical(dict(purpose=custody.PREPARE_BURN_PURPOSE,intent_sha=v["intent_sha"],reviewed_recipe_sha=v["recipe_sha"],scope_commitment_sha=v["scope_commitment_sha"]))
        need(_read_at(work,wfd,provenance.PREPARE_MARKER_NAME,8192)==prepare)
    return v

def _owned_from_record(work,binding,scratch):
    v=_read_owner(work,binding,scratch)
    owned=_directory(custody.CUSTODY);need((owned.dev,owned.ino)==(v["custody_dev"],v["custody_ino"]))
    return owned,v

def _matches_owner(v,before):
    need((v["intent_sha"],v["recipe_sha"],v["scope_commitment_sha"])==(before.intent.intent_sha,before.intent.recipe_sha,before.scope_commitment_sha))

def _observe(s,binding,scratch,runtime,retired,native,intent_fd,intent_pin_fd):
    result=provenance.observe_before_instruction(s=s,binding=binding,scratch=scratch,runtime=runtime,retired=retired,native=native,intent_fd=intent_fd,intent_pin_fd=intent_pin_fd)
    need(type(result) is provenance.BeforeInstructionObservation and result.execution_authorized is False)
    return result

def _key_expiry(before,now):
    until=min(now+120,before.intent.expires_at,before.fresh_policy.expires_at,before.phase1.deadline_us//1000000)
    need(now<until);return until

def _inventory(work,owned,before,old):
    with _dir_fd(work) as wf:prepare=_read_at(work,wf,provenance.PREPARE_MARKER_NAME,8192)
    with _dir_fd(owned) as fd:
        names=_names(owned,fd)
        need(names in (custody.PREPARED,custody.INSTRUCTION_ISSUED,custody.SCOPE_SEALED))
        def read_if(name,limit):return _read_at(owned,fd,name,limit) if name in names else None
        result=custody.validate_inventory(names=names,intent=before.intent,prepare_marker=prepare,
            key_policy_raw=_read_at(owned,fd,"key-policy.json",8192),key_pin=_read_at(owned,fd,"policy-key.pin",65),
            public=_read_at(owned,fd,"identity-public.key",32),old=old,expected_scope_sha=before.scope_commitment_sha,now=int(time.time()),
            instruction_raw=read_if("identity-instruction.json",8192),instruction_signature=read_if("identity-instruction.sig",64),instruction_marker=read_if("instruction-attempt-once",8192),
            scope_raw=read_if("scope.json",8192),scope_signature=read_if("scope.sig",64),scope_marker=read_if("scope-attempt-once",8192),complete_pin=read_if("complete.pin",8192))
        need(result.execution_authorized is False and _names(owned,fd)==names)
        return result

def _verify_signature(public,domain,raw,signature):
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,domain+raw)
    except Exception:raise ValueError("preliminary identity-only signature HOLD") from None

def prepare_and_issue_identity_instruction(*,s,binding,scratch,runtime,retired,native,intent_fd,intent_pin_fd):
    """Future one exact preliminary instruction; no output private key."""
    operational_gate()
    with operation_lock.hold_operation_lock(s,binding,scratch,runtime) as lease:
        return _prepare_and_issue_identity_instruction(s=s,binding=binding,scratch=scratch,runtime=runtime,retired=retired,native=native,
            intent_fd=intent_fd,intent_pin_fd=intent_pin_fd,lease=lease)

def _prepare_and_issue_identity_instruction(*,s,binding,scratch,runtime,retired,native,intent_fd,intent_pin_fd,lease):
    operation_lock.assert_current(lease)
    before=_observe(s,binding,scratch,runtime,retired,native,intent_fd,intent_pin_fd)
    work=_work(s,runtime);need(not os.path.lexists(custody.CUSTODY))
    operation_lock.assert_current(lease)
    with _dir_fd(work) as wf:
        names=_names(work,wf);need(not names&WORK_NAMES)
        prepare=custody._burn(custody.PREPARE_BURN_PURPOSE,intent=before.intent,scope_sha=before.scope_commitment_sha)
        _write_at(work,wf,provenance.PREPARE_MARKER_NAME,prepare)
    owned=None;key=None;completed=False
    try:
        operation_lock.assert_current(lease)
        custody.CUSTODY.mkdir(mode=0o700);owned=_directory(custody.CUSTODY)
        with _dir_fd(work) as wf:_write_at(work,wf,OWNER_RECORD,_owner_raw(work,owned,binding,scratch,before))
        now=int(time.time());until=_key_expiry(before,now)
        # First actual generation is after external burn and exclusive ownership.
        operation_lock.assert_current(lease)
        key=Ed25519PrivateKey.generate();public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        public_sha,spki=require_new_public_disjoint(retired.old_public,public)
        raw_intent=_read_fd(intent_fd,8192)
        need(custody.validate_intent(raw_intent,expected_intent_sha=before.intent.intent_sha,expected_recipe_sha=before.intent.recipe_sha,now=int(time.time()))==before.intent)
        policy=canonical(dict(purpose=custody.KEY_PURPOSE,intent_sha=before.intent.intent_sha,reviewed_recipe_sha=before.intent.recipe_sha,
            scope_commitment_sha=before.scope_commitment_sha,old_public_inventory_sha=digest(canonical(retired.old_public.fingerprints)),
            public_sha=public_sha,public_spki_sha=spki,expires_at=until))
        with _dir_fd(owned) as fd:
            need(not _names(owned,fd))
            for name,raw in (("intent.json",raw_intent),("key-policy.json",policy),("policy-key.pin",(digest(policy)+"\n").encode("ascii")),("identity-public.key",public)):
                _write_at(owned,fd,name,raw)
            operation_lock.assert_current(lease)
            _write_at(owned,fd,PRIVATE,key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
        prepared=_inventory(work,owned,before,retired.old_public);need(prepared.stage=="PREPARED")
        current=_observe(s,binding,scratch,runtime,retired,native,intent_fd,intent_pin_fd);need(current==before)
        operation_lock.assert_current(lease)
        now=int(time.time());need(now<until)
        common=json.loads(current.scope_reference.decode("ascii"));need(custody.scope_reference_sha(common)==current.scope_commitment_sha)
        instruction=canonical(dict(purpose=child.INSTRUCTION_PURPOSE,action=child.INSTRUCTION_ACTION,public_sha=public_sha,**common,
            independent_authorizer_actor=custody.OPERATOR,expires_at=until,fixture_only=True,identity_only=True,**{k:False for k in custody.FALSE_FLAGS}))
        custody._instruction(instruction,intent=current.intent,expected_scope_sha=current.scope_commitment_sha,public_sha=public_sha,key_until=until,now=now)
        instruction_sha=digest(instruction)
        with _dir_fd(owned) as fd:
            need(_names(owned,fd)==custody.PREPARED)
            _write_at(owned,fd,"instruction-attempt-once",custody._burn(custody.INSTRUCTION_BURN_PURPOSE,intent=current.intent,
                scope_sha=current.scope_commitment_sha,identity_instruction_sha=instruction_sha,public_sha=public_sha))
            need(int(time.time())<until)
            operation_lock.assert_current(lease)
            sig=key.sign(child.INSTRUCTION_DOMAIN+instruction);_verify_signature(public,child.INSTRUCTION_DOMAIN,instruction,sig)
            operation_lock.assert_current(lease)
            _write_at(owned,fd,"identity-instruction.json",instruction);_write_at(owned,fd,"identity-instruction.sig",sig)
        operation_lock.assert_current(lease)
        issued=_inventory(work,owned,current,retired.old_public);custody.validate_transition(prepared,issued)
        need((issued.instruction_sha,issued.public_sha)==(instruction_sha,public_sha))
        completed=True
        return PreliminaryInstructionPublication(instruction_sha,public_sha)
    finally:
        del key
        if not completed and owned is not None:
            # Burn remains in scratch. Retire known private first even on a
            # partial write; foreign directory or file mismatch stays HOLD.
            operation_lock.assert_current(lease)
            _retire_private(owned)
            operation_lock.assert_current(lease)
            _retire_directory(owned)

def issue_stopped_identity_scope(*,s,binding,scratch,runtime,retired,native,dir,state,intent_fd,intent_pin_fd):
    """Future exact stopped app scope; retire private before sealed output."""
    operational_gate()
    with operation_lock.hold_operation_lock(s,binding,scratch,runtime) as lease:
        return _issue_stopped_identity_scope(s=s,binding=binding,scratch=scratch,runtime=runtime,retired=retired,native=native,dir=dir,state=state,
            intent_fd=intent_fd,intent_pin_fd=intent_pin_fd,lease=lease)

def _issue_stopped_identity_scope(*,s,binding,scratch,runtime,retired,native,dir,state,intent_fd,intent_pin_fd,lease):
    operation_lock.assert_current(lease)
    work=_work(s,runtime);owned,owner=_owned_from_record(work,binding,scratch)
    key=None
    try:
        stopped=provenance.observe_stopped_before_scope(s=s,binding=binding,scratch=scratch,runtime=runtime,retired=retired,native=native,dir=dir,state=state,intent_fd=intent_fd,intent_pin_fd=intent_pin_fd)
        need(type(stopped) is provenance.StoppedScopeObservation and stopped.execution_authorized is False)
        operation_lock.assert_current(lease)
        before=stopped.current;_matches_owner(owner,before)
        issued=_inventory(work,owned,before,retired.old_public);need(issued.stage=="INSTRUCTION_ISSUED"
            and (issued.instruction_sha,issued.public_sha)==(stopped.identity_instruction_sha,stopped.identity_public_sha))
        scope=stopped.unsigned_scope;need(digest(scope)==stopped.unsigned_scope_sha)
        with _dir_fd(owned) as fd:
            public=_read_at(owned,fd,"identity-public.key",32);instruction=_read_at(owned,fd,"identity-instruction.json",8192)
            ins_sig=_read_at(owned,fd,"identity-instruction.sig",64)
            need(digest(public)==issued.public_sha and digest(instruction)==issued.instruction_sha and digest(ins_sig)==issued.instruction_signature_sha)
            _verify_signature(public,child.INSTRUCTION_DOMAIN,instruction,ins_sig)
            ins=child._record(instruction,child.INSTRUCTION_FIELDS)
            now=int(time.time());v=custody._scope(scope,instruction=ins,instruction_sha=issued.instruction_sha,public_sha=issued.public_sha,now=now)
            need(now<v["expires_at"])
            operation_lock.assert_current(lease)
            key=Ed25519PrivateKey.from_private_bytes(_read_at(owned,fd,PRIVATE,32))
            need(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)==public)
            _write_at(owned,fd,"scope-attempt-once",custody._burn(custody.SCOPE_BURN_PURPOSE,intent=before.intent,scope_sha=before.scope_commitment_sha,
                identity_instruction_sha=issued.instruction_sha,reviewer_scope_sha=stopped.unsigned_scope_sha,public_sha=issued.public_sha))
            need(int(time.time())<v["expires_at"])
            operation_lock.assert_current(lease)
            scope_sig=key.sign(child.DOMAIN+scope);_verify_signature(public,child.DOMAIN,scope,scope_sig)
            operation_lock.assert_current(lease)
            _write_at(owned,fd,"scope.json",scope);_write_at(owned,fd,"scope.sig",scope_sig)
    finally:
        del key
        # Never complete before actual private-path absence, even when
        # provenance or publication failed/expired. Burn is not cleared.
        operation_lock.assert_current(lease)
        _retire_private(owned)
    operation_lock.assert_current(lease)
    with _dir_fd(owned) as fd:
        need(_names(owned,fd)==custody.SCOPE_SEALED-{"complete.pin"} and PRIVATE not in _names(owned,fd))
        scope_sig=_read_at(owned,fd,"scope.sig",64)
        need(_read_at(owned,fd,"scope.json",8192)==scope and int(time.time())<v["expires_at"])
        _verify_signature(public,child.DOMAIN,scope,scope_sig)
        complete=custody._burn(custody.COMPLETE_PURPOSE,intent=before.intent,scope_sha=before.scope_commitment_sha,
            identity_instruction_sha=issued.instruction_sha,identity_instruction_signature_sha=issued.instruction_signature_sha,
            reviewer_scope_sha=stopped.unsigned_scope_sha,reviewer_scope_signature_sha=digest(scope_sig),public_sha=issued.public_sha)
        operation_lock.assert_current(lease)
        _write_at(owned,fd,"complete.pin",complete)
    operation_lock.assert_current(lease)
    sealed=_inventory(work,owned,before,retired.old_public);custody.validate_transition(issued,sealed)
    need((sealed.instruction_sha,sealed.public_sha,sealed.scope_sha)==(issued.instruction_sha,issued.public_sha,stopped.unsigned_scope_sha))
    return PreliminaryScopePublication(sealed.instruction_sha,sealed.public_sha,sealed.scope_sha)

def retire_owned_identity_custody(*,s,binding,scratch,runtime):
    """Independent expiry-free known-directory cleanup, no scope renewal.

    The outer dedicated fixture waits for its owned issuer/app process before
    invoking this. Unknown/foreign ownership or inventory is HOLD. External
    work burn/owner records persist until the entire fresh scratch teardown.
    """
    operational_gate()
    with operation_lock.hold_operation_lock(s,binding,scratch,runtime) as lease:
        return _retire_owned_identity_custody(s=s,binding=binding,scratch=scratch,runtime=runtime,lease=lease)

def _retire_owned_identity_custody(*,s,binding,scratch,runtime,lease):
    operation_lock.assert_current(lease)
    work=_work(s,runtime)
    # This reports actual absence only, not a claim of prior issuance or
    # cleanup. The dedicated outer observer must separately prove lineage.
    if not os.path.lexists(custody.CUSTODY):return True
    owned,_=_owned_from_record(work,binding,scratch)
    # Once exact ownership/inode is established, retire the eligible exact
    # private file first. An unrelated malformed/unknown entry or later
    # public-file deletion failure must not preserve the new private key.
    # Unknown/foreign/mismatched entries still HOLD; no broad cleanup.
    operation_lock.assert_current(lease)
    _retire_private(owned)
    operation_lock.assert_current(lease)
    _retire_directory(owned)
    operation_lock.assert_current(lease)
    need(not os.path.lexists(custody.CUSTODY))
    return True
