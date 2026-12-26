"""Separate root-reviewed ephemeral explicit synthetic policy issuer.
Prepare only from protected root operator instruction BEFORE customer
supervisor. Issue exact policy only after independently locked fresh real
test request and customer/reviewer evidence. No actual production authority.
"""
from hashlib import sha1
from pathlib import Path
import os,re,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption,PublicFormat
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_continued_diagnostic import begin,mark,child_failure
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,hexn,need,parse,_write_once,_validate_actor_decision_scope,_reconstruct,_actual_queued
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
from tests.deploy.current115_product_test_owner_current_lock import locked_original_request
ROOT=Path(__file__).resolve().parents[2]
CUSTODY=Path("/run/smarton-current115-product-test-owner-current-authorizer")
REVIEWED_PERMIT_ISSUER_PINS=(
    ("tests/deploy/current115_product_test_owner_current_signer.py","aecd00f0aad25fdfbfa22f2979e15be23636297d"),
    ("tests/deploy/current115_product_test_owner_current_lock.py","2d69f523e7877de5c6a647ba5d754173b1c02235"),
    ("tests/deploy/current115_product_test_owner_current_bridge.py","9cfa5148828cb7314e9f93490e5e8e5442317041"),
    ("tests/deploy/current115_product_test_continued_host.py","b6661a6baf761b52b0dee5489caa93b63e2e3eee"),
    ("tests/deploy/current115_product_test_continued_phase_host.py","24eca2f3faad7af98038cda72ec8cffd9268c90a"),
    ("tests/deploy/current115_product_test_continued_session_witness.py","a3be074f0eedd1950575d8a999750388e160cfd0"),
    ("tests/deploy/current115_product_test_reviewer_native.py","fd33527f87cc88ee961146f8095a233d235db168"),
    ("tests/deploy/current115_product_test_reviewer_initial_browser_child.py","055d329b5335d73c15a5ad5230cf9718244780b9"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("tests/deploy/current115_product_test_continued_diagnostic.py","e6bc3d2abf4a64c574919a2d728b5f44ee703cfe"),
)
INSTRUCTION_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_ROOT_APPROVE_INSTRUCTION_V1"
ACTION="APPROVE_ONE_FRESH_SYNTHETIC_OWNER_CURRENT"
KEY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_PREPARED_EXTERNAL_POLICY_KEY_V1"
POLICY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_EXPLICIT_AUTHORIZE_POLICY_V1"
POLICY_DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_EXPLICIT_AUTHORIZE_POLICY_SIGNATURE_V1\0"
INSTRUCTION_FIELDS=frozenset(("purpose","action","operator_actor","tenant","reviewed_recipe_manifest_sha","expires_at","start_roles","a01_roles","owner_cap_micro","fixture_only","owner_current_only","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
KEY_FIELDS=frozenset(("purpose","instruction_sha","reviewed_recipe_manifest_sha","operator_actor","expires_at","policy_public_sha","authorizer_public_sha","signer_public_sha"))
PREPARED_FILES=frozenset(("instruction.json","key-policy.json","policy-key.pin","policy-private.key","policy-public.key","authorizer-private.key","authorizer-public.key","signer-private.key","signer-public.key"))
def recipe_manifest_sha(pins):
    need(type(pins) is tuple and bool(pins));return digest(canonical(sorted([list(x) for x in pins])))
def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_PERMIT_ISSUER_PINS))
    for path,want in REVIEWED_PERMIT_ISSUER_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def validate_instruction(raw,expected_sha,expected_recipe_sha,now):
    v=parse(raw,expected_sha,INSTRUCTION_FIELDS)
    need(v["purpose"]==INSTRUCTION_PURPOSE and v["action"]==ACTION and v["fixture_only"] is True and v["owner_current_only"] is True)
    need(v["tenant"]=="product-test-tenant" and type(v["operator_actor"]) is str and re.fullmatch(r"synthetic-independent-[A-Za-z0-9_-]{1,64}",v["operator_actor"]) is not None)
    need(v["reviewed_recipe_manifest_sha"]==expected_recipe_sha and hexn(expected_recipe_sha,64))
    need(type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=now+1800)
    need(type(v["owner_cap_micro"]) is int and v["owner_cap_micro"]==50000 and v["start_roles"]==sorted(START_ROLES) and v["a01_roles"]==sorted(A01_ROLES))
    need(all(v[k] is False for k in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized")));return v
def _read(name,limit):
    need(name in PREPARED_FILES|{"policy.json","policy.sig","policy-issue-once"})
    fd=os.open(CUSTODY/name,os.O_RDONLY|os.O_NOFOLLOW)
    try:return _read_fd(fd,limit)
    finally:os.close(fd)
def _directory():
    p=CUSTODY;a=p.lstat();need(p.resolve()==p and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700));return p
def prepare_explicit_root_instruction(*,instruction_fd,expected_instruction_sha):
    """Independent pre-customer fixture operation. Setup cannot call prepare."""
    mark("issuer_prepare_instruction")
    gate();raw=_read_fd(instruction_fd,16384);manifest=recipe_manifest_sha(REVIEWED_PERMIT_ISSUER_PINS)
    instruction=validate_instruction(raw,expected_instruction_sha,manifest,int(time.time()))
    mark("issuer_prepare_custody")
    need(not os.path.lexists(CUSTODY));CUSTODY.mkdir(mode=0o700)
    try:
        mark("issuer_prepare_keys")
        _write_once(CUSTODY/"instruction.json",raw);public={}
        for name in ("policy","authorizer","signer"):
            private=Ed25519PrivateKey.generate();pub=private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
            _write_once(CUSTODY/(name+"-private.key"),private.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()));del private
            _write_once(CUSTODY/(name+"-public.key"),pub);public[name+"_public_sha"]=digest(pub)
        need(len(set(public.values()))==3)
        mark("issuer_prepare_pin")
        key_policy=canonical(dict(purpose=KEY_PURPOSE,instruction_sha=expected_instruction_sha,reviewed_recipe_manifest_sha=manifest,operator_actor=instruction["operator_actor"],expires_at=instruction["expires_at"],**public))
        _write_once(CUSTODY/"key-policy.json",key_policy);pin=digest(key_policy);_write_once(CUSTODY/"policy-key.pin",(pin+"\n").encode("ascii"));return pin
    except BaseException:
        for name in PREPARED_FILES:
            q=CUSTODY/name
            if q.is_file() and not q.is_symlink():q.unlink()
        CUSTODY.rmdir();raise
def read_prepared_key_policy(*,allow_issued=False):
    """Protected issuer key pin, not caller's selected digest."""
    gate();_directory();files=set(os.listdir(CUSTODY));issued=(PREPARED_FILES-{"policy-private.key"})|{"policy.json","policy.sig","policy-issue-once"}
    need(files==PREPARED_FILES or (allow_issued is True and files==issued))
    pin=_read("policy-key.pin",65);need(re.fullmatch(rb"[a-f0-9]{64}\n",pin) is not None)
    kp=parse(_read("key-policy.json",16384),pin.decode("ascii").strip(),KEY_FIELDS)
    instruction=validate_instruction(_read("instruction.json",16384),kp["instruction_sha"],recipe_manifest_sha(REVIEWED_PERMIT_ISSUER_PINS),int(time.time()))
    need(kp["purpose"]==KEY_PURPOSE and kp["reviewed_recipe_manifest_sha"]==instruction["reviewed_recipe_manifest_sha"] and kp["operator_actor"]==instruction["operator_actor"] and kp["expires_at"]==instruction["expires_at"])
    for k in ("policy","authorizer","signer"):
        pub=_read(k+"-public.key",32);need(len(pub)==32 and digest(pub)==kp[k+"_public_sha"])
    need(len({kp[k+"_public_sha"] for k in ("policy","authorizer","signer")})==3)
    return instruction,kp
def policy_from_actual_candidate(candidate,binding,instruction,key_policy):
    a=candidate.record();b=binding.record()
    need(b["tenant"]==instruction["tenant"] and a["independent_authorizer_actor"]==instruction["operator_actor"] and instruction["operator_actor"] not in b["actors"].values())
    need(a["approval_public_sha"]==key_policy["authorizer_public_sha"] and a["signer_public_sha"]==key_policy["signer_public_sha"] and key_policy["policy_public_sha"] not in (a["approval_public_sha"],a["signer_public_sha"],a["customer_only_public_sha"]))
    need(a["owner_cap_micro"]==instruction["owner_cap_micro"] and a["start_roles"]==instruction["start_roles"] and a["a01_roles"]==instruction["a01_roles"])
    need(int(time.time())<a["expires_at"]<=instruction["expires_at"])
    same=("binding_sha","scratch_sha","identity_policy_sha","actor_map","independent_authorizer_actor","approval_public_sha","signer_public_sha","business_entitlement_sha","business_entitlement_until","relay_image_id","client_policy","start_roles","a01_roles","owner_cap_micro","expires_at")
    return canonical(dict(purpose=POLICY_PURPOSE,action=ACTION,native_request_sha=b["native_request_sha"],fixture_only=True,owner_current_only=True,provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False,**{k:a[k] for k in same}))
def issue_explicit_fresh_policy(*,work,candidate_fd,expected_candidate_sha,customer_public_fd,customer_session_fd):
    mark("scope_key_policy")
    gate();instruction,kp=read_prepared_key_policy();work=Path(work)
    mark("input")
    raw=_read_fd(candidate_fd,16384);session=_read_fd(customer_session_fd,32);customer_public=_read_fd(customer_public_fd,32);need(len(session)==len(customer_public)==32)
    binding,scratch,identity=_reconstruct(work,raw,session)
    mark("scope_decision")
    candidate=_validate_actor_decision_scope(raw=raw,expected_sha=expected_candidate_sha,expected_public_sha=kp["authorizer_public_sha"],expected_signer_public_sha=kp["signer_public_sha"],binding=binding,scratch=scratch,session_digest=session,now=int(time.time()))
    runtime=work.name+"-runtime"
    with locked_original_request(runtime,binding,scratch) as still_locked:
        need(_actual_queued(work,candidate,binding,scratch,identity,session,customer_public)==runtime and still_locked())
        mark("issuer_policy_derive")
        policy=policy_from_actual_candidate(candidate,binding,instruction,kp)
        mark("issuer_once")
        _write_once(CUSTODY/"policy-issue-once",candidate.sha.encode("ascii"))
        try:
            mark("issuer_key")
            key=Ed25519PrivateKey.from_private_bytes(_read("policy-private.key",32));pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
            need(digest(pub)==kp["policy_public_sha"] and pub==_read("policy-public.key",32))
            sig=key.sign(POLICY_DOMAIN+policy)
            from tests.deploy.current115_product_test_continued_authorizer import verify_external_policy
            mark("issuer_policy_verify")
            verify_external_policy(raw=policy,expected_sha=digest(policy),signature=sig,public=pub,expected_public_sha=kp["policy_public_sha"],candidate=candidate,binding=binding,now=int(time.time()))
            mark("issuer_publish")
            need(still_locked());_write_once(CUSTODY/"policy.json",policy);_write_once(CUSTODY/"policy.sig",sig);return digest(policy)
        finally:
            try:
                p=CUSTODY/"policy-private.key";p.unlink();need(not p.exists())
            except Exception:
                mark("issuer_key_retire");raise
def retire_external_custody():
    """Independent launcher finally: expiry-independent, exact known synthetic
    root custody only. No reauthorization or renewal.
    """
    mark("issuer_retire_inventory")
    gate()
    if not os.path.lexists(CUSTODY):return digest(b"synthetic external permit absent")
    _directory();files=set(os.listdir(CUSTODY))
    need(files<=(PREPARED_FILES|{"policy.json","policy.sig","policy-issue-once"}) and "instruction.json" in files)
    instruction=_read("instruction.json",16384);v=parse(instruction,digest(instruction),INSTRUCTION_FIELDS)
    need(v["purpose"]==INSTRUCTION_PURPOSE and v["action"]==ACTION and v["fixture_only"] is True and v["reviewed_recipe_manifest_sha"]==recipe_manifest_sha(REVIEWED_PERMIT_ISSUER_PINS))
    # Validate every path before any unlink; no arbitrary or linked file.
    for name in sorted(files):
        p=CUSTODY/name;a=p.lstat()
        need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
    for name in sorted(files):(CUSTODY/name).unlink()
    CUSTODY.rmdir();need(not os.path.lexists(CUSTODY));return digest(b"synthetic external permit retired")
if __name__=="__main__":
    import argparse,sys
    begin();op=sys.argv[2] if len(sys.argv)>2 and sys.argv[1]=="--operation" and sys.argv[2] in ("prepare","issue","retire") else "issue"
    try:
        mark("gate");gate();p=argparse.ArgumentParser();p.add_argument("--operation",choices=("prepare","issue","retire"),required=True)
        p.add_argument("--instruction-fd",type=int);p.add_argument("--expected-instruction-sha")
        p.add_argument("--work",type=Path);p.add_argument("--candidate-fd",type=int);p.add_argument("--expected-candidate-sha");p.add_argument("--customer-public-fd",type=int);p.add_argument("--customer-session-fd",type=int)
        v=vars(p.parse_args());op=v.pop("operation")
        if op=="prepare":
            need(all(v[k] is None for k in ("work","candidate_fd","expected_candidate_sha","customer_public_fd","customer_session_fd")))
            result=prepare_explicit_root_instruction(instruction_fd=v["instruction_fd"],expected_instruction_sha=v["expected_instruction_sha"])
        elif op=="issue":
            need(v["instruction_fd"] is None and v["expected_instruction_sha"] is None);v.pop("instruction_fd");v.pop("expected_instruction_sha")
            result=issue_explicit_fresh_policy(**v)
        else:
            need(all(x is None for x in v.values()));result=retire_external_custody()
        print(result,flush=True)
    except Exception as exc:
        child_failure("issuer_"+op,exc);raise SystemExit(78)
