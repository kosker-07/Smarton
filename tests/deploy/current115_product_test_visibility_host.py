"""Protected disposable EMPTY visibility install/retirement host proposal.

No operational scope or reviewer login can be created here. Independent
source review and externally signed, exact scratch-bound empty-install
approval required. Actual product-test visibility scope registration remains
a separate protected host operation after genuine native adapter evidence.
"""
from dataclasses import dataclass,asdict
from hashlib import sha1,sha256
import json,os,re,stat,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_metadata_admission_probe import snapshot
from tests.deploy.current115_product_test_visibility_dormant_probe import old_without_test_policies
from tests.deploy.current115_product_test_visibility_overlay import (
 visibility_install_proposal,visibility_retirement_proposal,POLICY_MAP_SHA,S,
)
from tests.deploy.current115_product_test_current_policy_map import POLICY_MAP
from customer_prospective115_host_compose_ci import cmd

ROOT=Path(__file__).resolve().parents[2]
EMPTY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_VISIBILITY_EMPTY_INSTALL_V1"
OPERATOR_POLICY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_VISIBILITY_EMPTY_OPERATOR_POLICY_V1"
SIG_DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_VISIBILITY_EMPTY_INSTALL_SIGNATURE_V1\0"
ARCHIVE_COMMIT="09208ea1df3c2ba0ad8792bb3b0e72e74b20c00e"
ARCHIVE_TREE="e5c37349c0cb251977e2feaf560e21ae508090b8"
PLAN_SHA="e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58"
SCOPE="SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
MARKER="smarton_openai_a14_corrected_dormant_prospective_boundary"
PINNED_IMAGE="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
REVIEWED_EMPTY_HOST_PINS=(
    ("tests/deploy/current115_product_test_visibility_overlay.py","c88c5317745f13c91f70ff4db8e8c3012178b204"),
    ("tests/deploy/current115_product_test_current_policy_map.py","6a0379897ea0de69e216f8e1d2a63fb4125e2e77"),
    ("tests/deploy/current115_product_test_profile_compiler.py","51c831781446010b70c562c1ac820f3885eca264"),
    ("tests/deploy/current115_product_test_current_proof_compiler.py","4eccea9e9dd1421035a8f3e1209b0a5f24bb7a75"),
    ("tests/deploy/current115_product_test_dormant_compatibility_probe.py","193a96ab4a2ee507a9908519c2707db8ce4fec51"),
    ("tests/deploy/current115_product_test_visibility_dormant_probe.py","b6406a958593e95f391f6a195a50ae4374ab13c9"),
    ("tests/deploy/current115_metadata_admission_probe.py","8f6ebe886e7f8c402b7b5f79bdd8136fe622bcd9"),
    ("tests/deploy/customer_prospective115_host_compose_ci.py","c0c939435354e711cdde74543ca5be6b4f8734bd"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("deploy/smarton/compose.customer-prospective115-peer-review.yaml","3c1e4dfbbe9434b045e67db16575ca65451ac846"),
    ("tests/deploy/current115_product_test_visibility_empty_operator_ci.py","2391e065f299f46e4f544aaafdccbabbe4196fce"),
)
POLICY_FIELDS=frozenset(("purpose","scratch_sha","policy_map_sha","install_sha","retire_sha","operator_actor","operator_max_until","signing_public_sha"))
APPROVAL_FIELDS=frozenset(("purpose","scratch","scratch_sha","policy_map_sha","install_sha","retire_sha",
 "operator_actor","operator_until","empty_only","visibility_authorized","scope_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
def need(ok):
    if ok is not True:raise ValueError("product-test EMPTY visibility host HOLD")
def digest(raw):return sha256(raw).hexdigest()
def hexn(v,n):return type(v) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+"}",v) is not None
def label(v):return type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v) is not None
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def pairs(items):
    out={}
    for k,v in items:need(k not in out);out[k]=v
    return out
def parse(raw,expected_sha,fields):
    need(type(raw) is bytes and 0<len(raw)<=16384 and hexn(expected_sha,64) and digest(raw)==expected_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    need(type(v) is dict and set(v)==fields and raw==canonical(v))
    return v

@dataclass(frozen=True,slots=True,repr=False)
class EmptyScratchWitness:
    project:str
    container_id:str
    image_id:str
    data_volume:str
    peer_volume:str
    cluster_identifier:str
    journal_sha:str
    plan_sha:str
    archive_commit:str
    archive_tree:str
    historical_catalog_sha:str
    source_pins_sha:str
    policy_map_sha:str
    install_sha:str
    retire_sha:str

@dataclass(frozen=True,slots=True,repr=False)
class VerifiedEmptyInstallCandidate:
    digest:str
    state:str="HOLD_EMPTY_INSTALL_INDEPENDENT_REVIEW_REQUIRED"
    visibility_authorized:bool=False
    scope_authorized:bool=False
    receipt_authorized:bool=False
    execution_authorized:bool=False

def verify_empty_signature_contract(*,policy_raw,expected_policy_sha,approval_raw,expected_approval_sha,signature,public,
                                    expected_public_sha,observed,now):
    """Pure signature/binding contract, not execution or independent provenance."""
    need(type(observed) is EmptyScratchWitness and type(now) is int)
    p=parse(policy_raw,expected_policy_sha,POLICY_FIELDS);a=parse(approval_raw,expected_approval_sha,APPROVAL_FIELDS)
    scratch=asdict(observed);scratch_sha=digest(canonical(scratch))
    need(p["purpose"]==OPERATOR_POLICY_PURPOSE and a["purpose"]==EMPTY_PURPOSE)
    need(a["scratch"]==scratch and p["scratch_sha"]==a["scratch_sha"]==scratch_sha)
    need((p["policy_map_sha"],a["policy_map_sha"],observed.policy_map_sha)==(POLICY_MAP_SHA,)*3)
    need(p["install_sha"]==a["install_sha"]==observed.install_sha and p["retire_sha"]==a["retire_sha"]==observed.retire_sha)
    need(label(p["operator_actor"]) and p["operator_actor"]==a["operator_actor"])
    need(type(p["operator_max_until"]) is int and type(a["operator_until"]) is int and now<a["operator_until"]<=p["operator_max_until"]<=now+600)
    need(a["empty_only"] is True and all(a[k] is False for k in ("visibility_authorized","scope_authorized","receipt_authorized","enrollment_authorized","transport_authorized")))
    need(type(public) is bytes and len(public)==32 and type(signature) is bytes and len(signature)==64 and hexn(expected_public_sha,64)
         and digest(public)==p["signing_public_sha"]==expected_public_sha)
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,SIG_DOMAIN+approval_raw)
    except Exception:raise ValueError("product-test EMPTY visibility host HOLD") from None
    return VerifiedEmptyInstallCandidate(expected_approval_sha)

def protected_empty_candidate(*,policy_fd,approval_fd,signature_fd,public_fd,**expected):
    return verify_empty_signature_contract(policy_raw=_read_fd(policy_fd,8192),approval_raw=_read_fd(approval_fd,16384),
        signature=_read_fd(signature_fd,64),public=_read_fd(public_fd,32),**expected)

def require_reviewed_empty_host():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_VISIBILITY_EMPTY_HOST_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_EMPTY_HOST_PINS))
    for path,want in REVIEWED_EMPTY_HOST_PINS:
        raw=(ROOT/path).read_bytes()
        need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def scratch_identity(root,project,db,sql,profile):
    """Actual isolated archive topology only; never prints raw docker inspect."""
    require_reviewed_empty_host()
    need(type(root) is Path or isinstance(root,Path))
    st=root.lstat()
    need(root.is_absolute() and root.resolve()==root and not root.is_symlink() and stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700)
    need(type(project) is str and re.fullmatch(r"smarton-prospective115-[a-f0-9]{12}",project) is not None and root.name.startswith(project+"-") and hexn(db,64))
    a=json.loads(cmd("docker","inspect",db))[0]
    need(a["Id"]==db and a["State"]["Running"] is True and a["HostConfig"]["NetworkMode"]=="none" and not a["HostConfig"]["PortBindings"] and not a["HostConfig"]["Privileged"])
    need(a["Config"]["Image"]==PINNED_IMAGE and type(a["Image"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",a["Image"]) is not None)
    labels=a["Config"]["Labels"];need(labels.get("com.docker.compose.project")==project and labels.get("com.docker.compose.service")=="prospective-business-db")
    mounts=a["Mounts"];need(len(mounts)==2 and all(m["Type"]=="volume" for m in mounts))
    mapped={m["Destination"]:m["Name"] for m in mounts}
    data=project+"_prospective115-business-data";peer=project+"_prospective115-local-peer"
    need(mapped=={"/var/lib/postgresql/data":data,"/var/run/postgresql":peer})
    for name,kind in ((data,"prospective115-business-data"),(peer,"prospective115-local-peer")):
        v=json.loads(cmd("docker","volume","inspect",name))[0]
        need(v["Name"]==name and v["Driver"]=="local" and v["Scope"]=="local" and not v.get("Options") and v["Labels"].get("com.docker.compose.project")==project and v["Labels"].get("com.docker.compose.volume")==kind)
    archive=Path(os.environ["SMARTON_PROSPECTIVE_INSTALLER_SOURCE"])
    need(archive.is_absolute() and Path(profile.__file__).resolve().is_relative_to(archive.resolve()))
    def git(*args):return cmd("git","-c","safe.directory="+str(archive),"-C",str(archive),*args).decode().strip()
    need(git("rev-parse","HEAD")==ARCHIVE_COMMIT and git("rev-parse","HEAD^{tree}")==ARCHIVE_TREE and git("status","--porcelain")=="")
    need(profile.core.PLAN_SHA==PLAN_SHA and sql("smarton_admin","SELECT current_database()||'|'||session_user||'|'||(inet_client_addr() IS NULL)::text")=="smarton|smarton_admin|true")
    need(sql("smarton_admin","SHOW listen_addresses")=="")
    marker=sql("smarton_admin","SELECT scope||'|'||system_identifier||'|'||plan_sha256 FROM "+MARKER+".marker").split("|")
    need(len(marker)==3 and marker[0]==SCOPE and re.fullmatch("[0-9]{19,20}",marker[1]) is not None and marker[2]==PLAN_SHA)
    need(sql("smarton_admin","SELECT system_identifier::text FROM pg_control_system()")==marker[1])
    j=sql("smarton_admin","SELECT count(*)||'|'||encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex') FROM "+MARKER+".journal").split("|")
    need(len(j)==2 and j[0]=="230" and hexn(j[1],64))
    return project,db,a["Image"],data,peer,marker[1],j[1],PLAN_SHA,ARCHIVE_COMMIT,ARCHIVE_TREE
def empty_state(sql):
    q="""SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL
       AND NOT current115_product_stepup_v1.enabled()
       AND NOT current115_product_stepup_v1.product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL)
       AND (SELECT count(*) FROM current115_product_test_scope_v1.approved_scope)
          +(SELECT count(*) FROM current115_metadata_owner_v1.owner_decision)
          +(SELECT count(*) FROM current115_metadata_admission_v1.review_challenge)
          +(SELECT count(*) FROM current115_metadata_ui_v1.action_receipt)
          +(SELECT count(*) FROM current115_product_stepup_v1.state)
          +(SELECT count(*) FROM current115_product_stepup_v1.claimed)
          +(SELECT count(*) FROM current115_product_stepup_v1.consumed)
          +(SELECT count(*) FROM current115_metadata_admission_v1.review_decision)
          +(SELECT count(*) FROM current115_metadata_admission_v1.enrollment)
          +(SELECT count(*) FROM snapshot_v1.role_attempt)
          +(SELECT count(*) FROM snapshot_v1.manifest_broker_binding)
          +(SELECT count(*) FROM snapshot_v1.production_dispatch)
          +(SELECT count(*) FROM snapshot_v1.production_usage_receipt)=0
       AND (SELECT last_value=1 AND NOT is_called FROM current115_metadata_admission_v1.enrollment_epoch_seq)"""
    return sql("smarton_admin",q)=="t"

def observed_empty_scratch(root,project,db,sql,profile):
    identity=scratch_identity(root,project,db,sql,profile)
    need(empty_state(sql) and sql("smarton_admin","SELECT NOT "+S+".proof_enabled() AND to_regclass('"+S+".visibility_approval') IS NULL")=="t")
    # Verify actual dormant generated functions again on this isolated
    # target, not merely a past CI receipt. Original canonical pin remains.
    from tests.deploy.current115_product_test_current_proof_compiler import compile_current_proof
    from tests.deploy.current115_product_test_profile_compiler import compile_product_test_sources,ADMISSION,STEPUP
    from tests.deploy.current115_product_test_dormant_compatibility_probe import actual_body_sha,expected_body_sha
    archive=Path(os.environ["SMARTON_PROSPECTIVE_INSTALLER_SOURCE"])
    proof=compile_current_proof(archive);variants=compile_product_test_sources()
    for name in ("proof_enabled","proof_scope","proof_scope_current","proof_sources_current","proof_openai_config","proof_runtime_current","current_proof"):
        need(actual_body_sha(sql,"smarton_admin",S,name)==expected_body_sha(proof,S+"."+name))
    for key,schema,name in ((ADMISSION,"current115_metadata_admission_v1","parse_intent"),
        (ADMISSION,"current115_metadata_admission_v1","approve_verified_review"),
        (ADMISSION,"current115_metadata_admission_v1","reviewer_service"),
        (STEPUP,"current115_product_stepup_v1","action_current")):
        need(actual_body_sha(sql,"smarton_admin",schema,name)==expected_body_sha(variants[key],schema+"."+name))
    need(sql("smarton_admin","SELECT snapshot_v1.manifest_a01_runtime_pins()")=="t")
    catalog=snapshot(sql,"smarton_admin");need(hexn(catalog,64))
    need(old_without_test_policies(sql,"smarton_admin")==catalog)
    return EmptyScratchWitness(*identity,catalog,digest(canonical(REVIEWED_EMPTY_HOST_PINS)),POLICY_MAP_SHA,
        digest(visibility_install_proposal().encode("utf-8")),digest(visibility_retirement_proposal().encode("utf-8")))

def measured_policy_inventory(sql):
    """Nonsecret authoritative pg_get_expr output hashes, no activation pin."""
    raw=sql("smarton_admin","""SELECT coalesce(jsonb_agg(jsonb_build_array(n.nspname,c.relname,p.polname,p.polcmd::text,p.polpermissive,
      (SELECT string_agg(r.rolname::text,',' ORDER BY r.rolname) FROM pg_roles r WHERE r.oid=ANY(p.polroles)),
      encode(sha256(convert_to(coalesce(pg_get_expr(p.polqual,p.polrelid),''),'UTF8')),'hex'),
      encode(sha256(convert_to(coalesce(pg_get_expr(p.polwithcheck,p.polrelid),''),'UTF8')),'hex')) ORDER BY n.nspname,c.relname,p.polname),'[]'::jsonb)::text
      FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE p.polname IN ('product_test_current_read','product_test_current_lock_only')""")
    rows=json.loads(raw);need(type(rows) is list)
    expected={(t,"product_test_current_read","r") for t in POLICY_MAP}
    expected|={(t,"product_test_current_lock_only","w") for t,p in POLICY_MAP.items() if p.row_lock}
    need(len(rows)==len(expected) and {(r[1],r[2],r[3]) for r in rows}==expected)
    for r in rows:
        need(type(r) is list and len(r)==8 and r[0]=="snapshot_v1" and r[4] is True and r[5]=="snapshot_owner" and hexn(r[6],64) and hexn(r[7],64))
        need(r[7]==digest(("false" if r[3]=="w" else "").encode("ascii")))
    return rows

def install_retire_empty(root,project,db,sql,profile,*,policy_fd,approval_fd,signature_fd,public_fd,
                        expected_policy_sha,expected_approval_sha,expected_public_sha,check):
    """Only independently approved EMPTY sandbox; no actual scope registration.

    Host approval must originate from separately reviewed independent operator,
    not this host/app. Exact normalized expression inventory is a measurement
    for separate review, not automatically pinned activation authority.
    """
    require_reviewed_empty_host()
    witness=observed_empty_scratch(root,project,db,sql,profile)
    candidate=protected_empty_candidate(policy_fd=policy_fd,approval_fd=approval_fd,signature_fd=signature_fd,public_fd=public_fd,
        expected_policy_sha=expected_policy_sha,expected_approval_sha=expected_approval_sha,expected_public_sha=expected_public_sha,observed=witness,now=int(time.time()))
    need(type(candidate) is VerifiedEmptyInstallCandidate and candidate.visibility_authorized is False and candidate.scope_authorized is False)
    admin="smarton_admin";original=witness.historical_catalog_sha;installed=False;inventory=None
    try:
        sql(admin,visibility_install_proposal());installed=True
        need(scratch_identity(root,project,db,sql,profile)==tuple(asdict(witness)[k] for k in (
            "project","container_id","image_id","data_volume","peer_volume","cluster_identifier","journal_sha","plan_sha","archive_commit","archive_tree")))
        need(old_without_test_policies(sql,admin)==original and empty_state(sql))
        inventory=measured_policy_inventory(sql)
        # Actual expressions captured from exact executed reviewed DDL in an
        # isolated empty catalog; future activation needs independent review
        # and exact normalized-inventory digest pinned, not this return alone.
        check("visibility_host_actual_catalogue_measurement_only",True)
        need(sql(admin,"SELECT NOT "+S+".proof_enabled() AND "+S+".proof_scope() IS NULL AND NOT "+S+".observe_current() AND (SELECT count(*) FROM "+S+".visibility_approval)=0 AND (SELECT count(*) FROM "+S+".visibility_revoked)=0")=="t")
        check("visibility_host_actual_empty_no_scope_or_role",True)
        return digest(canonical(inventory))
    finally:
        if installed:
            # Fail closed if policy inventory unexpectedly changed; outer exact
            # disposable supervisor still destroys isolated scratch. Never
            # drop unrelated policies or grant/drop an unreviewed role.
            need(inventory is not None and measured_policy_inventory(sql)==inventory and old_without_test_policies(sql,admin)==original and empty_state(sql)
                 and sql(admin,"SELECT (SELECT count(*) FROM "+S+".visibility_approval)+(SELECT count(*) FROM "+S+".visibility_revoked)")== "0")
            sql(admin,visibility_retirement_proposal())
            need(snapshot(sql,admin)==original and empty_state(sql)
                 and sql(admin,"SELECT NOT EXISTS(SELECT FROM pg_policy WHERE polname IN ('product_test_current_read','product_test_current_lock_only')) AND NOT "+S+".proof_enabled()")=="t")
            check("visibility_host_actual_exact_catalogue_retired",True)
        else:
            need(snapshot(sql,admin)==original and empty_state(sql))

def verify_future_active_scope_candidate(panel,*,policy_fd,approval_fd,signature_fd,public_fd,**expected):
    """Closed future ACTIVE host binding; not a registration or grant.

    Separate accepted native product-test adapter and actual policy inventory
    pin required in the visibility supervisor. A signed empty-install
    approval cannot enter this path or activate any scope.
    """
    from tests.deploy.current115_product_test_visibility_supervisor import (
        require_reviewed_supervisor,read_actual_registered_scope,protected_candidate_from_fds,
        fixed_policy_inventory,REVIEWED_VISIBILITY_POLICY_CATALOG_SHA,
    )
    require_reviewed_supervisor()
    witness=read_actual_registered_scope(panel)
    need(digest(canonical(fixed_policy_inventory(panel)))==REVIEWED_VISIBILITY_POLICY_CATALOG_SHA)
    return protected_candidate_from_fds(policy_fd=policy_fd,approval_fd=approval_fd,signature_fd=signature_fd,public_fd=public_fd,witness=witness,**expected)
