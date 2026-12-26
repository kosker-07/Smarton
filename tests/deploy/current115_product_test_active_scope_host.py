"""Closed active-scope host integration, source review only.

Actual fresh native product-test customer request + canonical owner/current
and independent reviewer identity adapter are prerequisites, not predecessor
precursor receipts. Measured EMPTY catalogue digest is evidence only. No
temporary role creation/grant, receipt/stepup/enrollment/epoch/provider.
"""
from dataclasses import dataclass
from hashlib import sha1
import json,os,time
from pathlib import Path
from internal.auth.session import VerifiedIdentity
from internal.contracts.service import Context
from internal.runtime.current115_metadata_application_repository import MetadataCurrentContext
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_active_scope_contract import (
    ACTORS,TEST_PROFILE,TEST_NATIVE_PURPOSE,canonical,digest,hexn,need,
    parse_test_native_approval,product_test_reviewer_policy_commitment,parse_scope_policy,verify_test_scope_fds,
)
from tests.deploy.current115_product_test_current_proof_compiler import _witness_query,exact,HOST_PATH,HOST_BLOB
from tests.deploy.current115_product_test_visibility_overlay import S,POLICY_MAP_SHA,visibility_retirement_proposal
from tests.deploy.current115_product_test_visibility_supervisor import (
    require_reviewed_supervisor,read_actual_registered_scope,protected_candidate_from_fds,fixed_policy_inventory,exercise_reviewed_visibility,
)
from tests.deploy.current115_metadata_admission_probe import snapshot
from tests.deploy.current115_product_test_visibility_dormant_probe import old_without_test_policies

ROOT=Path(__file__).resolve().parents[2]
# Frozen independently measured EMPTY evidence; never activation authority.
MEASURED_EMPTY_POLICY_INVENTORY_SHA="7e535942b9a923354e61b665786e1f9d3d17f9ae405e2f9a86a151894b74036b"
MEASURED_EMPTY_POLICY_MAP_SHA="445ef08ad7ab6ff2b1a2ec8cbf01395b0357103cf9005dfd9bcda484fd32b34a"
REVIEWED_ACTIVE_HOST_PINS=()
REVIEWED_NATIVE_BUSINESS_ADAPTER_PINS=()
REVIEWED_ACTIVE_POLICY_CATALOG_SHA=None

@dataclass(frozen=True,slots=True,repr=False)
class FreshProductTestBusinessBinding:
    """Future exact reviewed release adapter result, never a customer DTO.

    This class is NOT proof. Actual host must call the independently
    reviewed adapter which verified actual protected business approval and
    actual fresh PG customer session + independent native reviewer identity.
    No such certified adapter in this source.
    """
    business_native_approval_sha:str
    native_identity_approval_sha:str
    native_key_policy_sha:str
    native_identity_profile_sha:str
    identity_policy_sha:str
    scratch_sha:str
    actual_scratch:dict
    request_key:str
    tenant_id:str
    actors:dict
    reviewer_external_sub:str
    public_spki:dict
    customer:Context
    reviewer:VerifiedIdentity
    historical_catalog_sha:str
    source_tree_sha:str
    installer_tree_sha:str
    topology_sha:str

def require_reviewed_active_host():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
         and os.getenv("SMARTON_PRODUCT_TEST_ACTIVE_VISIBILITY_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_ACTIVE_HOST_PINS) and bool(REVIEWED_NATIVE_BUSINESS_ADAPTER_PINS)
         and REVIEWED_ACTIVE_POLICY_CATALOG_SHA==MEASURED_EMPTY_POLICY_INVENTORY_SHA and POLICY_MAP_SHA==MEASURED_EMPTY_POLICY_MAP_SHA)
    for path,want in REVIEWED_ACTIVE_HOST_PINS+REVIEWED_NATIVE_BUSINESS_ADAPTER_PINS:
        raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def validate_binding_shape(binding):
    """Pure compatibility check. Never authentication or request authority."""
    need(type(binding) is FreshProductTestBusinessBinding and type(binding.customer) is Context and type(binding.reviewer) is VerifiedIdentity)
    need(type(binding.actors) is dict and set(binding.actors)==set(ACTORS) and len(set(binding.actors.values()))==8)
    a=binding.actors
    need((binding.customer.tenant,binding.customer.subject,binding.customer.mfa,binding.customer.can_submit)==(binding.tenant_id,a["subject"],True,True))
    need((binding.reviewer.tenant,binding.reviewer.subject,binding.reviewer.mfa)==(binding.tenant_id,a["proposed_metadata_reviewer_actor"],True))
    need(hexn(binding.request_key,48) and type(binding.actual_scratch) is dict and digest(canonical(binding.actual_scratch,newline=False))==binding.scratch_sha)
    need(binding.actual_scratch["approval_mount_sha"]==binding.business_native_approval_sha)
    need(all(hexn(x,64) for x in (binding.native_identity_profile_sha,binding.historical_catalog_sha,binding.topology_sha)))
    need(hexn(binding.source_tree_sha,40) and hexn(binding.installer_tree_sha,40))
    computed=product_test_reviewer_policy_commitment(native_identity_approval_sha=binding.native_identity_approval_sha,
        native_key_policy_sha=binding.native_key_policy_sha,business_native_approval_sha=binding.business_native_approval_sha,
        scratch_sha=binding.scratch_sha,request_sha=digest(binding.request_key.encode("ascii")),reviewer_external_sub=binding.reviewer_external_sub,
        tenant_id=binding.tenant_id,actors=a,public_spki=binding.public_spki)
    need(computed==binding.identity_policy_sha)
    return True

def read_locked_actual_context(c,binding,native):
    """Actual root locked approval witness, NOT reviewer current proof.

    Source-only until exact reviewed native adapter and actual fresh scope.
    No root witness substitutes for later same-reviewer-transaction proof.
    """
    require_reviewed_active_host()
    need(validate_binding_shape(binding))
    need(c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True))
    marker=c.execute("SELECT scope,system_identifier,plan_sha256 FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker WHERE system_identifier=(SELECT system_identifier::text FROM pg_control_system())").fetchall()
    need(len(marker)==1 and marker[0][1:]==(native.cluster_identifier,"e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58"))
    journal=c.execute("""SELECT count(*),encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex') FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal""").fetchone()
    need(journal==(230,native.journal_sha))
    query=_witness_query(exact(ROOT,HOST_PATH,HOST_BLOB))
    query=query.replace(") INTO actual\n      FROM",")\n      FROM").replace("(t,s,k,j,'A01','A01')","(%s,%s,%s,%s,'A01','A01')")
    a=binding.actors;k=binding.request_key;job=digest(("customer-strategy-stage-1|"+k+"|A01").encode("ascii"))[:48]
    rows=c.execute(query,(binding.tenant_id,a["subject"],k,job)).fetchall()
    need(len(rows)==1 and type(rows[0][0]) is dict)
    v=rows[0][0];v.update(profile_scope=marker[0][0],profile_cluster_identifier=marker[0][1],profile_plan_sha=marker[0][2],profile_journal_sha=journal[1])
    need(v["native_request_sha"]==native.native_request_sha and v["request_key"]==k and v["job_id"]==job)
    for key in ("subject","owner_actor","operator_actor","worker_actor","launch_reviewer_actor","configuration_reviewer_actor"):
        need(v[key]==a[key])
    need(type(v["run_policy_version"]) is int and type(v["limit_version"]) is int and time.time()<min(v["lease_until"],v["hold_until"],v["owner_review_until"],v["launch_review_until"],native.expires_at))
    need(c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),(SELECT count(*) FROM current115_metadata_admission_v1.review_decision),(SELECT count(*) FROM current115_product_stepup_v1.state)""").fetchone()==(0,0,0,0,0))
    return v

def register_reviewed_product_test_scope(panel,*,native_fd,expected_native_sha,policy_fd,expected_policy_sha,
                                         scope_fd,expected_scope_sha,signature_fd,public_fd,expected_public_sha):
    """Closed future genuine root product-test scope registration only.

    Exact independently reviewed release adapter must implement this
    method from actual protected business binding and fresh identities.
    No old precursor row, caller-provided approval dict or generic fallback.
    """
    require_reviewed_active_host()
    binding=panel.verify_fresh_product_test_business_binding()
    need(validate_binding_shape(binding))
    native=parse_test_native_approval(_read_fd(native_fd,1024),expected_sha=expected_native_sha,
        expected_request_sha=digest(binding.request_key.encode("ascii")),now=int(time.time()))
    need(native.digest==binding.business_native_approval_sha)
    policy=parse_scope_policy(_read_fd(policy_fd,16384),expected_sha=expected_policy_sha,expected_public_sha=expected_public_sha,
        native=native,identity_policy_sha=binding.identity_policy_sha,native_identity_approval_sha=binding.native_identity_approval_sha,
        native_key_policy_sha=binding.native_key_policy_sha,now=int(time.time()))
    with panel.admin_connect("smarton") as c:
        actual=read_locked_actual_context(c,binding,native)
        scope=verify_test_scope_fds(scope_fd=scope_fd,signature_fd=signature_fd,public_fd=public_fd,expected_sha=expected_scope_sha,
            expected_public_sha=expected_public_sha,policy=policy,native=native,actual_context=actual,actual_scratch=binding.actual_scratch,now=int(time.time()))
        need(scope.execution_authorized is False and scope.enrollment_authorized is False and scope.transport_authorized is False)
        # Independent root protected descriptor verified above; legitimate
        # exact test scope registration only. This is not visibility or receipt.
        with panel.connect("snapshot_owner") as owner:
            need(owner.execute("SELECT current_user,session_user,inet_client_addr() IS NULL").fetchone()==("snapshot_owner","snapshot_owner",True))
            need(owner.execute("SELECT "+S+".register_approved_scope(%s,%s)",(scope.canonical_record.decode("ascii"),scope.digest)).fetchone()==(True,))
            owner.commit()
        c.rollback()
    # Future exact native adapter MUST use original actual runtime role and
    # current guarded test collector; root witness alone is insufficient.
    try:
        runtime_context=panel.collect_original_product_test_runtime_context(binding.request_key,actual["job_id"],actual["worker_actor"],actual["request_sha"])
        need(type(runtime_context) is MetadataCurrentContext and runtime_context.execution_authorized is False)
        signed=json.loads(json.loads(scope.canonical_record)["intent_text"])["intent"]
        live=json.loads(runtime_context.canonical_record)
        need(type(live) is dict and all(signed.get(k)==value for k,value in live.items()) and all(live.get(k)==value for k,value in actual.items()))
    except Exception:
        # No observer/service privilege exists at scope stage. Irreversibly
        # close this registered test scope; never repair/extend the lease.
        with panel.connect("snapshot_owner") as owner:
            need(owner.execute("SELECT "+S+".revoke_approved_scope(%s)",(scope.digest,)).fetchone()==(True,))
            owner.commit()
        raise
    return scope

def verify_visibility_catalogue(panel):
    require_reviewed_active_host()
    require_reviewed_supervisor()
    actual_sha=digest(canonical(fixed_policy_inventory(panel)))
    need(actual_sha==REVIEWED_ACTIVE_POLICY_CATALOG_SHA==MEASURED_EMPTY_POLICY_INVENTORY_SHA)
    return actual_sha

def register_reviewed_visibility_only(panel,*,policy_fd,approval_fd,signature_fd,public_fd,expected_policy_sha,expected_approval_sha,expected_public_sha):
    """Second independent protected visibility approval, not receipt authority.

    Only after the genuine fresh product-test scope and original runtime
    context check; temporary reviewer role/observer grant is separately
    reviewed and not created by this function.
    """
    require_reviewed_active_host();verify_visibility_catalogue(panel)
    binding=panel.verify_fresh_product_test_business_binding();need(validate_binding_shape(binding))
    witness=read_actual_registered_scope(panel)
    need(witness.identity_policy_sha==binding.identity_policy_sha and witness.scratch_sha==binding.scratch_sha and witness.request_key==binding.request_key)
    approval=protected_candidate_from_fds(policy_fd=policy_fd,approval_fd=approval_fd,signature_fd=signature_fd,public_fd=public_fd,
        expected_policy_sha=expected_policy_sha,expected_approval_sha=expected_approval_sha,expected_public_sha=expected_public_sha,
        witness=witness,expected_identity_profile_sha=binding.native_identity_profile_sha,expected_source_tree_sha=binding.source_tree_sha,
        expected_installer_tree_sha=binding.installer_tree_sha,expected_topology_sha=binding.topology_sha,now=int(time.time()))
    need(approval.receipt_authorized is False and approval.execution_authorized is False)
    with panel.connect("snapshot_owner") as owner:
        need(owner.execute("SELECT current_user,session_user,inet_client_addr() IS NULL").fetchone()==("snapshot_owner","snapshot_owner",True))
        need(owner.execute("SELECT "+S+".register_visibility_approval(%s,%s)",(approval.canonical_record.decode("ascii"),approval.digest)).fetchone()==(True,))
        owner.commit()
    return approval,witness

def revoke_reviewed_active_visibility(panel,*,scope_digest,visibility_digest):
    """Revoke regardless of original lease expiry. No fresh identity needed.

    Outer independently reviewed protected scratch host verifies same actual
    target before calling and retires exact temporary service afterwards.
    """
    require_reviewed_active_host();verify_visibility_catalogue(panel)
    with panel.connect("snapshot_owner") as owner:
        need(owner.execute("SELECT current_user,session_user,inet_client_addr() IS NULL").fetchone()==("snapshot_owner","snapshot_owner",True))
        for fn,sha,table,rev in (("revoke_visibility_approval",visibility_digest,"visibility_approval","visibility_revoked"),("revoke_approved_scope",scope_digest,"approved_scope","revoked")):
            need(hexn(sha,64))
            rows=owner.execute("SELECT a.approval_sha, EXISTS(SELECT FROM "+S+"."+rev+") FROM "+S+"."+table+" a WHERE a.slot").fetchall()
            need(len(rows)==1 and rows[0][0]==sha)
            if not rows[0][1]:need(owner.execute("SELECT "+S+"."+fn+"(%s)",(sha,)).fetchone()==(True,))
        owner.commit()

@dataclass(frozen=True,slots=True,repr=False)
class ProtectedProductTestRetirementBinding:
    """Independent actual scratch retirement witness; may be expired identity.

    Future reviewed release host verifies exact protected scratch/descriptor
    and actual service credential/role retirement, never fresh user approval.
    """
    scope_digest:str
    visibility_digest:str
    scratch_sha:str
    historical_catalog_sha:str

def retire_reviewed_active_visibility(panel,*,scope_digest,visibility_digest):
    """After exact scope/visibility revoke and release's service retirement.

    Cleanup must not depend on fresh reviewer/customer identity or old lease.
    Never remove unrelated policies/roles. Failed catalogue witness means
    protected outer disposable scratch teardown, not broad cleanup.
    """
    require_reviewed_active_host();verify_visibility_catalogue(panel)
    binding=panel.verify_product_test_retirement_binding(scope_digest,visibility_digest)
    need(type(binding) is ProtectedProductTestRetirementBinding and (binding.scope_digest,binding.visibility_digest)==(scope_digest,visibility_digest))
    need(hexn(binding.scratch_sha,64) and hexn(binding.historical_catalog_sha,64))
    need(panel.admin("SELECT a.approval_sha,a.scratch_sha,EXISTS(SELECT FROM "+S+".revoked),v.approval_sha,EXISTS(SELECT FROM "+S+".visibility_revoked) FROM "+S+".approved_scope a JOIN "+S+".visibility_approval v ON v.scope_approval_sha=a.approval_sha WHERE a.slot")==[(scope_digest,binding.scratch_sha,True,visibility_digest,True)])
    need(panel.admin("SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL")==[(True,)])
    verify_visibility_catalogue(panel)
    # Exact baseline from this scratch, never reused EMPTY catalogue hash.
    def sql(actor,q):
        need(actor=="smarton_admin")
        with panel.admin_connect("smarton") as c:
            row=c.execute(q).fetchall();c.rollback()
        need(len(row)==1 and len(row[0])==1)
        return str(row[0][0])
    need(old_without_test_policies(sql,"smarton_admin")==binding.historical_catalog_sha)
    with panel.admin_connect("smarton") as c:
        need(c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True))
        c.commit();c.autocommit=True;c.execute(visibility_retirement_proposal(),prepare=False)
    need(snapshot(sql,"smarton_admin")==binding.historical_catalog_sha)
    need(panel.admin("""SELECT (SELECT count(*) FROM current115_metadata_admission_v1.review_decision),
      (SELECT count(*) FROM current115_product_stepup_v1.state),(SELECT count(*) FROM current115_product_stepup_v1.consumed),
      (SELECT count(*) FROM current115_metadata_admission_v1.enrollment),(SELECT count(*) FROM snapshot_v1.manifest_broker_binding),
      (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),
      (SELECT is_called FROM current115_metadata_admission_v1.enrollment_epoch_seq)""")==[(0,0,0,0,0,0,0,False)])
