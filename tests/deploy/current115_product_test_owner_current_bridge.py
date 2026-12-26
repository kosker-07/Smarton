"""Closed fresh product-test QUEUED -> canonical START/manifest/hold/PRESEND.

Source-only exact adaptation of independently proven canonical fixture
helpers. No prior reviewer request/receipt/lease, no fake customer session,
no direct insertion of customer request/run/queue/attempt history, no
broker/dispatch/key-cipher operation. No activation route or grants here.
Actual native business adapter, protected owner/current permission and
reviewed source pins required before any operation.
"""
from dataclasses import dataclass,asdict,replace
from hashlib import sha1,sha256
from pathlib import Path
from types import CodeType
import ast,json,os,secrets,sys,time
from psycopg.types.json import Jsonb
from internal.contracts.service import Context
from internal.auth.session import VerifiedIdentity
from tests.deploy.current115_product_test_owner_current_diagnostic import mark_owner
from internal.runtime.profile_repository import ProfileRepository
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.skills.role_execution import _json

ROOT=Path(__file__).resolve().parents[2]
CLAIM="tests/deploy/customer_current115_native_signed_a01_claim_ci.py"
POS="tests/deploy/customer_strategy_signed_a01_measured_positive_review_ci.py"
LAUNCH="tests/deploy/customer_current115_native_prospective_launch_ci.py"
HANDOFF="tests/deploy/current115_native_four_stage_handoff.py"
OP="tests/postgres/customer_strategy_operator_root_fixture.py"
OP_PROCESS="internal/runtime/customer_strategy_operator_process.py"
PRODUCT_DB_HOST="business.product-test.smarton.invalid"
OP_PROCESS_PURPOSE="product-test-strategy-operator-once-v1"
OP_GATE="SMARTON_PRODUCT_TEST_STRATEGY_OPERATOR_ENABLE"
PINS={CLAIM:"a5d2e970eccacacad9d9d56e1f1fc86cd4162f8d",POS:"5160d13408d7d38c5e001c46c3cc44645ef7e00a",
 LAUNCH:"2b5654206693dc23f9bc93869397522065402716",HANDOFF:"1ce6723e9f9cbd66fb11eedca301183ae9e0a230",
 OP:"507e74ca7f14045b234cd6a82482c3cdfedb9910",OP_PROCESS:"7601e358a9629b77fae063d99704aa434e8dfc81"}
REVIEWED_PRODUCT_TEST_OWNER_BRIDGE_PINS=(
    ("tests/deploy/customer_current115_native_signed_a01_claim_ci.py","a5d2e970eccacacad9d9d56e1f1fc86cd4162f8d"),
    ("tests/deploy/customer_strategy_signed_a01_measured_positive_review_ci.py","5160d13408d7d38c5e001c46c3cc44645ef7e00a"),
    ("tests/deploy/customer_current115_native_prospective_launch_ci.py","2b5654206693dc23f9bc93869397522065402716"),
    ("tests/deploy/current115_native_four_stage_handoff.py","1ce6723e9f9cbd66fb11eedca301183ae9e0a230"),
    ("tests/postgres/customer_strategy_operator_root_fixture.py","507e74ca7f14045b234cd6a82482c3cdfedb9910"),
    ("internal/runtime/customer_strategy_operator_process.py","7601e358a9629b77fae063d99704aa434e8dfc81"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("tests/deploy/current115_product_test_peer_root_operator.py","192592a6c2d679b149c7a029b253caefc367191e"),
    ("tests/deploy/current115_product_test_owner_current_diagnostic.py","faf754f695f07d7d441f554a3d799d0c6db48b7e"),
    ("tests/deploy/current115_product_test_continued_diagnostic.py","e6bc3d2abf4a64c574919a2d728b5f44ee703cfe"),
    ("tests/deploy/current115_product_test_phase1_handoff.py","54c4eea582f7c8a3c5da72a6de5a4b26bdc1dced"),
)
REVIEWED_FRESH_CUSTOMER_ADAPTER_PINS=(
    ("tests/deploy/current115_product_test_business_scratch_supervisor.py","1ec83200a3611ec2d75c78cbc35bebe1c32bac09"),
    ("tests/deploy/current115_product_test_business_identity_only.py","0399ed9bf964633fa6ffa182828d41ef6cc34742"),
    ("tests/deploy/current115_product_test_canonical_session_witness.py","824e10e0cecaab1a16917dfd2cddea3414fe9663"),
    ("tests/deploy/current115_product_test_continued_session_witness.py","a3be074f0eedd1950575d8a999750388e160cfd0"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("internal/runtime/current115_product_test_canonical_customer.py","8e1bbea9461465469d68349fb89096001b51583c"),
    ("internal/runtime/current115_product_test_business_roles.py","59eb0895a81aa6e2f86ef9af6ad3fae873df216b"),
    ("tests/deploy/current115_product_test_reviewer_native.py","fd33527f87cc88ee961146f8095a233d235db168"),
    ("tests/deploy/current115_product_test_reviewer_native_browser.py","69034ef14549f5e02378948cf7bf361d38afc43d"),
    ("tests/deploy/current115_product_test_reviewer_initial_browser_child.py","055d329b5335d73c15a5ad5230cf9718244780b9"),
)
STAGES=("A01","A02","A13","A14","GM")
LIMIT="customer_strategy_limit_admin"
OWNER_CURRENT_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_V1"
START_ROLES=frozenset(("customer_strategy_starter","customer_strategy_dispatcher",LIMIT))
A01_ROLES=frozenset(("a01_source_approver","a01_source_importer","a01_plan_reader","a01_source_reader","a01_hold_writer","vault_admin_issuer","vault_writer","owner_spend_approver","role_attempt_runtime","customer_strategy_manifest_gate","profile_writer","profile_approver","customer_strategy_launch_reviewer","browser_session_runtime"))
def need(ok):
    if ok is not True:raise ValueError("product-test owner/current bridge HOLD")
def exact(path):
    raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==PINS[path]);return raw.decode()
def swap(source,old,new):
    need(source.count(old)==1);return source.replace(old,new,1)
def function(source,name):
    tree=ast.parse(source);nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name]
    need(len(nodes)==1);return ast.get_source_segment(source,nodes[0])+"\n"
def h(raw):return sha256(raw if type(raw) is bytes else raw.encode()).hexdigest()
def product_owner_current_guard():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_PRODUCT_TEST_OWNER_BRIDGE_PINS) and bool(REVIEWED_FRESH_CUSTOMER_ADAPTER_PINS))
    for path,want in REVIEWED_PRODUCT_TEST_OWNER_BRIDGE_PINS+REVIEWED_FRESH_CUSTOMER_ADAPTER_PINS:
        raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def compile_product_test_operator_sources():
    """Separate test-only private root-FD process/harness source strings.

    Old process pins its Railway host; never alias or silently repin it.
    Retain exact FD/UID/TLS/role/SQL checks in a distinct test variant.
    The actual reviewed outer host writes only this private scratch copy.
    """
    process=exact(OP_PROCESS)
    process=swap(process,"HOST='smarton-customer-db.railway.internal'","HOST='"+PRODUCT_DB_HOST+"'")
    process=swap(process,"GATE='SMARTON_CUSTOMER_STRATEGY_OPERATOR_ENABLE'","GATE='"+OP_GATE+"'")
    process=swap(process,"x['purpose']=='customer-strategy-operator-once-v1'","x['purpose']=='"+OP_PROCESS_PURPOSE+"'")
    fixture=exact(OP)
    fixture=swap(fixture,"host=smarton-customer-db.railway.internal","host="+PRODUCT_DB_HOST)
    fixture=swap(fixture,"'SMARTON_CUSTOMER_STRATEGY_OPERATOR_ENABLE':'approved_once'","'"+OP_GATE+"':'approved_once'")
    fixture=swap(fixture,"o['fixture']=='disposable-strategy-operator-mtls-v1'","o['fixture']=='disposable-product-test-strategy-operator-mtls-v1'")
    fixture=swap(fixture,"    assert os.getuid()==0","    assert os.getuid()==0 and os.getenv('SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY')=='yes'")
    fixture=swap(fixture,"source=Path(__file__).resolve().parents[2]/'internal'","source=Path("+repr(str(ROOT))+")/'internal'")
    anchor="        assert (source/'runtime/customer_strategy_operator_process.py').read_bytes()==(app/'internal/runtime/customer_strategy_operator_process.py').read_bytes()"
    fixture=swap(fixture,anchor,anchor+"\n        private_process=app/'internal/runtime/customer_strategy_operator_process.py'\n        private_process.write_text("+repr(process)+",encoding='utf-8')")
    return process,fixture

def compile_owner_current_sources(*,fixture_profile="strict40"):
    """Return fixed source strings only. No role activation, DB or exec."""
    need(type(fixture_profile) is str and fixture_profile in ("strict40","strict39"))
    claim=exact(CLAIM);pos=exact(POS);launch=exact(LAUNCH);handoff=exact(HANDOFF);exact(OP)
    compile_product_test_operator_sources()
    operator="""def operator(panel,mode,key,variant="normal"):
    product_owner_current_guard()
    # Exact separately reviewed product-test root FD adapter compiles the
    # private fixed host/process variant; no generic source or DSN input.
    return panel.invoke_product_test_root_operator(mode,key,variant)
"""
    start=function(claim,"run_start")
    a=start.index('    t,s=panel.tenant,panel.subject;actor="synthetic-strategy-operator"')
    b=start.index('    check("bridge_wrong_operator_OS_identity_refused"',a)
    start=start[:a]+"""    t,s=panel.tenant,panel.subject;actors=panel.product_test_binding.record()["actors"]
    actor=actors["operator_actor"];owner=actors["owner_actor"]
    panel.activate_product_test_start_roles(START_ROLES)
    check("product_test_actual_independently_enrolled_owner_start_principals",panel.admin("SELECT duty,actor,active FROM snapshot_v1.customer_strategy_principal WHERE tenant_id=%s ORDER BY duty",(t,))==[("POLICY",owner,True),("START",actor,True)])
    check("product_test_actual_independent_owner_start_memberships",panel.admin("SELECT subject,member_role,active FROM snapshot_v1.membership WHERE tenant_id=%s AND subject=ANY(%s) ORDER BY subject",(t,[owner,actor]))==sorted([(owner,"customer_strategy_owner",True),(actor,"customer_strategy_operator",True)]))
"""+start[b:]
    # Diagnostics only inside exact regenerated historical START/round path.
    for needle,stage in (('    panel.activate_product_test_start_roles(START_ROLES)','owner_bridge_start_activate'),
        ('    check("product_test_actual_independently_enrolled_owner_start_principals"','owner_bridge_start_principals'),
        ('    check("product_test_actual_independent_owner_start_memberships"','owner_bridge_start_memberships'),
        ('    check("bridge_wrong_operator_OS_identity_refused"','owner_bridge_wrong_uid'),
        ('    check("bridge_start_without_independent_owner_window_refused"','owner_bridge_no_window'),
        ('    check("bridge_actual_independent_policy_window"','owner_bridge_window'),
        ('    check("bridge_actual_signed_root_START"','owner_bridge_actual_start'),
        ('    check("bridge_duplicate_START_closed"','owner_bridge_duplicate_start'),
        ('    check("bridge_actual_independent_round"','owner_bridge_round'),
        ('    check("bridge_exact_five_planned_zero_generation"','owner_bridge_five_jobs')):
        start=swap(start,needle,'    mark_owner("'+stage+'")\n'+needle)
    # Independently signed NEW initial business entitlement, not a renewal
    # of operation TTL or archived START gate. Recheck actual exact q/l
    # after owner window approval, immediately before actual START only.
    start=swap(start,'    mark_owner("owner_bridge_actual_start")\n    check("bridge_actual_signed_root_START"',
        '    mark_owner("owner_panel_business_entitlement")\n    check("product_test_fresh_business_entitlement_before_start",panel.verify_business_entitlement_before_start(panel.product_test_binding))\n    mark_owner("owner_bridge_actual_start")\n    check("bridge_actual_signed_root_START"')
    if fixture_profile=="strict39":
        # Only the already-proven deliberate historical duplicate negative
        # test is omitted in this explicit preliminary-only fixture variant.
        # The actual START operator/production refusal remains unchanged.
        start=swap(start,'    mark_owner("owner_bridge_duplicate_start")\n    check("bridge_duplicate_START_closed",operator(panel,"start",key)=="ALREADY")\n',"")
        need("bridge_duplicate_START_closed" not in start and "owner_bridge_duplicate_start" not in start)
    # Original root operator script untouched, product scope checked outside.
    profile=function(launch,"profiles_before_manifest")
    profile=swap(profile,"    guard()","    product_owner_current_guard()")
    prospective=function(launch,"prospective_setup")
    prospective=swap(prospective,"    guard()","    product_owner_current_guard()")
    prospective=swap(prospective,"    exact(HANDOFF,HANDOFF_BLOB)\n    from current115_native_four_stage_handoff import prepare_manifest\n","    prepare_manifest=product_prepare_manifest\n")
    # Exact original read-only all-five manifest preflight, only the
    # fixture launch guard becomes this distinct closed product-test guard.
    handoff=swap(handoff,'    _need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_CURRENT115_NATIVE_CHAIN_DISPOSABLE_ONLY")=="yes")',
        "    product_owner_current_guard()")

    boundary="    # Actual independent launch review of this immutable signed plan."
    need(pos.count(boundary)==1)
    i=pos.index(boundary);end="    from signed_a01_mtls_broker_actual_case import run as wire";need(pos.count(end)==1);j=pos.index(end,i)
    source=pos[:i];fragment=pos[i:j]
    source=swap(source,'worker="synthetic-A01-worker";reviewer="synthetic-A15-reviewer";scope="synthetic-A01-scope"',
        'worker=panel.product_test_binding.record()["actors"]["worker_actor"];reviewer=panel.product_test_binding.record()["actors"]["configuration_reviewer_actor"];scope="synthetic-A01-scope"')
    # Actual root-approved actors must already be enrolled in this fresh
    # product-test scratch. No membership/history fabricated in bridge.
    old='''        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_A01',true),(%s,%s,'artifact_reviewer_A15',true),(%s,%s,'customer_strategy_launch_approver',true),(%s,%s,'customer_strategy_transport_broker',true)",(t,worker,t,reviewer,t,"synthetic-independent-A01-launch",t,"synthetic-independent-A01-broker"))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_evidence',true)",(t,"synthetic-independent-A01-evidence"))'''
    new='''        launch_actor=panel.product_test_binding.record()["actors"]["launch_reviewer_actor"]
        check("product_test_fresh_independent_enrolled_A01_roles",panel.admin("SELECT subject,member_role,active FROM snapshot_v1.membership WHERE tenant_id=%s AND subject=ANY(%s) ORDER BY subject",(t,[worker,reviewer,launch_actor])),sorted([(worker,"artifact_producer_A01",True),(reviewer,"artifact_reviewer_A15",True),(launch_actor,"customer_strategy_launch_approver",True)]))'''
    source=swap(source,old,new)
    # Vault browser session uses the genuine native customer session issued
    # for the exact actual request, never mint VerifiedIdentity from fields.
    source=swap(source,'    authority=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database="smarton")\n',"")
    source=swap(source,"    token=authority.issue(VerifiedIdentity(t,s,True));d=session_digest(token)",'''    d,context=panel.verify_fresh_product_test_customer_session(key)
    if type(d) is not bytes or len(d)!=32:raise ValueError("actual product customer session unavailable")
    check("product_test_actual_request_session_reverified",context,Context(t,s,True,True))''')
    source=swap(source,'    gen=BrowserGenerations(factory("browser_session_runtime"),expected_database="smarton")','''    gen=BrowserGenerations(factory("browser_session_runtime"),expected_database="smarton")
    check("product_test_browser_generation_exact_archived_RPC_no_table_access",gen.ready())''')
    # Existing reviewed independent profile import APIs and same manifest plan.
    anchor='    check("positive_private_synthetic_vault_cap",vault.handle(Context(t,s,True),"cap",{"monthlyCapMinor":100},vb),Response(200,{"configured":True}))'
    source=swap(source,anchor,anchor+'\n    STATE["profiles"]=prospective_profiles(panel,d)')
    anchor='STATE.update(t=t,s=s,j=j,root=key,worker=worker,reviewer=reviewer,source=source,config=cfg.commitment(),cfg_body=cfg_body,plan=plan,execution=p,authority=a,request=request)'
    source=swap(source,anchor,anchor[:-1]+",configuration=cfg)")
    source=swap(source,'        c.execute("INSERT INTO snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,%s)",(t,STATE["config"],STATE["cfg_body"],reviewer))\n',"")
    source=swap(source,'''    retire_roles(panel)
    print(json.dumps({"actual_signed_A01_independent_acceptance":True,"actual_fixture_tls_calls":1,"actual_A01_accepted":True,"provider_calls":0,"production":False,"passed":len(CHECKS),"failed":0,"checks":CHECKS},sort_keys=True),flush=True)''',"    # Original role retirement handled by separately reviewed outer host.")
    # No key resolution or transport RPC even as a negative probe in this
    # product-test bridge. Preserve actual claim, exact zero-row assertions.
    cut=source.index("    def no_cipher():")
    source=source[:cut]+'''    check("product_test_claim_exact_no_dispatch_or_usage",count_state(),[("RUNNING",1,1,0,0)])
'''
    fragment=swap(fragment,'rr="customer_strategy_launch_reviewer";br="customer_strategy_transport_broker"','rr="customer_strategy_launch_reviewer"')
    fragment=swap(fragment,'ra="synthetic-independent-A01-launch";ba="synthetic-independent-A01-broker"','ra=panel.product_test_binding.record()["actors"]["launch_reviewer_actor"]')
    fragment=swap(fragment,'        c.execute("INSERT INTO snapshot_v1.manifest_broker_binding VALUES(%s,%s,%s,%s,\'A01\',%s,1)",(br,t,s,j,ba));c.commit()','        c.commit()')
    a=fragment.index("    with db() as c:");b=fragment.index('    check("launch_no_revocation_or_broker_send"',a)
    fragment=fragment[:a]+'''    check("product_test_presend_zero_dispatch_usage",count_state(),[("RUNNING",1,1,0,0)])
'''+fragment[b:]
    source+=fragment+'\n    STATE["product_current_capsule"]=capture_product_test_current(panel,key,envelope,a,request,attempt,repo,STATE)\n'
    for forbidden in ("INSERT INTO snapshot_v1.customer_strategy_request","INSERT INTO snapshot_v1.customer_strategy_run","INSERT INTO snapshot_v1.queue_job","INSERT INTO snapshot_v1.role_attempt","INSERT INTO snapshot_v1.manifest_broker_binding","consume_production_dispatch(","resolve_customer_key_cipher(","authority.issue(VerifiedIdentity("):
        need(forbidden not in source and forbidden not in start)
    return {"start":operator+"\n"+start,"profiles":profile,"prospective":prospective,"handoff":handoff,"claim_launch":source}

# Static source preparation only. The code is immutable and belongs to the same
# root supervisor process; it contains no binding, identity, permission, time,
# DB/session or role material. No code object is supplied by a caller.
_BRIDGE_CODE_NAMES=("start","profiles","prospective","handoff","claim_launch")
_BRIDGE_CODE_LABELS=("<reviewed-product-test-start>","<reviewed-product-test-profile-import>","<reviewed-product-test-prospective>","<reviewed-product-test-manifest-preflight>","<reviewed-product-test-A01-current>")
@dataclass(frozen=True,slots=True,repr=False,init=False)
class _PreparedOwnerCurrentCode:
    _code:tuple
    _fixture_profile:str
    def __init__(self,fixture_profile="strict40"):
        sources=compile_owner_current_sources() if fixture_profile=="strict40" else compile_owner_current_sources(fixture_profile=fixture_profile)
        labels=_bridge_code_labels(fixture_profile)
        object.__setattr__(self,"_fixture_profile",fixture_profile)
        need(set(sources)==set(_BRIDGE_CODE_NAMES))
        object.__setattr__(self,"_code",tuple(compile(sources[name],label,"exec") for name,label in zip(_BRIDGE_CODE_NAMES,labels)))
    def code(self,name):
        need(name in _BRIDGE_CODE_NAMES)
        return self._code[_BRIDGE_CODE_NAMES.index(name)]

def _bridge_code_labels(fixture_profile):
    need(type(fixture_profile) is str and fixture_profile in ("strict40","strict39"))
    return _BRIDGE_CODE_LABELS if fixture_profile=="strict40" else ("<reviewed-product-test-start-strict39-preliminary>",)+_BRIDGE_CODE_LABELS[1:]

def _require_fixture_profile(fixture_profile):
    need(type(fixture_profile) is str and fixture_profile in ("strict40","strict39"))
    if fixture_profile=="strict39":
        from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
        _profile_preconditions(roles=("parent",))

def prepare_owner_current_code(*,fixture_profile="strict40"):
    """Compile pinned source only, before either permission/identity clock."""
    product_owner_current_guard()
    _require_fixture_profile(fixture_profile)
    return _PreparedOwnerCurrentCode(fixture_profile)

def verify_prepared_owner_current_code(prepared,*,fixture_profile="strict40"):
    """Recheck original live source guard and all original historical pins."""
    product_owner_current_guard()
    _require_fixture_profile(fixture_profile)
    for path in PINS:exact(path)
    need(type(prepared) is _PreparedOwnerCurrentCode and prepared._fixture_profile==fixture_profile and type(prepared._code) is tuple and len(prepared._code)==len(_BRIDGE_CODE_NAMES))
    need(all(type(code) is CodeType and code.co_filename==label for code,label in zip(prepared._code,_bridge_code_labels(fixture_profile))))
    return prepared

@dataclass(frozen=True,slots=True,repr=False)
class ProductTestOwnerCurrentPermission:
    """Future independently signed protected owner/current approval result."""
    approval_sha:str
    binding_sha:str
    request_key:str
    owner_actor:str
    operator_actor:str
    expires_at:int
    owner_cap_micro:int
    execution_authorized:bool=False
@dataclass(frozen=True,slots=True,repr=False)
class ProductTestCurrentCapsule:
    """Same-process actual canonical current only, never serializable history."""
    authority:object
    request:object
    attempt:object
    repository:object
    source_plan:object
    envelope:dict
    profiles:dict
    execution_authorized:bool=False

def capture_product_test_current(panel,key,envelope,a,request,attempt,repo,state):
    product_owner_current_guard()
    need(repo.current(a.key)==a and a.key.lease_generation==1 and time.time()+8<a.lease_until)
    t,s=a.key.tenant,a.key.subject
    need(panel.admin("SELECT m.envelope,m.owner_actor,m.operator_actor,l.reviewer_actor,at.state,q.state,q.generation FROM snapshot_v1.customer_strategy_manifest m JOIN snapshot_v1.manifest_launch_approval l ON (l.tenant_id,l.subject,l.request_key)=(m.tenant_id,m.subject,m.request_key) JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(l.tenant_id,l.subject,l.job_id) JOIN snapshot_v1.role_attempt at ON (at.tenant_id,at.subject,at.job_id,at.lease_generation)=(q.tenant_id,q.subject,q.request_key,q.generation) WHERE (m.tenant_id,m.subject,m.request_key,l.job_id)=(%s,%s,%s,%s)",(t,s,key,a.key.job_id))==[(envelope,panel.product_test_binding.record()["actors"]["owner_actor"],panel.product_test_binding.record()["actors"]["operator_actor"],panel.product_test_binding.record()["actors"]["launch_reviewer_actor"],"PRESEND","RUNNING",1)])
    need(panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")==[(0,0,0,0)])
    return ProductTestCurrentCapsule(a,request,attempt,repo,state["plan"],dict(envelope),dict(state["profiles"]))

def _run_product_test_start_prefix(panel,binding,permission,check,*,prepared_code,fixture_profile="strict40"):
    """Future exact reviewed fresh canonical bridge, never called in this source.

    Adapter must independently verify actual protected customer request and
    owner/current permission; no caller-created binding/permission authorizes
    operation. Existing actual customer callback session digest is rechecked
    against PG, and fresh independent reviewer identity readiness is required
    before claiming original lease for eventual continued scope. No provider.
    """
    mark_owner("owner_bridge_gate")
    product_owner_current_guard()
    mark_owner("owner_bridge_binding")
    from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
    need(type(binding) is ProductTestCanonicalBinding and type(permission) is ProductTestOwnerCurrentPermission)
    v=binding.record();key=v["request_key"];actors=v["actors"]
    mark_owner("owner_bridge_permission")
    need(panel.verify_fresh_product_test_queued_binding()==binding and panel.verify_product_test_owner_current_permission()==permission)
    need(type(permission.approval_sha) is str and len(permission.approval_sha)==64 and all(x in "0123456789abcdef" for x in permission.approval_sha) and type(permission.expires_at) is int and permission.binding_sha==binding.digest and permission.request_key==key and permission.owner_actor==actors["owner_actor"] and permission.operator_actor==actors["operator_actor"] and permission.owner_cap_micro==50000 and permission.execution_authorized is False and time.time()<permission.expires_at<=v["expires_at"])
    mark_owner("owner_bridge_actor")
    need((panel.tenant,panel.subject)==(v["tenant"],actors["customer_subject"]))
    mark_owner("owner_bridge_request")
    need(panel.admin("""SELECT count(*) FROM snapshot_v1.customer_strategy_request r
      WHERE (r.tenant_id,r.subject,r.request_key)=(%s,%s,%s) AND r.valid_until>clock_timestamp()
      AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_run u WHERE (u.tenant_id,u.subject,u.request_key)=(r.tenant_id,r.subject,r.request_key))
      AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_end e WHERE (e.tenant_id,e.subject,e.request_key)=(r.tenant_id,r.subject,r.request_key))""",(panel.tenant,panel.subject,key))==[(1,)])
    mark_owner("owner_bridge_zero")
    need(panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_run_job),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest),(SELECT count(*) FROM snapshot_v1.role_attempt),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")==[(0,0,0,0,0)])
    # Actual request session must independently reverify before START, not
    # just a claimed QUEUED row. No raw token or issue() from a constructed identity.
    mark_owner("owner_bridge_session")
    d,context=panel.verify_fresh_product_test_customer_session(key)
    need(type(d) is bytes and len(d)==32)
    # Existing customer app's fixed witness revalidates the actual PG
    # customer session and exact request. Never move its resolver TLS identity
    # into root/A01 clients or infer Context from a digest alone.
    need(context==Context(panel.tenant,panel.subject,True,True))
    panel.product_test_binding=binding
    mark_owner("owner_bridge_compile")
    prepared=verify_prepared_owner_current_code(prepared_code,fixture_profile=fixture_profile)
    common=dict(globals(),product_owner_current_guard=product_owner_current_guard)
    exec(prepared.code("start"),common)
    mark_owner("owner_bridge_start")
    common["run_start"](panel,key,check)
    return v,actors,key,prepared,common

def run_product_test_start_only(panel,binding,permission,check,*,prepared_code,fixture_profile="strict40"):
    """Canonical START/round only. No A01 code execution or role activation."""
    from tests.deploy.current115_product_test_phase1_handoff import gate
    gate()
    _run_product_test_start_prefix(panel,binding,permission,check,prepared_code=prepared_code,fixture_profile=fixture_profile)

def run_product_test_owner_current(panel,binding,permission,check,*,prepared_code):
    v,actors,key,prepared,common=_run_product_test_start_prefix(panel,binding,permission,check,prepared_code=prepared_code)
    mark_owner("owner_bridge_profiles_compile")
    hs=dict(common);exec(prepared.code("handoff"),hs)
    common["product_prepare_manifest"]=hs["prepare_manifest"]
    exec(prepared.code("profiles"),common)
    exec(prepared.code("prospective"),common)
    mark_owner("owner_bridge_claim_compile")
    ns=dict(common,__name__="product_test_owner_current",__file__=str(ROOT/POS))
    exec(prepared.code("claim_launch"),ns)
    ns["connect"]=lambda _panel,role:panel.tls(role)
    ns["ROLES"]=A01_ROLES;ns["secrets_material"]=secrets.token_bytes(32)
    ns["open_roles"]=lambda _panel,_cmd:panel.activate_product_test_A01_roles(A01_ROLES)
    ns["prospective_profiles"]=lambda p,d:common["profiles_before_manifest"](p,d,check)
    mark_owner("owner_bridge_configuration")
    envelope={}
    for stage in STAGES:
        d=lambda x:h("unbound-product-test:"+stage+":"+x)
        cfg=OpenAIReviewedConfiguration(panel.tenant,"openai","gpt-approved-test",d("tokenizer"),d("pricing"),4096,256,1,1,int(time.time())+1800)
        envelope[stage]={"provider":"openai","model":cfg.model,"config_sha":cfg.commitment(),"credential_ref":"ref-unbound-product-test-"+stage,"credential_generation":1,"source_version_sha":d("unattested"),"purpose":"strategy-draft:"+stage,"cap_micro":1000}
    # Genuine fresh reviewer identity readiness before lease acquisition.
    mark_owner("owner_bridge_reviewer")
    identity=panel.verify_fresh_product_test_reviewer_identity_before_claim(binding)
    need(type(identity) is VerifiedIdentity and (identity.tenant,identity.subject,identity.mfa)==(v["tenant"],actors["metadata_reviewer_actor"],True))
    mark_owner("owner_bridge_before_manifest")
    ns["before_manifest"](panel,key,envelope,panel.cmd)
    mark_owner("owner_bridge_prospective")
    envelope=common["prospective_setup"](panel,key,v["native_request_sha"],envelope,ns,check)
    mark_owner("owner_bridge_owner_manifest")
    with panel.tls(LIMIT) as c:
        need(c.execute("SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+interval '30 minutes',50000,%s)",(panel.subject,key,Jsonb(envelope))).fetchone()==(True,))
        c.commit()
    mark_owner("owner_bridge_after_manifest")
    ns["after_manifest"](panel,key,envelope,panel.cmd)
    mark_owner("owner_bridge_capsule")
    capsule=ns["STATE"]["product_current_capsule"]
    need(type(capsule) is ProductTestCurrentCapsule and capsule.execution_authorized is False)
    return capsule
