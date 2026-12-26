"""New actual native current115 prospective all-five manifest; claim A01 only.
Exact previous claim-only fixture stays immutable. New scratch root, physical
clone, operator gates and separate profile/version inputs, no later execution.
"""
from dataclasses import asdict,replace
from hashlib import sha1,sha256
from pathlib import Path
import json,os,secrets,time
from psycopg.types.json import Jsonb
from internal.runtime.profile_repository import ProfileRepository
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.skills.role_execution import _json

ROOT=Path(__file__).resolve().parents[2]
CLAIM="tests/deploy/customer_current115_native_signed_a01_claim_ci.py"
CLAIM_BLOB="a5d2e970eccacacad9d9d56e1f1fc86cd4162f8d"
HANDOFF="tests/deploy/current115_native_four_stage_handoff.py"
HANDOFF_BLOB="1ce6723e9f9cbd66fb11eedca301183ae9e0a230"
STAGES=("A01","A02","A13","A14","GM")
PROFILES=frozenset(("profile_writer","profile_approver"))
def guard():
    assert os.geteuid()==0 and (os.getenv("GITHUB_ACTIONS"),os.getenv("GITHUB_REPOSITORY"),os.getenv("SMARTON_CURRENT115_NATIVE_CHAIN_DISPOSABLE_ONLY"))==("true","kosker-07/Smarton","yes")
def exact(path,blob):
    raw=(ROOT/path).read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob
    return raw.decode()
def swap(code,a,b):
    assert code.count(a)==1,"prospective exact fixture anchor differs"
    return code.replace(a,b,1)
def profiles_before_manifest(panel,d,check):
    guard()
    repo=ProfileRepository(lambda:panel.tls("profile_reader"),writer=lambda:panel.tls("profile_writer"),approver=lambda:panel.tls("profile_approver"),expected_database="smarton")
    until=int(time.time())+3600;versions={}
    check("prospective_new_native_request_initial_no_profile_versions",panel.admin("SELECT count(*) FROM profile_v1.profile WHERE tenant_id=%s",(panel.tenant,))==[(0,)])
    for kind,value in (("brand",{"name":"Fixture Brand"}),("goal",{"registrations":100})):
        aid=secrets.token_bytes(32);source="fixture-gm-"+kind
        check("prospective_independent_profile_approval_"+kind,repo.approve_import(d,aid,kind,source,value,until,300))
        response=repo.import_profile(d,aid,kind,source,value,until)
        check("prospective_actual_versioned_profile_import_"+kind,response.status==200 and type(response.body.get("version")) is int and type(response.body.get("payload_sha256")) is str)
        versions[kind]=(response.body["version"],response.body["payload_sha256"])
    check("prospective_two_exact_genuine_profile_versions_before_manifest",panel.admin("SELECT kind,version,payload_sha256 FROM profile_v1.profile WHERE tenant_id=%s ORDER BY kind",(panel.tenant,))==[(k,*versions[k]) for k in sorted(versions)])
    return versions
def prepare_measured_source(source):
    # Exact reviewed A01 source remains unchanged outside this new fixture.
    # Profiles exist before the A01 lease and before *any* manifest approval.
    a='    check("positive_private_synthetic_vault_cap",vault.handle(Context(t,s,True),"cap",{"monthlyCapMinor":100},vb),Response(200,{"configured":True}))'
    source=swap(source,a,a+'\n    STATE["profiles"]=prospective_profiles(panel,d)')
    a='STATE.update(t=t,s=s,j=j,root=key,worker=worker,reviewer=reviewer,source=source,config=cfg.commitment(),cfg_body=cfg_body,plan=plan,execution=p,authority=a,request=request)'
    source=swap(source,a,a[:-1]+',configuration=cfg)')
    # Independently reviewed configs will already be installed before the
    # first owner sign. Preserve exact A01 review binding after signing.
    a='        c.execute("INSERT INTO snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,%s)",(t,STATE["config"],STATE["cfg_body"],reviewer))\n'
    source=swap(source,a,'')
    return source
def prospective_setup(panel,key,request_sha,envelope,ns,check):
    guard()
    # Exact shared-lead read-only preflight, not a source approval or sign-off.
    exact(HANDOFF,HANDOFF_BLOB)
    from current115_native_four_stage_handoff import prepare_manifest
    st=ns["STATE"];t,s=panel.tenant,panel.subject
    assert set(st["profiles"])=={"brand","goal"} and type(st["configuration"]) is OpenAIReviewedConfiguration
    cfg=st["configuration"];gm=replace(cfg,context_tokens=10000)
    assert cfg.commitment()==envelope["A01"]["config_sha"] and gm.commitment()!=cfg.commitment()
    configurations={stage:gm if stage=="GM" else cfg for stage in STAGES}
    reviewer=st["reviewer"]
    with panel.connect("snapshot_owner") as c:
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(t,s,key))
        for current in (cfg,gm):
            body=_json({"domain":"smarton-managed-openai-config-v1-review","configuration":asdict(current)}).decode("ascii")
            assert sha256(body.encode("ascii")).hexdigest()==current.commitment()
            c.execute("INSERT INTO snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,%s)",(t,current.commitment(),body,reviewer))
        c.commit()
    check("prospective_independently_reviewed_distinct_A01_and_GM_config_rows",panel.admin("SELECT configuration_sha,reviewed_by FROM snapshot_v1.managed_openai_review_configuration WHERE tenant_id=%s ORDER BY configuration_sha",(t,))==sorted([(cfg.commitment(),reviewer),(gm.commitment(),reviewer)]))
    check("prospective_two_actual_profile_versions_still_current_before_owner_sign",panel.admin("SELECT kind,version,payload_sha256 FROM profile_v1.profile WHERE tenant_id=%s ORDER BY kind",(t,))==[(k,*st["profiles"][k]) for k in sorted(st["profiles"])])
    result=prepare_manifest(admin=lambda:panel.admin_connect("smarton"),tenant=t,subject=s,request=key,request_sha=request_sha,a01=envelope["A01"],execution=st["execution"],configurations=configurations,caps={r:10000 for r in STAGES},owner_cap=50000)
    check("prospective_actual_readonly_preflight_exact_allfive_descriptors",set(result)==set(STAGES) and result["A01"]==envelope["A01"] and all(v["credential_ref"]==envelope["A01"]["credential_ref"] and v["credential_generation"]==envelope["A01"]["credential_generation"] and v["cap_micro"]==10000 for v in result.values()))
    check("prospective_late_source_markers_distinct_not_unbound",len({result[r]["source_version_sha"] for r in STAGES[1:]})==4 and all(not result[r]["credential_ref"].startswith("ref-unbound") and result[r]["source_version_sha"]!=envelope[r]["source_version_sha"] for r in STAGES[1:]))
    check("prospective_no_existing_owner_manifest_or_later_grants",panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest),(SELECT count(*) FROM snapshot_v1.role_attempt_grant)")==[(0,0)])
    st["prospective_manifest"]=result
    return result
def bridge(**kwargs):
    guard()
    code=exact(CLAIM,CLAIM_BLOB)
    # Separate activation package/scratch label, explicit extra profile roles.
    # Never edit or execute the already proven A01-only immutable request.
    for old,new in (
        ("SMARTon prospective115 A01 claim activation HOLD","SMARTon prospective115 native chain prospective activation HOLD"),
        ("SMARTON_CURRENT115_SIGNED_A01_CLAIM_FIXTURE_ONLY","SMARTON_CURRENT115_NATIVE_CHAIN_DISPOSABLE_ONLY"),
        ("SMARTON_PROSPECTIVE115_A01_CLAIM_REVIEW_ENABLE","SMARTON_PROSPECTIVE115_NATIVE_CHAIN_REVIEW_ENABLE"),
        ("SMARTON_PROSPECTIVE115_A01_CLAIM_APPROVAL_SHA256","SMARTON_PROSPECTIVE115_NATIVE_CHAIN_APPROVAL_SHA256"),
        ("SMARTON_CURRENT115_SIGNED_A01_CLAIM_DISPOSABLE_V1","SMARTON_CURRENT115_NATIVE_PROSPECTIVE_CHAIN_DISPOSABLE_V1"),
        ("customer-prospective115-a01-claim-review","customer-prospective115-native-chain-review"),
        ("smarton-prospective115-a01-claim-review","smarton-prospective115-native-chain-review"),
        ("smarton-prospective115-a01-volatile","smarton-prospective115-native-chain-volatile"),
        ("smarton-a01-claim-local","smarton-native-chain-local"),
        ("smarton_a01_claim_peer","smarton_native_chain_peer"),
        ("smarton.scratch.a01","smarton.scratch.native-chain"),
    ):
        assert old in code
        code=code.replace(old,new)
    code=swap(code,'NETWORK_ROLES=OLD_ROLES|START|A01','PROFILE_ROLES=frozenset(("profile_writer","profile_approver"))\nNETWORK_ROLES=OLD_ROLES|START|A01|PROFILE_ROLES')
    code=swap(code,'assert set(roles).issubset(START|A01)','assert set(roles).issubset(START|A01|PROFILE_ROLES)')
    code=swap(code,'sorted(START|A01),))==[(len(START|A01),)]','sorted(START|A01|PROFILE_ROLES),))==[(len(START|A01|PROFILE_ROLES),)]')
    code=swap(code,'def measured_claim(panel,key,check):','def measured_claim(panel,key,check,request_sha):')
    code=swap(code,'    source=exact(POS,POS_BLOB)\n','    source=prepare_measured_source(exact(POS,POS_BLOB))\n')
    code=swap(code,'    ns["ROLES"]=A01;','    ns["ROLES"]=A01|PROFILE_ROLES;')
    code=swap(code,'        panel.activate(A01)\n','        panel.activate(A01|PROFILE_ROLES)\n')
    code=swap(code,'    ns["open_roles"]=open_roles\n','    ns["open_roles"]=open_roles\n    ns["prospective_profiles"]=lambda p,d:profiles_before_manifest(p,d,check)\n')
    code=swap(code,'    ns["before_manifest"](panel,key,envelope,panel.cmd)\n','    ns["before_manifest"](panel,key,envelope,panel.cmd)\n    envelope=prospective_setup(panel,key,request_sha,envelope,ns,check)\n')
    code=swap(code,'    ns["after_manifest"](panel,key,envelope,panel.cmd)\n','    ns["after_manifest"](panel,key,envelope,panel.cmd)\n    check("prospective_actual_owner_signed_allfive_envelope_once_unchanged",panel.admin("SELECT envelope FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(panel.tenant,panel.subject,key))==[(envelope,)])\n    check("prospective_two_profile_versions_preserved_after_claim",panel.admin("SELECT kind,version,payload_sha256 FROM profile_v1.profile WHERE tenant_id=%s ORDER BY kind",(panel.tenant,))==[(k,*ns["STATE"]["profiles"][k]) for k in sorted(ns["STATE"]["profiles"])])\n    print(json.dumps({"actual_current115_native_prospective_allfive_manifest":True,"actual_two_genuine_profile_versions":True,"prospective_late_markers":4,"actual_A01_claim_only":True,"later_stage_execution":False,"external_provider_calls":0,"production":False}),flush=True)\n')
    code=swap(code,'        job=measured_claim(panel,key,check)\n','        job=measured_claim(panel,key,check,request_sha)\n')
    ns={"__name__":"current115_native_prospective_chain_clone","__file__":str(ROOT/CLAIM),"prepare_measured_source":prepare_measured_source,"profiles_before_manifest":profiles_before_manifest,"prospective_setup":prospective_setup}
    exec(compile(code,ns["__file__"],"exec"),ns);ns["bridge"](**kwargs)
