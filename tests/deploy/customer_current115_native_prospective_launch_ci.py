"""New actual native current115 prospective all-five manifest; independent A01 launch only.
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
    assert os.geteuid()==0 and (os.getenv("GITHUB_ACTIONS"),os.getenv("GITHUB_REPOSITORY"),os.getenv("SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_ONLY"))==("true","kosker-07/Smarton","yes")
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

POS="tests/deploy/customer_strategy_signed_a01_measured_positive_review_ci.py"
POS_BLOB="5160d13408d7d38c5e001c46c3cc44645ef7e00a"
CONTRACT="tests/deploy/current115_native_a01_continuation_contract.py"
CONTRACT_BLOB="e6c1c57f30d7d5db8e5ff71a9bf34ab9ed2e4f00"
def prepare_launch_review(source):
    # Exactly one additional independent named launch reviewer, never a
    # transport broker, reviewer callback alias or old private grants.
    old='        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,\'artifact_producer_A01\',true),(%s,%s,\'artifact_reviewer_A15\',true)",(t,worker,t,reviewer))'
    new='        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,\'artifact_producer_A01\',true),(%s,%s,\'artifact_reviewer_A15\',true),(%s,%s,\'customer_strategy_launch_approver\',true)",(t,worker,t,reviewer,t,"synthetic-independent-A01-launch"))'
    return swap(source,old,new)
def append_launch_review(source):
    exact(CONTRACT,CONTRACT_BLOB)
    from current115_native_a01_continuation_contract import launch_source_fragment
    fragment=launch_source_fragment()
    # Do not preconfigure a broker binding or grant/activate any broker.
    fragment=swap(fragment,'        c.execute("INSERT INTO snapshot_v1.manifest_broker_binding VALUES(%s,%s,%s,%s,\'A01\',%s,1)",(br,t,s,j,ba));c.commit()','        c.commit()')
    source+=fragment+'\n    capture_launch_context(panel,key,envelope,a,request,attempt)\n'
    return source
def capture_launch_context(panel,key,envelope,a,request,attempt):
    """Actual committed pre-send scope, only in-memory and only in this lease.
    This is not a second root approval or binding; no wrapper is installed.
    Future separate scope gate must independently lock and revalidate it.
    """
    guard()
    from current115_native_a01_continuation_contract import ActivationDescriptor
    descriptor=ActivationDescriptor.from_protected_file(panel.native_approval_path,expected_digest=panel.native_approval_sha)
    assert sha256(key.encode()).hexdigest()==descriptor.native_request_sha
    t,s,j=a.key.tenant,a.key.subject,a.key.job_id
    assert (t,s)==(panel.tenant,panel.subject) and a.key.lease_generation==1
    with panel.admin_connect("smarton") as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        assert c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True)
        assert c.execute("SELECT system_identifier::text FROM pg_control_system()").fetchone()==(descriptor.system_identifier,)
        assert c.execute("SELECT scope,system_identifier,plan_sha256 FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker").fetchall()==[(descriptor.scope,descriptor.system_identifier,descriptor.plan_sha)]
        assert c.execute("""SELECT count(*),encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex') FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal""").fetchone()==(230,descriptor.journal_sha)
        row=c.execute("""SELECT m.envelope,encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex'),m.owner_actor,m.operator_actor,
          encode(sha256(convert_to(to_jsonb(l)::text,'UTF8')),'hex'),l.reviewer_actor,l.request_sha,l.payload_sha,l.configuration_sha,
          q.generation,q.lease_owner,floor(extract(epoch FROM q.lease_until))::bigint,floor(extract(epoch FROM l.expires_at))::bigint,
          at.state,at.attempt_id,at.request_sha256
          FROM snapshot_v1.customer_strategy_manifest m JOIN snapshot_v1.customer_strategy_run u USING(tenant_id,subject,request_key)
          JOIN snapshot_v1.customer_strategy_request r USING(tenant_id,subject,request_key)
          JOIN snapshot_v1.manifest_launch_approval l ON (l.tenant_id,l.subject,l.request_key)=(m.tenant_id,m.subject,m.request_key)
          JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(l.tenant_id,l.subject,l.job_id)
          JOIN snapshot_v1.role_attempt at ON (at.tenant_id,at.subject,at.job_id,at.lease_generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
          JOIN snapshot_v1.production_provider_approval p ON (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(at.tenant_id,at.subject,at.job_id,at.lease_generation)
          WHERE (m.tenant_id,m.subject,m.request_key,l.job_id,l.stage)=(%s,%s,%s,%s,'A01')
          AND encode(sha256(convert_to(r.request_key,'UTF8')),'hex')=%s
          AND (p.request_sha256,p.payload_sha256,p.configuration_sha256)=(l.request_sha,l.payload_sha,l.configuration_sha)
          AND m.operator_actor=u.operator AND m.expires_at>clock_timestamp() AND q.state='RUNNING' AND q.lease_until>clock_timestamp() AND l.expires_at>clock_timestamp()
          AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(m.tenant_id,m.subject,m.request_key))
          AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_launch_revoked z WHERE (z.tenant_id,z.subject,z.job_id)=(l.tenant_id,l.subject,l.job_id))
          FOR SHARE OF m,u,r,l,q,at,p""",(t,s,key,j,descriptor.native_request_sha)).fetchall()
        assert len(row)==1
        e,manifest,owner,operator,launch,reviewer,req,payload,config,gen,worker,lease,until,state,aid,ars=row[0]
        assert e==envelope and (gen,worker,lease,until,state,aid,ars)==(1,a.key.worker_actor,a.lease_until,a.lease_until,"PRESEND",attempt.attempt_id,request.request_sha256)
        assert req==request.request_sha256 and config==envelope["A01"]["config_sha"] and len({s,owner,operator,reviewer,worker})==5
        assert time.time()+8<until<=descriptor.operator_until
        assert c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),(SELECT count(*) FROM snapshot_v1.manifest_broker_request),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)""").fetchone()==(0,0,0,0,0)
    observed=dict(native_approval_sha=descriptor.digest,profile_scope=descriptor.scope,cluster_identifier=descriptor.system_identifier,journal_sha=descriptor.journal_sha,profile_plan_sha=descriptor.plan_sha,native_request_sha=descriptor.native_request_sha,tenant_id=t,subject=s,request_key=key,job_id=j,worker_actor=worker,generation=gen,epoch=1,request_sha=req,payload_sha=payload,configuration_sha=config,manifest_sha=manifest,launch_sha=launch,owner_actor=owner,operator_actor=operator,launch_reviewer_actor=reviewer,fixture_only=True)
    # Intentional discard: no descriptor generation, grants, persistence, or
    # consumer invocation here. Future separately reviewed code may use a
    # contemporaneous witness, never this expired run.
    assert len(observed)==22 and all(isinstance(observed[n],str) and len(observed[n])==64 for n in ("native_approval_sha","journal_sha","profile_plan_sha","native_request_sha","request_sha","payload_sha","configuration_sha","manifest_sha","launch_sha"))
    panel.check("launch_current_exact_peer_observed_bound_scope_no_transport",True)
    print(json.dumps({"actual_current115_new_native_A01_independent_launch":True,"locked_scope_candidate_current":True,"remaining_lease_ge_8":True,"broker_binding":0,"dispatch":0,"usage":0,"root_second_approval":False,"production":False}),flush=True)

def bridge(**kwargs):
    guard()
    code=exact(CLAIM,CLAIM_BLOB)
    # Separate activation package/scratch label, explicit extra profile roles.
    # Never edit or execute the already proven A01-only immutable request.
    for old,new in (
        ("SMARTon prospective115 A01 claim activation HOLD","SMARTon prospective115 native A01 launch activation HOLD"),
        ("SMARTON_CURRENT115_SIGNED_A01_CLAIM_FIXTURE_ONLY","SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_ONLY"),
        ("SMARTON_PROSPECTIVE115_A01_CLAIM_REVIEW_ENABLE","SMARTON_PROSPECTIVE115_NATIVE_A01_LAUNCH_REVIEW_ENABLE"),
        ("SMARTON_PROSPECTIVE115_A01_CLAIM_APPROVAL_SHA256","SMARTON_PROSPECTIVE115_NATIVE_A01_LAUNCH_APPROVAL_SHA256"),
        ("SMARTON_CURRENT115_SIGNED_A01_CLAIM_DISPOSABLE_V1","SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_V1"),
        ("customer-prospective115-a01-claim-review","customer-prospective115-native-a01-launch-review"),
        ("smarton-prospective115-a01-claim-review","smarton-prospective115-native-a01-launch-review"),
        ("smarton-prospective115-a01-volatile","smarton-prospective115-native-a01-launch-volatile"),
        ("smarton-a01-claim-local","smarton-native-a01-launch-local"),
        ("smarton_a01_claim_peer","smarton_native_a01_launch_peer"),
        ("smarton.scratch.a01","smarton.scratch.native-a01-launch"),
    ):
        assert old in code
        code=code.replace(old,new)
    code=swap(code,'NETWORK_ROLES=OLD_ROLES|START|A01','PROFILE_ROLES=frozenset(("profile_writer","profile_approver","customer_strategy_launch_reviewer"))\nNETWORK_ROLES=OLD_ROLES|START|A01|PROFILE_ROLES')
    code=swap(code,'assert set(roles).issubset(START|A01)','assert set(roles).issubset(START|A01|PROFILE_ROLES)')
    code=swap(code,'sorted(START|A01),))==[(len(START|A01),)]','sorted(START|A01|PROFILE_ROLES),))==[(len(START|A01|PROFILE_ROLES),)]')
    code=swap(code,'def measured_claim(panel,key,check):','def measured_claim(panel,key,check,request_sha):')
    code=swap(code,'    source=exact(POS,POS_BLOB)\n','    source=prepare_measured_source(exact(POS,POS_BLOB))\n')
    code=swap(code,'    boundary="    # Actual independent launch review of this immutable signed plan."\n','    source=prepare_launch_review(source)\n    boundary="    # Actual independent launch review of this immutable signed plan."\n')
    code=swap(code,'    ns={"__name__":"current115_signed_A01_claim_only","__file__":str(ROOT/POS)}','    source=append_launch_review(source)\n    ns={"__name__":"current115_signed_A01_launch_only","__file__":str(ROOT/POS),"capture_launch_context":capture_launch_context}')
    code=swap(code,'        rows=panel.admin("SELECT tenant_id,subject,request_key FROM snapshot_v1.customer_strategy_request")','        panel.native_approval_path=mount/"approval.txt"\n        panel.native_approval_sha=h(approval)\n        rows=panel.admin("SELECT tenant_id,subject,request_key FROM snapshot_v1.customer_strategy_request")')
    code=swap(code,'    ns["ROLES"]=A01;','    ns["ROLES"]=A01|PROFILE_ROLES;')
    code=swap(code,'        panel.activate(A01)\n','        panel.activate(A01|PROFILE_ROLES)\n')
    code=swap(code,'    ns["open_roles"]=open_roles\n','    ns["open_roles"]=open_roles\n    ns["prospective_profiles"]=lambda p,d:profiles_before_manifest(p,d,check)\n')
    code=swap(code,'    ns["before_manifest"](panel,key,envelope,panel.cmd)\n','    ns["before_manifest"](panel,key,envelope,panel.cmd)\n    envelope=prospective_setup(panel,key,request_sha,envelope,ns,check)\n')
    code=swap(code,'    ns["after_manifest"](panel,key,envelope,panel.cmd)\n','    ns["after_manifest"](panel,key,envelope,panel.cmd)\n    check("prospective_actual_owner_signed_allfive_envelope_once_unchanged",panel.admin("SELECT envelope FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(panel.tenant,panel.subject,key))==[(envelope,)])\n    check("prospective_two_profile_versions_preserved_after_claim",panel.admin("SELECT kind,version,payload_sha256 FROM profile_v1.profile WHERE tenant_id=%s ORDER BY kind",(panel.tenant,))==[(k,*ns["STATE"]["profiles"][k]) for k in sorted(ns["STATE"]["profiles"])])\n    print(json.dumps({"actual_current115_native_prospective_allfive_manifest":True,"actual_two_genuine_profile_versions":True,"prospective_late_markers":4,"actual_A01_launch_only":True,"later_stage_execution":False,"external_provider_calls":0,"production":False}),flush=True)\n')
    code=swap(code,'        job=measured_claim(panel,key,check)\n','        job=measured_claim(panel,key,check,request_sha)\n')
    # The old claim-only terminal checks are not weakened: launch-only fixture
    # instead requires exactly one PRESEND and one launch, zero send/dispatch/usage.
    code=swap(code,'(SELECT count(*) FROM snapshot_v1.role_attempt WHERE state=\'CLAIMED\')','(SELECT count(*) FROM snapshot_v1.role_attempt WHERE state=\'PRESEND\')')
    code=swap(code,'==[(1,1,1,0,0,0,0)])','==[(1,1,1,1,0,0,0)])')
    code=swap(code,'state=\'CLAIMED\' AND job_id=','state=\'PRESEND\' AND job_id=')
    code=swap(code,'count(*)=0 FROM snapshot_v1.manifest_launch_approval) AND','count(*)=1 FROM snapshot_v1.manifest_launch_approval) AND')
    code=swap(code,'"actual_canonical_A01_CLAIMED":True','"actual_canonical_A01_PRESEND":True')
    code=swap(code,'"bridge_no_other_provider_or_launch_rows"','"bridge_exact_one_independent_launch_zero_send_dispatch_usage"')
    ns={"__name__":"current115_native_prospective_launch_clone","__file__":str(ROOT/CLAIM),"prepare_measured_source":prepare_measured_source,"profiles_before_manifest":profiles_before_manifest,"prospective_setup":prospective_setup,"prepare_launch_review":prepare_launch_review,"append_launch_review":append_launch_review,"capture_launch_context":capture_launch_context}
    exec(compile(code,ns["__file__"],"exec"),ns);ns["bridge"](**kwargs)
