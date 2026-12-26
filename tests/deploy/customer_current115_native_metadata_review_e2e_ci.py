"""Fresh metadata reviewer-only native E2E composition; review before execution.

Exact accepted native browser/source/claim/PRESEND source reused as separate
physical clone, never an expired claim. All new scope/operator/issuer/app/
browser guards remain independently closed in this source candidate.
"""
from hashlib import sha1
from pathlib import Path
from current115_native_reviewer_e2e_host import require_reviewed_e2e,reviewer_environment,cleanup_steps,remove_labeled,remove_reserved_dir,inspect_resource
ROOT=Path(__file__).resolve().parents[2]
LAUNCH="tests/deploy/customer_current115_native_prospective_launch_ci.py"
LAUNCH_BLOB="2b5654206693dc23f9bc93869397522065402716"
CLAIM="tests/deploy/customer_current115_native_signed_a01_claim_ci.py"
CLAIM_BLOB="a5d2e970eccacacad9d9d56e1f1fc86cd4162f8d"
REVIEW_SQL={
"internal/db/current115_metadata_owner_decision_v1.proposal.sql":"262c8f288acafeae591587c42e28ee3762d96450",
"internal/db/current115_metadata_admission_v1.proposal.sql":"d0b0e8e9673226f2c59251506a682e5152c60b75",
"internal/db/current115_metadata_ui_v1.proposal.sql":"f53a76bee52efc23fe97ccec24215def25520b2c",
"internal/db/current115_metadata_review_scope_sandbox_v1.proposal.sql":"f194a8b36907ea3e5944fdc45df6e9fafb8c8d42",
}
def exact(path,want):
    raw=(ROOT/path).read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want
    return raw.decode()
def swap(code,a,b):
    assert code.count(a)==1,"reviewer E2E exact source anchor differs"
    return code.replace(a,b,1)
def install_metadata_overlay(panel,check):
    """Apply only four accepted NEW dormant SQL sources to the fresh clone."""
    require_reviewed_e2e()
    from tests.deploy.current115_metadata_admission_probe import snapshot
    scalar=lambda admin,q:panel.admin(q)[0][0]
    before=snapshot(scalar,"smarton_admin")
    for path,digest in REVIEW_SQL.items():
        with panel.admin_connect("smarton") as c:
            assert c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True)
            c.commit();c.autocommit=True
            c.execute(exact(path,digest),prepare=False)
    check("metadata_e2e_new_dormant_overlay_old_catalog_unchanged",snapshot(scalar,"smarton_admin")==before)
    check("metadata_e2e_scope_and_new_reviewer_role_absent",panel.admin("""SELECT NOT current115_metadata_review_scope_v1.session_enabled(),
        to_regrole('customer_strategy_metadata_review_service') IS NULL,
        (SELECT count(*) FROM current115_metadata_review_scope_v1.approved_scope),
        (SELECT count(*) FROM current115_metadata_admission_v1.enrollment),
        (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),
        (SELECT count(*) FROM snapshot_v1.production_dispatch),
        (SELECT count(*) FROM snapshot_v1.production_usage_receipt)""")==[(True,True,0,0,0,0,0)])

def prepare_operator_before_claim(panel,authority):
    require_reviewed_e2e()
    panel.reviewer_environment.prepare_operator_policy(authority)

def capture_metadata_review(panel,key,envelope,a,request,attempt):
    require_reviewed_e2e()
    assert a.key.tenant==panel.tenant and a.key.subject==panel.subject and a.key.lease_generation==1
    panel.reviewer_environment.review(a,request)

def launch_helper_source():
    """Pure transformation of exact prior launch-only helper; no execution."""
    source=exact(LAUNCH,LAUNCH_BLOB)
    for old,new in [["SMARTon prospective115 native A01 launch activation HOLD","SMARTon prospective115 native A01 metadata review activation HOLD"],["SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_ONLY","SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY"],["SMARTON_PROSPECTIVE115_NATIVE_A01_LAUNCH_REVIEW_ENABLE","SMARTON_PROSPECTIVE115_NATIVE_A01_METADATA_REVIEW_ENABLE"],["SMARTON_PROSPECTIVE115_NATIVE_A01_LAUNCH_APPROVAL_SHA256","SMARTON_PROSPECTIVE115_NATIVE_A01_METADATA_REVIEW_APPROVAL_SHA256"],["SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_V1","SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1"],["customer-prospective115-native-a01-launch-review","customer-prospective115-native-a01-metadata-review"],["smarton-prospective115-native-a01-launch-review","smarton-prospective115-native-a01-metadata-review"],["smarton-prospective115-native-a01-launch-volatile","smarton-prospective115-native-a01-metadata-volatile"],["smarton-native-a01-launch-local","smarton-native-a01-metadata-local"],["smarton_native_a01_launch_peer","smarton_native_a01_metadata_peer"],["smarton.scratch.native-a01-launch","smarton.scratch.native-a01-metadata-review"]]:
        assert old in source
        source=source.replace(old,new)
    # Do not reuse old immutable launch context/expiry/approval. Actual
    # independent signed scope process and new reviewer gate own this path.
    a=source.index("def capture_launch_context(");b=source.index("def bridge(**kwargs):",a)
    source=source[:a]+source[b:]
    source=swap(source,"capture_launch_context(panel,key,envelope,a,request,attempt)","capture_metadata_review(panel,key,envelope,a,request,attempt)")
    # Existing before/after manifest, source/hold/claim and exact launch
    # remain intact. Insert local independent operator setup immediately
    # before actual claim, after signed manifest/config binding/HELD.
    source=swap(source,"    return source\ndef prospective_setup",'''    source=swap(source,'    claim_actual(panel,key,envelope)\\n','    prepare_operator_before_claim(panel,STATE["authority"])\\n    claim_actual(panel,key,envelope)\\n')
    return source
def prospective_setup''')
    # Replace the old inner namespace hook with reviewed future reviewer
    # orchestration and preclaim operator setup; old launch itself unchanged.
    source=source.replace('"capture_launch_context":capture_launch_context}', '"capture_metadata_review":capture_metadata_review,"prepare_operator_before_claim":prepare_operator_before_claim}')
    # Insert exact source transforms of generated native clone, not edits
    # to historical installer/activation package/fixture.
    anchor='    ns={"__name__":"current115_native_prospective_launch_clone"'
    extra=r'''    # Empty tuple is not no-parameters to psycopg: preserve fixed SQL literal percent.
    code=swap(code,'        with self.admin_connect("smarton") as c:return c.execute(q,args).fetchall()','        with self.admin_connect("smarton") as c:return (c.execute(q) if args==() else c.execute(q,args)).fetchall()')
    code=swap(code,'NETWORK_ROLES=OLD_ROLES|START|A01|PROFILE_ROLES','NETWORK_ROLES=OLD_ROLES|START|A01|PROFILE_ROLES|frozenset(("customer_strategy_metadata_review_service",))')
    code=swap(code,'        panel.native_approval_sha=h(approval)\n','        panel.native_approval_sha=h(approval)\n        panel.source_container_id=origin["Id"]\n        panel.source_archive_path=custody\n')
    code=swap(code,'        run_start(panel,key,check)\n        job=measured_claim(panel,key,check,request_sha)\n','        install_metadata_overlay(panel,check)\n        run_start(panel,key,check)\n        with reviewer_environment(panel,key,request_sha,work,check) as reviewer:\n            panel.reviewer_environment=reviewer\n            job=measured_claim(panel,key,check,request_sha)\n')
    code=swap(code,'        panel.retire()\n','        check("metadata_e2e_one_decision_zero_epoch_scope_retired",panel.admin("SELECT (SELECT count(*) FROM current115_metadata_admission_v1.review_decision),(SELECT count(*) FROM current115_metadata_ui_v1.action_receipt),(SELECT count(*) FROM current115_metadata_admission_v1.enrollment),(SELECT count(*) FROM current115_metadata_review_scope_v1.revoked),to_regrole(\'customer_strategy_metadata_review_service\') IS NULL")==[(1,1,0,1,True)])\n        panel.retire()\n')
'''
    cleanup_extra=r'''    # Reserve fresh resources before create/run, so partial failure remains cleanup-owned.
    code=swap(code,'        assert subprocess.run(["docker","volume","inspect",target_volume],capture_output=True).returncode!=0','        assert inspect_resource("volume",target_volume) is None')
    code=swap(code,'        assert subprocess.run(["docker","network","inspect",net],capture_output=True).returncode!=0','        assert inspect_resource("network",net) is None')
    code=swap(code,'        assert subprocess.run(["docker","inspect",target],capture_output=True).returncode!=0','        assert inspect_resource("container",target) is None')
    code=swap(code,"""    custody=work/"source.tar";digest,manifest=backup_file(origin["Image"],volume,custody)
    record={"purpose":"native_signed_business_claim","source":volume,"image":origin["Image"],"cluster":approvals[1],"archive":custody,"sha256":digest,"manifest":manifest}
    check("bridge_source_archive_exact_verified_private",verified_record(record,record["purpose"],digest))""","""    custody=work/"source.tar"
    try:
        digest,manifest=backup_file(origin["Image"],volume,custody)
        record={"purpose":"native_signed_business_claim","source":volume,"image":origin["Image"],"cluster":approvals[1],"archive":custody,"sha256":digest,"manifest":manifest}
        check("bridge_source_archive_exact_verified_private",verified_record(record,record["purpose"],digest))
    except BaseException:
        remove_reserved_dir(work)
        raise""")
    code=swap(code,'        cmd("docker","volume","create",','        volume_created=True\n        cmd("docker","volume","create",')
    code=swap(code,';volume_created=True','')
    code=swap(code,'        cmd("docker","network","create",','        network_created=True\n        cmd("docker","network","create",')
    code=swap(code,';network_created=True','')
    code=swap(code,'        cmd("docker","run","-d","--name",target,','        container_created=True\n        cmd("docker","run","-d","--name",target,')
    code=swap(code,';container_created=True','')
    code=swap(code,"""    finally:
        if old_hosts is not None:Path("/etc/hosts").write_bytes(old_hosts)
        if container_created:
            d=inspect(cmd,target);assert d["Config"]["Labels"]["smarton.scratch.native-a01-metadata-review"]==token
            cmd("docker","rm","-f",target)
        if volume_created:
            d=json.loads(cmd("docker","volume","inspect",target_volume))[0];assert d["Labels"]["smarton.scratch.native-a01-metadata-review"]==token
            cmd("docker","volume","rm",target_volume)
        if network_created:
            d=json.loads(cmd("docker","network","inspect",net))[0];assert d["Labels"]["smarton.scratch.native-a01-metadata-review"]==token
            cmd("docker","network","rm",net)
        shutil.rmtree(work)""","""    finally:
        actions=[]
        if old_hosts is not None:actions.append(("native_local_alias_restore",lambda:Path("/etc/hosts").write_bytes(old_hosts)))
        if container_created:actions.append(("native_target_container",lambda:remove_labeled(cmd,"container",target,"smarton.scratch.native-a01-metadata-review",token)))
        if volume_created:actions.append(("native_target_volume",lambda:remove_labeled(cmd,"volume",target_volume,"smarton.scratch.native-a01-metadata-review",token)))
        if network_created:actions.append(("native_target_network",lambda:remove_labeled(cmd,"network",net,"smarton.scratch.native-a01-metadata-review",token)))
        def verify_original():
            assert all(not inspect(cmd,i)["State"]["Running"] for i in ids) and archive_digest(custody)==digest
        actions.append(("native_original_source_unchanged",verify_original))
        actions.append(("native_custody",lambda:remove_reserved_dir(work)))
        cleanup_steps(actions)
        print(json.dumps({"reviewer_e2e_clone_cleanup_verified":True,"source_unchanged":True,"production":False}),flush=True)""")
'''
    extra+=cleanup_extra
    assert source.count(anchor)==1
    source=source.replace(anchor,extra+anchor,1)
    source=swap(source,'"prepare_operator_before_claim":prepare_operator_before_claim}\n    exec(compile(code','"prepare_operator_before_claim":prepare_operator_before_claim,"install_metadata_overlay":install_metadata_overlay,"reviewer_environment":reviewer_environment,"cleanup_steps":cleanup_steps,"remove_labeled":remove_labeled,"remove_reserved_dir":remove_reserved_dir,"inspect_resource":inspect_resource}\n    exec(compile(code')
    return source

def bridge(**kwargs):
    require_reviewed_e2e()
    source=launch_helper_source()
    ns={"__name__":"current115_native_metadata_review_only_launch_helper","__file__":str(ROOT/LAUNCH),
        "capture_metadata_review":capture_metadata_review,"prepare_operator_before_claim":prepare_operator_before_claim,
        "install_metadata_overlay":install_metadata_overlay,"reviewer_environment":reviewer_environment,"cleanup_steps":cleanup_steps,"remove_labeled":remove_labeled,"remove_reserved_dir":remove_reserved_dir,"inspect_resource":inspect_resource}
    exec(compile(source,ns["__file__"],"exec"),ns);ns["bridge"](**kwargs)
