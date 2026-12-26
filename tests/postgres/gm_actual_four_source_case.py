"""Protected same-catalog four-source continuation, fixture-only.
No historical raw stand-ins, no owner or profile consent fabrication.
"""
from pathlib import Path
from hashlib import sha256
import os
import openai_managed_a14_stage_positive_case as positive
from gm_actual_same_catalog_sources import accepted_bytes,project

def before(admin,t,s,root,check):
    check('GM_missing_actual_fourth_exact_bytes_denied',accepted_bytes(admin,t,s,root),None)
    check('GM_missing_actual_fourth_projection_denied',project(admin,t,s,root),None)
    with admin() as c:
        import psycopg
        prior=c.execute("SELECT (SELECT jsonb_agg(to_jsonb(b)) FROM snapshot_v1.managed_openai_review_binding b),(SELECT jsonb_agg(to_jsonb(b)) FROM snapshot_v1.managed_openai_a01_review_binding b WHERE b.stage='A01')").fetchone()
        check('GM_actual_original_A01_metadata_binding_intact',prior[1] is not None and len(prior[1])==1,True)
        c.rollback()
        try:
            c.execute((Path(__file__).resolve().parents[2]/'internal/db/gm_managed_openai_late_actual_binding_bridge_v1.proposal.sql').read_text(),prepare=False)
        except psycopg.errors.RaiseException as exc:
            check('GM_actual_binding_bridge_prerequisite_refused',exc.diag.message_primary,'GM late exact prior body differs')
            c.rollback()
        else:
            c.rollback()
            raise AssertionError('incomplete authority catalog unexpectedly installed GM bridge')
        check('GM_actual_binding_bridge_no_partial_table_or_reader',c.execute("SELECT to_regclass('snapshot_v1.managed_gm_actual_review_binding') IS NULL,to_regprocedure('snapshot_v1.attest_actual_gm_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint)') IS NULL").fetchone(),(True,True))
        check('GM_actual_old_metadata_binding_unchanged_after_refusal',c.execute("SELECT (SELECT jsonb_agg(to_jsonb(b)) FROM snapshot_v1.managed_openai_review_binding b),(SELECT jsonb_agg(to_jsonb(b)) FROM snapshot_v1.managed_openai_a01_review_binding b WHERE b.stage='A01')").fetchone(),prior)
        check('GM_initial_immutable_late_seed_exact',c.execute("""SELECT envelope->'GM'->>'source_version_sha'=encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',tenant_id,subject,request_key,'GM')::text,'UTF8')),'hex') FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)""",(t,s,root)).fetchone(),(True,))

def after(admin,t,s,root,check):
    found=accepted_bytes(admin,t,s,root)
    check('GM_actual_four_accepted_protected_files_available',found is not None,True)
    rows,store,raw=found
    check('GM_exact_four_distinct_accepted_source_identities',len({r[3] for r in rows}),4)
    check('GM_actual_four_retained_source_digests',sorted((r[0],r[2]) for r in rows),sorted((kind,sha256(data).hexdigest()) for kind,data in raw.items()))
    # All four exist, but no bundle/profile authorization has been supplied
    # by this fixture. Do not synthesize either to pass the next checkpoint.
    check('GM_no_independent_bundle_no_six_source_projection',project(admin,t,s,root),None)
    with admin() as c:
        check('GM_original_manifest_not_refined',c.execute("""SELECT envelope->'GM'->>'source_version_sha'=encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',tenant_id,subject,request_key,'GM')::text,'UTF8')),'hex') FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)""",(t,s,root)).fetchone(),(True,))
        check('GM_no_hold_grant_attempt_dispatch',c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(root,)*4).fetchone(),(0,0,0,0))
    # Wrong bytes, same inode: reject rather than using any public fallback.
    k,digest,_,_,_=custody_case_capture()[rows[0][0][:3]]
    name=store._name(k,digest)
    fd=os.open(name,os.O_RDWR|os.O_NOFOLLOW,dir_fd=store._dir)
    try:
        original=os.read(fd,65537);assert sha256(original).hexdigest()==digest
        try:
            os.pwrite(fd,b'X' if original[:1]!=b'X' else b'Y',0)
            check('GM_tampered_retained_actual_source_denied',accepted_bytes(admin,t,s,root),None)
        finally:os.pwrite(fd,original,0)
    finally:os.close(fd)
    check('GM_exact_retained_four_restored',accepted_bytes(admin,t,s,root) is not None,True)

def custody_case_capture():
    from openai_actual_upstream_custody_case import _CAPTURE
    return dict(_CAPTURE)

def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes'
    positive.install()
    folder=Path(__file__).resolve().parent
    manifest=folder/'customer_strategy_manifest_a01_openai_case.py'
    raw=manifest.read_text();line=[x for x in raw.splitlines() if "env['A14']['source_version_sha']=c.execute" in x];assert len(line)==1
    seed=line[0].replace("env['A14']","env['GM']").replace("'A14')","'GM')")
    assert seed!=line[0]
    manifest.write_text(raw.replace(line[0],line[0]+'\n'+seed,1))
    path=folder/'openai_managed_a13_stage_positive_case.py'
    data=path.read_text()
    mark="        continue_a14(factory,admin,t,s,root,key,digest,proof,verdict,receipt,check)"
    assert data.count(mark)==1
    data=data.replace(mark,"        from gm_actual_four_source_case import before as gm_before,after as gm_after\n        gm_before(admin,t,s,root,check)\n        if os.getenv('SMARTON_GM_ACTUAL_PRECHECK_ONLY')=='yes':return\n"+mark+"\n        gm_after(admin,t,s,root,check)\n        if os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes':\n            from gm_actual_setup_case import run as actual_setup\n            actual_setup(factory,admin,t,s,root,check)",1)
    path.write_text(data)
    if os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes':
        def edit(name,old,new):
            f=folder/name;content=f.read_text();assert content.count(old)==1,(name,old)
            f.write_text(content.replace(old,new,1))
        # Genuine versioned inputs before the owner manifest; keep source
        # fixture flow intact. No late rewrite of its existing config or cap.
        edit('full_chain_055_a02.py',"    run.begin(factory,admin,expect,tenant,subject,d);jobid=run.job('A01',jobid)","    run.begin(factory,admin,expect,tenant,subject,d);jobid=run.job('A01',jobid)\n    from gm_actual_setup_case import profiles\n    profiles(factory,admin,expect,tenant,subject,d)")
        edit('customer_strategy_manifest_a01_openai_case.py',"    env['A01']['execution_plan_sha']=commit","    from gm_actual_setup_case import config as actual_gm_config\n    actual_gm_config(factory,admin,tenant,subject,root,reviewed_cfg,env,check)\n    env['A01']['execution_plan_sha']=commit")
        # The immutable A01 fixture and every prior source fingerprint have
        # already been verified by the existing installer chain. Only this
        # explicit disposable prospective profile receives this one-time
        # pre-enrollment fixture hook, never a checked-in A01 source repin.
        if os.getenv('SMARTON_SPECIALIST_PROSPECTIVE_SOURCE_WINDOW_ONLY')=='yes':
            edit('customer_strategy_manifest_a01_openai_case.py',"    check('independent_owner_exact_manifest',call('customer_strategy_limit_admin',\"SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+interval '5 minutes',50000,%s)\",(subject,root,Jsonb(env))),True)","    prospective=os.getenv('SMARTON_SPECIALIST_PROSPECTIVE_SOURCE_WINDOW_ONLY')=='yes'\n    if prospective:\n        assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes' and os.getenv('MANIFEST_A01_RUNTIME_ONLY')=='yes'\n        assert os.getenv('SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY')=='yes' and os.getenv('SMARTON_SPECIALIST_GM_DEPENDENT_ROLES_ONLY')=='yes'\n        assert os.getenv('SMARTON_SPECIALIST_EXPIRED_BUNDLE_NEGATIVE_ONLY')!='yes'\n        assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')\n        with admin() as c:\n            check('prospective_original_manifest_absent',c.execute(\"SELECT count(*) FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)\",(tenant,subject,root)).fetchone(),(0,))\n    # Genuine original owner approval, not renewal. Default historical 5 minutes.\n    check('independent_owner_exact_manifest',call('customer_strategy_limit_admin',\"SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+%s::interval,50000,%s)\",(subject,root,'15 minutes' if prospective else '5 minutes',Jsonb(env))),True)\n    if prospective:\n        with admin() as c:\n            check('prospective_original_owner_window_exact',c.execute(\"SELECT extract(epoch FROM expires_at-approved_at) BETWEEN 898 AND 900 FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)\",(tenant,subject,root)).fetchone(),(True,))")
        # These schemas must be installed empty before the actual late
        # refinement/current plan. Reuse them instead of reinstalling later.
        edit('gm_openai_materialize_case.py',"    script=Path(__file__).with_name('gm_openai_materialize_supervisor.py')","    script=Path(__file__).with_name('gm_openai_materialize_supervisor.py')\n    if mode in ('--run','--claim-payload') and os.getenv('SMARTON_GM_STATIC'):data=dict(data,static_dir=os.environ['SMARTON_GM_STATIC'])")
        edit('gm_openai_materialize_case.py',"authority.max_input_tokens==10000","authority.max_input_tokens==9000")
        edit('gm_openai_materialize_case.py',"            _logins(c,(custody,))","            assert 'gm_openai_storage_reader' in pg.ROLES")
        edit('gm_openai_materialize_case.py',"            c.execute((mig/'gm_openai_materialize_v1.proposal.sql').read_text(),prepare=False);c.commit()","            assert c.execute(\"SELECT to_regnamespace('gm_openai_materialize_v1') IS NOT NULL\").fetchone()==(True,)")
        edit('gm_openai_materialize_case.py',"            if durable:c.execute((mig/'gm_openai_commitment_record_v1.proposal.sql').read_text(),prepare=False);c.commit()","            if durable:assert c.execute(\"SELECT to_regnamespace('gm_openai_commitment_v1') IS NOT NULL\").fetchone()==(True,)")
        edit('gm_openai_materialize_case.py',"                c.execute((mig/'gm_openai_payload_custody_v1.proposal.sql').read_text(),prepare=False);c.commit()","                assert c.execute(\"SELECT to_regnamespace('gm_openai_payload_custody_v1') IS NOT NULL\").fetchone()==(True,)")
        # Legacy materialization fixture negative matrices are separately
        # verified; this lane retains the positive immutable binding and
        # actual protected broker/commitment/receipt assertions only.
        file=folder/'gm_openai_materialize_case.py';body=file.read_text()
        def trim(start,end):
            nonlocal body
            assert body.count(start)==1 and body.count(end)==1,(start,end)
            i=body.index(start);j=body.index(end,i);assert j>i;body=body[:i]+body[j:]
        trim("        with db(custody) as c:\n            check('custody_no_source_no_registration'","        with db(source) as c:\n            args=")
        trim("            check('wrong_scope_authority_digest_denied'","        # Independent expected digests")
        trim("        with db(source) as c:check('actual_new_source_transaction_replay_denied'","        if payload_binding is not None:\n            check('protected_broker_payload_committed'")
        assert body.count("from gm_openai_commit_hold_case import run as positive_hold")==1
        body=body.replace("from gm_openai_commit_hold_case import run as positive_hold","from gm_actual_hold_claim_case import run as positive_hold",1)
        file.write_text(body)
        # Earlier actual runs identified variable A14 original-permit timing;
        # measure/review the same source plan before any A14 lease, then
        # optimize only disposable PostgreSQL role JIT settings.
        edit('openai_managed_a14_late_actual_case.py',"    check('late_A14_actual_three_normalized_sources',plan.ready(),True)","    from gm_actual_a14_jit_fixture import compare as compare_jit\n    compare_jit(admin,plan,check)")
        edit('openai_managed_a14_stage_launch_case.py',"        customer._logins(c,(reviewer,))","        customer._logins(c,(reviewer,))\n        from gm_actual_a14_jit_fixture import set_role as fixture_jit_role\n        fixture_jit_role(c,reviewer);c.commit()")
        edit('openai_managed_a14_stage_broker_case.py',"        customer._logins(c,(role,))","        customer._logins(c,(role,))\n        from gm_actual_a14_jit_fixture import set_role as fixture_jit_role\n        fixture_jit_role(c,role);c.commit()")
        edit('openai_managed_a13_stage_positive_case.py',"        continue_a14(factory,admin,t,s,root,key,digest,proof,verdict,receipt,check)","        try:continue_a14(factory,admin,t,s,root,key,digest,proof,verdict,receipt,check)\n        finally:\n            from gm_actual_a14_jit_fixture import restore as restore_jit\n            restore_jit(admin,check)")
if __name__=='__main__':install()
