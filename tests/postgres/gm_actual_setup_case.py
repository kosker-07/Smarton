"""Disposable actual managed-GM setup following four independently accepted stages.
Uses the existing full_chain_055 synthetic customer profile inputs through
their real independent approval/import endpoints before the immutable owner
manifest. No fabricated predecessor, rewritten source, or existing lease.
"""
from dataclasses import asdict,replace
from hashlib import sha256
from pathlib import Path
import json,os,secrets,time
from psycopg.types.json import Jsonb
import w07_service_harness as pg
from customer_run_case import _logins
from internal.runtime.profile_repository import ProfileRepository
from internal.runtime.gm_input_repository import GMInputRepository
from internal.runtime.gm_preclaim import read_preclaim_proof
from internal.skills.role_execution import Authority,ExecutionKey,REVIEWED_MANIFEST,_json
from internal.skills.role_envelope import ArtifactInput,RoleJob
from gm_actual_same_catalog_sources import accepted_bytes,project,enrollment_candidate
PROFILES={}
SESSION=None
REVIEWER='fixture-gm-actual-config-reviewer'
READER='customer_strategy_gm_openai_metadata_reader'
SCOPE='fixture-gm-grant'

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')

def profiles(factory,admin,expect,t,s,d):
    global SESSION
    safety()
    assert not PROFILES and SESSION is None
    SESSION=d
    profile=ProfileRepository(factory('profile_reader'),writer=factory('profile_writer'),approver=factory('profile_approver'),expected_database=pg.DB)
    # Exact established full_chain_055_harness.gm_fixture inputs, not a
    # substitute source receipt or arbitrary real customer facts.
    until=int(time.time())+3600
    for kind,value in (('brand',{'name':'Fixture Brand'}),('goal',{'registrations':100})):
        token=secrets.token_bytes(32);source='fixture-gm-'+kind
        expect('actual_GM_initial_independent_profile_approval_'+kind,profile.approve_import(d,token,kind,source,value,until,300),True)
        result=profile.import_profile(d,token,kind,source,value,until)
        expect('actual_GM_initial_versioned_profile_import_'+kind,result.status,200)
        PROFILES[kind]=(result.body['version'],result.body['payload_sha256'])
    with admin() as c:
        expect('actual_GM_two_genuine_versioned_profiles_before_owner_manifest',c.execute("SELECT count(*) FROM profile_v1.profile WHERE tenant_id=%s",(t,)).fetchone(),(2,))

def config(factory,admin,t,s,root,original,env,check):
    safety()
    # Same independently reviewed provider/model/tokenizer/pricing and rates;
    # a separate scoped GM context with input+output quote <= original cap.
    cfg=replace(original,context_tokens=10000)
    cap=env['GM']['cap_micro'];assert cfg.input_rate_microusd_per_million==cfg.output_rate_microusd_per_million==1000000
    assert cap==10000 and cfg.max_output_tokens==1000
    body=_json({'domain':'smarton-managed-openai-config-v1-review','configuration':asdict(cfg)}).decode('ascii')
    digest=cfg.commitment()
    assert sha256(body.encode('ascii')).hexdigest()==digest and digest!=original.commitment()
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(t,REVIEWER));c.commit()
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(t,s,root))
        c.execute("INSERT INTO snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,%s)",(t,digest,body,REVIEWER));c.commit()
    env['GM']['config_sha']=digest
    check('actual_GM_separate_preapproved_config_and_original_cap',(env['GM']['config_sha'],env['A01']['config_sha'],env['GM']['cap_micro']),(digest,original.commitment(),cap))

def run(factory,admin,t,s,root,check):
    safety()
    # Caller reached this only after the actual four independent ACCEPTED
    # outputs and exact protected custody verification. No synthetic artifact.
    out=accepted_bytes(admin,t,s,root)
    check('actual_GM_four_protected_inputs_before_bundle',out is not None,True)
    rows,store,raw=out
    assert set(PROFILES)=={'brand','goal'}
    # Exact existing fixture actor enrollment from full_chain_055_harness;
    # no attempt, transport, or model grant is inserted.
    with factory('snapshot_seed')() as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,'gm-worker','artifact_producer_GM',true)",(t,));c.commit()
    with admin() as c:
        check('actual_GM_canonical_fixture_actor_membership',c.execute("SELECT member_role,active FROM snapshot_v1.membership WHERE (tenant_id,subject)=(%s,'gm-worker')",(t,)).fetchone(),('artifact_producer_GM',True))
    k=ExecutionKey(t,s,root,'gm-worker',1)
    def call(role,stmt,args=()):
        with factory(role)() as c:
            result=c.execute(stmt,args).fetchall();c.commit();return result
    with admin() as c:
        m=c.execute("""SELECT m.envelope->'GM',floor(extract(epoch FROM m.expires_at))::bigint,
          floor(extract(epoch FROM q.deadline))::bigint,
          p.period_start,p.cap_minor,p.server_receipt_sha256,v.monthly_cap_minor
          FROM snapshot_v1.customer_strategy_manifest m JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(m.tenant_id,m.subject,m.request_key)
          JOIN snapshot_v1.owner_monthly_spend_policy p ON p.period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
          JOIN snapshot_v1.customer_api_vault v ON v.tenant_id=m.tenant_id AND v.active
          WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s) AND q.state='PLANNED' AND q.generation=0""",(t,s,root)).fetchone()
        check('actual_GM_existing_owner_policy_vault_and_planned_job',m is not None,True)
        desc,manifest_until,deadline,period,owner_cap,server_receipt,customer_cap=m
        check('actual_GM_original_config_is_independently_registered',c.execute("SELECT reviewed_by FROM snapshot_v1.managed_openai_review_configuration WHERE (tenant_id,configuration_sha)=(%s,%s)",(t,desc['config_sha'])).fetchone(),(REVIEWER,))
        check('actual_GM_preexisting_profiles_exact',c.execute("SELECT kind,version,payload_sha256 FROM profile_v1.profile WHERE tenant_id=%s ORDER BY kind",(t,)).fetchall(),[(kind,*PROFILES[kind]) for kind in sorted(PROFILES)])
        # Original proposed GM lease is created once and bounded. It does
        # not change any upstream approved lease or consent.
        upstream=c.execute("""SELECT
          (SELECT min(consent_until) FROM snapshot_v1.a01_public_approval WHERE tenant_id=%s AND subject=%s),
          (SELECT min(consent_until) FROM snapshot_v1.a02_source_approval WHERE tenant_id=%s AND subject=%s),
          (SELECT min(consent_until) FROM snapshot_v1.a13_provider_consent WHERE tenant_id=%s AND subject=%s),
          (SELECT min(consent_until) FROM snapshot_v1.a14_history_approval WHERE tenant_id=%s AND subject=%s),
          (SELECT min(expires_epoch) FROM snapshot_v1.a01_public_derived_consent WHERE tenant_id=%s AND subject=%s),
          (SELECT min(floor(extract(epoch FROM expires_at))::bigint) FROM snapshot_v1.a14_aggregate_handoff WHERE tenant_id=%s AND subject=%s)""",(t,s)*6).fetchone()
        assert all(type(x) is int for x in upstream)
        now=int(time.time())
        prospective=os.getenv('SMARTON_SPECIALIST_PROSPECTIVE_SOURCE_WINDOW_ONLY')=='yes'
        if prospective:
            safety()
            assert os.getenv('SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY')=='yes' and os.getenv('SMARTON_SPECIALIST_GM_DEPENDENT_ROLES_ONLY')=='yes'
            assert os.getenv('SMARTON_SPECIALIST_EXPIRED_BUNDLE_NEGATIVE_ONLY')!='yes'
            check('prospective_original_GM_bundle_absent',c.execute("SELECT count(*) FROM snapshot_v1.gm_evidence_bundle WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",(t,s,root)).fetchone(),(0,))
        # Separate original source-review retention window from the historical
        # short execution lease. Every existing upstream consent still bounds both.
        expires=min(manifest_until,deadline,*upstream,now+180)
        bundle_expires=min(manifest_until,deadline,*upstream,now+(600 if prospective else 180))
        if prospective:
            check('prospective_original_GM_source_bounds',bundle_expires>=now+360 and bundle_expires>expires and bundle_expires<=min(manifest_until,deadline,*upstream),True)
        else:assert bundle_expires==expires
        check('actual_GM_original_projected_lease_current_before_enrollment',expires>int(time.time())+30,True)
    with factory('gm_evidence_approver')() as c:
        pg.bind(c,t);c.execute("SELECT set_config('smarton.gm_subject',%s,true)",(s,))
        c.execute("""INSERT INTO snapshot_v1.gm_evidence_bundle(tenant_id,subject,job_id,worker_actor,scope_grant_id,brand_version,brand_sha256,goal_version,goal_sha256,period_start,owner_cap_minor,server_receipt_sha256,customer_cap_minor,expires_at,model_input_authorized) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s),true)""",(t,s,root,k.worker_actor,SCOPE,*PROFILES['brand'],*PROFILES['goal'],period,owner_cap,server_receipt,customer_cap,bundle_expires))
        for kind,rid,digest,j,g,producer in rows:
            c.execute("INSERT INTO snapshot_v1.gm_evidence_handoff(tenant_id,subject,job_id,kind,source_job,source_generation,receipt_id,output_sha256) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,root,kind,j,g,rid,digest))
        c.commit()
    with admin() as c:
        seal=c.execute("""SELECT encode(sha256(convert_to(jsonb_build_array('gm-seal-v1',b.tenant_id,b.subject,b.job_id,b.worker_actor,b.scope_grant_id,b.brand_version,b.brand_sha256,b.goal_version,b.goal_sha256,to_char(b.period_start,'YYYY-MM-DD'),b.owner_cap_minor,b.server_receipt_sha256,b.customer_cap_minor,extract(epoch FROM b.expires_at),(SELECT jsonb_agg(jsonb_build_array(x.kind,x.source_job,x.source_generation,x.receipt_id,x.output_sha256) ORDER BY x.kind) FROM snapshot_v1.gm_evidence_handoff x WHERE (x.tenant_id,x.subject,x.job_id)=(b.tenant_id,b.subject,b.job_id)))::text,'UTF8')),'hex') FROM snapshot_v1.gm_evidence_bundle b WHERE (b.tenant_id,b.subject,b.job_id)=(%s,%s,%s)""",(t,s,root)).fetchone()[0]
    # Canonical customer readiness exposes only six fixed status labels,
    # not bytes or source identifiers. Observe exact gate without relaxing it.
    from internal.runtime.gm_readiness_repository import GMReadinessRepository
    current=GMReadinessRepository(factory('gm_readiness_reader'),expected_database=pg.DB).latest(SESSION)
    print(json.dumps({'actual_GM_six_source_readiness_status':current.status,'inputs':current.body.get('inputs',{}),'generationAuthorized':current.body.get('generationAuthorized')}),flush=True)
    with admin() as c:
        lineage=c.execute("""SELECT h.kind,
          EXISTS(SELECT FROM snapshot_v1.role_attempt_grant g WHERE (g.tenant_id,g.subject,g.job_id,g.lease_generation,g.active,g.fixture_only,g.kill_switch_clear)=(h.tenant_id,h.subject,h.source_job,h.source_generation,true,false,true)),
          EXISTS(SELECT FROM snapshot_v1.production_provider_approval p WHERE (p.tenant_id,p.subject,p.job_id,p.lease_generation,p.active)=(h.tenant_id,h.subject,h.source_job,h.source_generation,true)),
          EXISTS(SELECT FROM snapshot_v1.role_attempt a WHERE (a.tenant_id,a.subject,a.job_id,a.lease_generation,a.state,a.output_sha256)=(h.tenant_id,h.subject,h.source_job,h.source_generation,'REVIEW_PENDING',h.output_sha256)),
          EXISTS(SELECT FROM snapshot_v1.role_attempt_audit a WHERE (a.tenant_id,a.subject,a.job_id,a.lease_generation,a.stage,a.state,a.output_sha256)=(h.tenant_id,h.subject,h.source_job,h.source_generation,'PRECOMMIT','REVIEW_PENDING',h.output_sha256)),
          EXISTS(SELECT FROM snapshot_v1.role_attempt_audit a WHERE (a.tenant_id,a.subject,a.job_id,a.lease_generation,a.stage,a.state,a.output_sha256)=(h.tenant_id,h.subject,h.source_job,h.source_generation,'FINISH','REVIEW_PENDING',h.output_sha256))
          FROM snapshot_v1.gm_evidence_handoff h WHERE (h.tenant_id,h.subject,h.job_id)=(%s,%s,%s) ORDER BY h.kind""",(t,s,root)).fetchall()
        print(json.dumps({'actual_GM_exact_predecessor_grant_provider_attempt_precommit_finish':lineage}),flush=True)
        # Historical source-current uses source consent/freshness/deadline,
        # not a replacement attempt lease. Report only remaining seconds.
        fourth=next(r for r in rows if r[0]=='A14_performance_report')
        values=c.execute("""SELECT
          (SELECT min(consent_until) FROM snapshot_v1.a14_history_approval WHERE (tenant_id,subject,job_id,generation)=(%s,%s,%s,%s)),
          (SELECT floor(extract(epoch FROM expires_at))::bigint FROM snapshot_v1.a14_aggregate_handoff WHERE (tenant_id,subject,target_job)=(%s,%s,%s)),
          (SELECT floor(extract(epoch FROM deadline))::bigint FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)),
          (SELECT floor(extract(epoch FROM expires_at))::bigint FROM snapshot_v1.queue_grant WHERE (tenant_id,subject)=(%s,%s)),
          (SELECT lease_until FROM snapshot_v1.role_attempt_grant WHERE (tenant_id,subject,job_id,lease_generation)=(%s,%s,%s,%s)),
          (SELECT floor(extract(epoch FROM expires_at))::bigint FROM snapshot_v1.production_provider_approval WHERE (tenant_id,subject,job_id,lease_generation)=(%s,%s,%s,%s)),
          (SELECT floor(extract(epoch FROM expires_at))::bigint FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)),
          floor(extract(epoch FROM clock_timestamp()))::bigint""",(t,s,fourth[3],fourth[4],t,s,fourth[3],t,s,fourth[3],t,s,t,s,fourth[3],fourth[4],t,s,fourth[3],fourth[4],t,s,root)).fetchone()
        print(json.dumps({'actual_GM_A14_remaining_seconds':dict(zip(('history_consent','aggregate_handoff','queue_deadline','queue_grant','original_worker_lease','provider_approval','owner_manifest'),[None if x is None else x-values[-1] for x in values[:-1]]))}),flush=True)
    with factory('gm_evidence_approver')() as c:
        pg.bind(c,t);c.execute("SELECT set_config('smarton.gm_subject',%s,true)",(s,))
        check('actual_GM_independent_exact_bundle_seal',c.execute("SELECT snapshot_v1.seal_gm_evidence(%s,%s,%s,%s)",(t,s,root,seal)).fetchone(),(True,));c.commit()
    binding=GMInputRepository(factory('gm_input_reader'),expected_database=pg.DB)
    planned=read_preclaim_proof(k,SCOPE,binding,clock=time.time)
    check('actual_GM_canonical_planned_proof',planned is not None,True)
    out=project(admin,t,s,root)
    check('actual_GM_genuine_six_source_projection',out is not None,True)
    rows,source,store,raw=out
    check('actual_GM_exact_independent_source_tuple',(planned.source_tuple_sha256,planned.seal_sha256),(source,seal))
    check('actual_GM_no_raw_worker_before_claim',binding.resolve(k,SCOPE),())
    # Canonical baseline proof precedes additional RLS/seam installation,
    # while no original GM projected authority/lease has yet been created.
    # Measure exact same role/function with the existing product 5s timeout.
    from gm_actual_setup_approvals_case import prepare_catalog
    prepare_catalog(admin,check)
    import psycopg
    from psycopg import sql
    def measured_proof(name):
        started=time.monotonic();status='ok';jit=None;same=False
        try:
            with factory('gm_input_reader')() as c:
                c.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='5s'")
                jit=c.execute('SHOW jit').fetchone()[0]
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.gm_worker',%s,true)",(t,k.worker_actor))
                z=c.execute("SELECT * FROM snapshot_v1.gm_scoped_input_proof(%s,%s,%s,%s,%s,%s,%s)",(t,s,root,k.worker_actor,SCOPE,k.lease_generation,'PLANNED')).fetchall()
                same=z==[(planned.seal_sha256,planned.source_tuple_sha256,planned.expires_at)]
                c.rollback()
        except psycopg.Error as exc:status=exc.sqlstate
        elapsed=round(time.monotonic()-started,3)
        print(json.dumps({'actual_GM_same_exact_planned_proof_measurement':name,'jit':jit,'sqlstate':status,'elapsed_seconds':elapsed,'same_metadata':same,'unchanged_statement_timeout_seconds':5}),flush=True)
        return status,elapsed,same
    original_jit={}
    status,elapsed,same=measured_proof('after_empty_catalog_default')
    if (status=='57014' and elapsed>=4.5) or (status=='ok' and same and elapsed>=2):
        # This is a disposable role-level planner optimization only. It
        # changes neither data/ACL/lease nor function/statement timeout.
        # The default JIT measurement is compared with exact same proof.
        from gm_actual_setup_approvals_case import PERF_ROLES
        with admin() as c:
            for role in PERF_ROLES:
                conf=dict(v.split('=',1) for v in (c.execute('SELECT rolconfig FROM pg_roles WHERE rolname=%s',(role,)).fetchone()[0] or []))
                original_jit[role]=conf
                c.execute(sql.SQL('ALTER ROLE {} SET jit=off').format(sql.Identifier(role)))
            c.commit()
        status,elapsed,same=measured_proof('after_disposable_role_jit_off')
    check('actual_GM_empty_catalog_exact_same_proof_under_original_timeout',(status,same),('ok',True))
    reread=read_preclaim_proof(k,SCOPE,binding,clock=time.time)
    check('actual_GM_post_catalog_canonical_planned_proof_unchanged',reread,planned)
    ready_after=GMReadinessRepository(factory('gm_readiness_reader'),expected_database=pg.DB).latest(SESSION)
    check('actual_GM_post_catalog_six_sources_still_READY',(ready_after.status,ready_after.body.get('allEvidenceReady'),ready_after.body.get('generationAuthorized')),(200,True,False))
    refs=tuple(ArtifactInput(rid,t,kind,digest,'VERSIONED_FACTS' if kind=='versioned_brand_facts' else 'OWNER_POLICY' if kind=='approved_goals_caps' else 'AGENT_ARTIFACT',kind[:3] if producer else None,True,producer_id=producer) for kind,rid,digest,j,g,producer in rows)
    job=RoleJob(t,refs,(),k.worker_actor)
    lease=min(expires,planned.expires_at)
    if prospective:
        check('prospective_GM_execution_lease_still_historical_short',lease<=now+180 and lease<bundle_expires,True)
        with admin() as c:
            check('prospective_original_bundle_exact_unrenewed',c.execute("SELECT floor(extract(epoch FROM expires_at))::bigint FROM snapshot_v1.gm_evidence_bundle WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",(t,s,root)).fetchone(),(bundle_expires,))
    assert lease>int(time.time())+20
    authority=Authority(k,'GM','marketing-marketing-plan','w10-v1','ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30','50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca',REVIEWED_MANIFEST,job,'gm-strategy-v2',SCOPE,1,'fixture-gm-bound-hold',1,'operating','USD',desc['cap_micro'],desc['model'],'gpt-primary','openai','fixture-gm-idem',deadline,lease,lease,lease,9000,1000,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
    candidate=enrollment_candidate(admin,t,s,root,authority,planned)
    check('actual_GM_exact_candidate_under_original_projected_lease',candidate is not None,True)
    # No grant; exact six source enrollment, independent plan, raw custody,
    # materialization, hold and claim each require separate current authority.
    from gm_actual_setup_approvals_case import continue_approvals
    try:
        continue_approvals(factory,admin,authority,candidate,planned,binding,store,raw,check)
    finally:
        with admin() as c:
            before_restore={role:dict(v.split('=',1) for v in (c.execute('SELECT rolconfig FROM pg_roles WHERE rolname=%s',(role,)).fetchone()[0] or [])) for role in original_jit}
            expected={role:{**{k:v for k,v in current.items() if k!='jit'},**({'jit':original_jit[role]['jit']} if 'jit' in original_jit[role] else {})} for role,current in before_restore.items()}
            for role,old in original_jit.items():
                if 'jit' in old:c.execute(sql.SQL('ALTER ROLE {} SET jit TO {}').format(sql.Identifier(role),sql.Literal(old['jit'])))
                else:c.execute(sql.SQL('ALTER ROLE {} RESET jit').format(sql.Identifier(role)))
            c.commit()
            restored={role:dict(v.split('=',1) for v in (c.execute('SELECT rolconfig FROM pg_roles WHERE rolname=%s',(role,)).fetchone()[0] or [])) for role in original_jit}
            check('actual_GM_disposable_JIT_settings_exactly_restored',restored,expected)
