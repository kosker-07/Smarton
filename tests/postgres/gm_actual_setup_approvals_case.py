"""Actual-source GM approval order; separate disposable role connections.
Unlike historical fixture, custody approval precedes owner late refinement,
and current plan precedes raw-purpose quorum. No production send or grant.
"""
import os,time,json
from psycopg.types.json import Jsonb
import w07_service_harness as pg
from customer_run_case import _logins
from internal.skills.role_attempts import _digest
from internal.skills.role_execution import ExecutionKey
from internal.runtime.worker_authority import PrivateDraftStore
from gm_actual_setup_case import REVIEWER,READER,safety
from gm_raw_openai_purpose_case import ROLES
from gm_openai_materialize_case import fixture,prepare_store,run as materialize
PERF_ROLES=('gm_input_reader','gm_readiness_reader','gm_evidence_approver','gm_plan_projector','gm_plan_owner_approver','gm_plan_source_approver','customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader',*ROLES,'gm_openai_storage_reader','gm_openai_commit_reviewer','gm_openai_claim_reviewer','gm_openai_actual_grant_reviewer','gm_openai_actual_provider_reviewer','gm_openai_actual_attempt_reviewer','gm_openai_actual_launch_reviewer','gm_openai_actual_response_reviewer','production_provider_approver','production_usage_reviewer','role_attempt_runtime','gm_final_review_writer','gm_final_status_reader','gm_customer_draft_writer','gm_customer_draft_reader','artifact_reader','artifact_evidence_writer','artifact_reviewer','gm_hold_writer',READER,'customer_strategy_limit_admin','production_grant_issuer')

def prepare_catalog(admin,check):
    safety()
    migrations=('gm_commitment_enrollment_v1.proposal.sql','gm_custody_enrollment_v1.proposal.sql',
       'gm_commitment_profile_parity_v1.proposal.sql','gm_commitment_tx_witness_v1.proposal.sql',
       'gm_commitment_full_source_parity_v1.proposal.sql','gm_commitment_form2_current_v1.proposal.sql',
       'gm_managed_openai_plan_v1.proposal.sql','gm_raw_openai_purpose_v1.proposal.sql',
       'gm_openai_materialize_v1.proposal.sql','gm_openai_commitment_record_v1.proposal.sql',
       'gm_openai_payload_custody_v1.proposal.sql','gm_openai_commit_hold_v1.proposal.sql',
       'gm_openai_phase_current_v1.proposal.sql','gm_managed_openai_late_actual_source_v1.proposal.sql',
       'gm_managed_openai_late_actual_binding_bridge_v1.proposal.sql','gm_openai_claim_only_v1.proposal.sql','gm_openai_actual_execution_lineage_v1.proposal.sql','gm_openai_actual_attempt_candidate_v1.proposal.sql','gm_openai_actual_grant_issue_v1.proposal.sql','gm_openai_actual_provider_issue_v1.proposal.sql','gm_openai_actual_attempt_issue_v1.proposal.sql','gm_openai_actual_launch_v1.proposal.sql','gm_openai_actual_response_v1.proposal.sql','gm_openai_actual_promotion_v1.proposal.sql')
    roles=('gm_plan_projector','gm_plan_owner_approver','gm_plan_source_approver','customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader',*ROLES,'gm_openai_storage_reader','gm_openai_commit_reviewer','gm_openai_claim_reviewer','gm_openai_actual_grant_reviewer','gm_openai_actual_provider_reviewer','gm_openai_actual_attempt_reviewer','gm_openai_actual_launch_reviewer','gm_openai_actual_response_reviewer',READER)
    with admin() as c:
        _logins(c,roles)
        for name in migrations:
            c.execute((pg.ROOT/'internal/db'/name).read_text(),prepare=False);c.commit()
        check('actual_GM_composed_exact_plan_pin',c.execute('SELECT gm_raw_openai_purpose_v1.plan_pinned()').fetchone(),(True,))
        check('actual_GM_prior_managed_catalogs_preserved_after_full_repin',c.execute('SELECT snapshot_v1.manifest_transport_catalog(),snapshot_v1.manifest_launch_prerequisites(),snapshot_v1.broker_metadata_prerequisites(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.managed_a02_response_prereqs(),snapshot_v1.managed_a13_response_prereqs(),snapshot_v1.managed_a14_response_prereqs()').fetchone(),(True,)*8)


def continue_approvals(factory,admin,authority,candidate,planned,binding,store,raw,check):
    safety()
    k=authority.key;t,s,j=k.tenant,k.subject,k.job_id
    expiry=candidate['expiry'];assert expiry==authority.lease_until
    def db(role):return factory(role)()
    def call(role,stmt,args=()):
        with db(role) as c:
            z=c.execute(stmt,args).fetchall();c.commit();return z
    def remaining(label):
        with admin() as c:secs=float(c.execute("SELECT %s-extract(epoch FROM clock_timestamp())",(expiry,)).fetchone()[0])
        print(json.dumps({'actual_GM_phase':label,'remaining_original_lease_seconds':round(secs,2)}),flush=True)
        assert secs>0
    remaining('original_projected_lease_admitted')
    with admin() as c:
        c.execute("""INSERT INTO gm_commitment_v1.enrollment(tenant,subject,job,worker,generation,scope,provider,model,seal,source_tuple,authority_sha,expiry,sources) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(t,s,j,k.worker_actor,k.lease_generation,authority.scope_grant_id,authority.provider,authority.model,candidate['seal'],candidate['source_tuple'],candidate['authority_sha'],expiry,Jsonb(candidate['sources'])));c.commit()
        base=c.execute('SELECT gm_commitment_v1.enrollment_sha(e) FROM gm_commitment_v1.enrollment e').fetchone()[0]
    gate=lambda:call('gm_plan_projector','SELECT * FROM gm_commitment_v1.locked_enrollment()')
    for role in ('gm_plan_owner_approver','gm_plan_source_approver'):
        check('actual_GM_independent_'+role,call(role,"SELECT gm_commitment_v1.decide(%s,'approve')",(base,)),[(True,)])
    a13=next(x for x in candidate['sources'] if x[0]=='A13_attribution_evidence')
    check('actual_GM_independent_exact_A13_result_consent',call('a13_consent_approver',"SELECT snapshot_v1.a13_approve_result(%s,%s,%s,%s,%s,'GM',%s,%s,%s,%s,true)",(t,s,a13[3],a13[4],a13[2],j,k.lease_generation,authority.model,expiry)),[(True,)])
    check('actual_GM_exact_base_current_metadata_gate',gate(),[(base,candidate['seal'],candidate['source_tuple'],expiry,False)])
    remaining('base_and_A13_result_current')
    private=[x for x in candidate['sources'] if x[0].startswith('A')]
    with db('snapshot_owner') as c:
        c.execute("""INSERT INTO gm_custody_v1.enrollment(gm_enrollment_sha,tenant,subject,job,worker,generation,scope,planner_login,storage_approver_login,storage_reader_login,expiry,private_sources) VALUES(%s,%s,%s,%s,%s,%s,%s,'gm_plan_projector','customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader',%s,%s)""",(base,t,s,j,k.worker_actor,k.lease_generation,authority.scope_grant_id,expiry,Jsonb(private)));c.commit()
    with admin() as c:
        custody=c.execute('SELECT gm_custody_v1.record_sha(e) FROM gm_custody_v1.enrollment e').fetchone()[0]
    owner='customer_strategy_limit_admin';descriptor=candidate['gm_descriptor']
    def late():return call(owner,'SELECT snapshot_v1.approve_manifest_gm_late_source(%s,%s,%s,%s,%s)',(s,j,Jsonb(descriptor),base,custody))
    check('actual_GM_independent_custody_approval',call('customer_strategy_gm_custody_approver',"SELECT gm_custody_v1.decide(%s,%s,'approve')",(base,custody)),[(True,)])
    check('actual_GM_independent_owner_late_exact_source',late(),[(True,)])
    remaining('custody_and_owner_late_source_current')
    planread=lambda:call('gm_plan_projector','SELECT * FROM gm_managed_openai_v1.current_plan()')
    with db('snapshot_owner') as c:
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(t,s,j))
        c.execute("INSERT INTO snapshot_v1.managed_gm_actual_review_binding VALUES(%s,%s,%s,%s,%s,'GM',%s,%s,%s,%s,%s,%s)",(READER,t,s,j,j,REVIEWER,descriptor['config_sha'],candidate['source_tuple'],authority.max_input_tokens,authority.max_output_tokens,descriptor['cap_micro']));c.commit()
    check('actual_GM_independent_exact_metadata_attestation',call(READER,'SELECT snapshot_v1.attest_actual_gm_openai_review_metadata(%s,%s,%s,%s,%s,%s,%s)',(descriptor['config_sha'],candidate['source_tuple'],authority.model,descriptor['credential_generation'],authority.max_input_tokens,authority.max_output_tokens,descriptor['cap_micro'])),[(True,)])
    plan=planread()
    check('actual_GM_exact_current_plan_cardinality',len(plan),1);plan=plan[0]
    check('actual_GM_exact_current_plan_source_config_quoting_no_authority',plan[1:],(base,candidate['source_tuple'],descriptor['config_sha'],authority.max_input_tokens,authority.max_output_tokens,descriptor['cap_micro'],expiry,True,False,False,False))
    check('actual_GM_canonical_raw_still_denied',binding.resolve(k,authority.scope_grant_id),())
    remaining('independent_config_and_current_plan')
    fixture(store,raw)
    files=[[x[0],PrivateDraftStore._name(None,ExecutionKey(t,s,x[3],x[5],x[4]),x[2]),x[2]] for x in private]
    material=prepare_store(files)
    try:
        with admin() as c:
            c.execute("SET LOCAL TimeZone='UTC'")
            m=c.execute("SELECT owner_actor,operator_actor,run_policy_version,limit_version,encode(sha256(convert_to(to_jsonb(m)::text,'UTF8')),'hex') FROM snapshot_v1.customer_strategy_manifest m WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j)).fetchone()
            c.execute("""INSERT INTO gm_raw_openai_purpose_v1.enrollment(purpose,base_sha,custody_sha,tenant,subject,run_key,job,worker,generation,owner_actor,operator_actor,source_owner_actor,storage_owner_actor,manifest_sha,policy_version,limit_version,gm_descriptor,provider,model,config_reviewer,plan_sha,plan_expiry,seal,source_tuple,authority_sha,sources,files,source_login,custody_login,source_uid,storage_uid,store_device,store_inode,expiry)
            SELECT 'GM_PRECLAIM_DIGEST_ONLY',%s,%s,e.tenant,e.subject,e.job,e.job,e.worker,e.generation,%s,%s,'fixture-independent-source','fixture-independent-storage',%s,%s,%s,%s,e.provider,e.model,%s,%s,%s,e.seal,e.source_tuple,e.authority_sha,e.sources,%s,'gm_plan_projector','customer_strategy_gm_custody_reader',42001,42002,%s,%s,%s FROM gm_commitment_v1.enrollment e""",(base,custody,m[0],m[1],m[4],m[2],m[3],Jsonb(descriptor),REVIEWER,plan[0],expiry,Jsonb(files),material['device'],material['inode'],expiry));c.commit()
            scope=c.execute('SELECT gm_raw_openai_purpose_v1.record_sha(e) FROM gm_raw_openai_purpose_v1.enrollment e').fetchone()[0]
        rawread=lambda:call('gm_plan_projector','SELECT * FROM gm_raw_openai_purpose_v1.hold_precondition()')
        for n,role in enumerate(ROLES,1):
            check('actual_GM_independent_raw_'+role,call(role,"SELECT gm_raw_openai_purpose_v1.decide(%s,'approve')",(scope,)),[(True,)])
        check('actual_GM_exact_raw_quorum_3',rawread(),[(scope,plan[0],expiry,True,False,False,False)])
        check('actual_GM_preserve_original_authority_lease_before_materialize',authority.lease_until,expiry)
        remaining('independent_raw_quorum_current')
        materialize(admin,db,authority,plan,scope,base,custody,material,[])
    finally:
        if os.path.exists(material['path']):
            from gm_openai_materialize_case import supervisor
            supervisor('--cleanup',{'path':material['path']},timeout=30)
