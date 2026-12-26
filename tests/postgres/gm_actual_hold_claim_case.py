"""Actual same-catalog GM lean positive only: protected committed payload,
independent final approval, canonical hold and original lease broker claim.
Historical replay/revocation/forgery negatives remain separate fixtures.
"""
from dataclasses import asdict
from hashlib import sha256
import json,os,time,secrets,hmac
import psycopg
import w07_service_harness as pg
from internal.skills.role_attempts import _digest,_COLUMNS
from internal.skills.role_execution import _json
from internal.runtime.gm_atomic_hold import GMHoldIntent

def run(admin,db,authority,scope_h,prior_checks,payload_binding=None,ca=None):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes' and os.getenv('SMARTON_GM_OPENAI_CLAIM_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    from gm_openai_materialize_case import supervisor
    assert payload_binding is not None and ca is not None
    k=authority.key;checks=[];reviewer='gm_openai_commit_reviewer';person='fixture-independent-final-hold'
    def check(n,a,b):
        assert n not in checks and a==b,(n,a,b)
        checks.append(n)
    def call(role,stmt,args=()):
        with db(role) as c:return c.execute(stmt,args).fetchall()
    def remaining(label):
        with admin() as c:secs=float(c.execute("SELECT %s-extract(epoch FROM clock_timestamp())",(authority.lease_until,)).fetchone()[0])
        print(json.dumps({'actual_GM_phase':label,'remaining_original_lease_seconds':round(secs,2)}),flush=True)
        assert secs>0
        return secs
    check('actual_GM_prior_protected_materialization_controls',all(n in prior_checks for n in ('actual_clean_exec_separate_UIDs','actual_broker_two_profile_four_private_source_bytes','actual_exact_canonical_GM_request_payload_commitment','actual_durable_profile_emission_and_four_custody_receipts','actual_exact_durable_request_payload_authority_schema','actual_durable_payload_custody_receipt','no_raw_to_worker')),True)
    print(json.dumps({'actual_GM_protected_materialization_completed':True,'actual_profiles':2,'actual_private_sources':4,'raw_to_worker':False,'external_provider_calls':0}),flush=True)
    remaining('durable_materialization_completed')
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,person));c.commit()
        row=c.execute("SELECT gm_openai_hold_review_v1.commit_sha(c),c.expiry,c.authority_sha,c.seal_sha,c.source_tuple_sha,c.request_sha,c.payload_sha FROM gm_openai_commitment_v1.commitment c WHERE scope_sha=%s",(scope_h,)).fetchone()
        raw=c.execute("SELECT gm_descriptor FROM gm_raw_openai_purpose_v1.enrollment").fetchone()[0]
        period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
        before=c.execute("SELECT held,settled FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(k.tenant,period)).fetchone()
    digest,expiry,auth_sha,seal,source,request,payload=row
    check('actual_durable_projection_authority',auth_sha,_digest(authority))
    check('actual_durable_projection_lease_bound',expiry,authority.lease_until)
    assert expiry>time.time()+10
    job_body=_json(asdict(authority.role_job)).decode('ascii')
    vals=(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,authority.scope_grant_id,authority.scope_generation,seal,source,_digest(authority.role_job),auth_sha,authority.reservation_id,authority.reserved_microusd//10000,period,authority.model,raw['config_sha'],raw['credential_ref'],authority.grant_expires_at,authority.reservation_expires_at,authority.lease_until,raw['cap_micro'])
    hold_sql="""INSERT INTO snapshot_v1.gm_hold_approval(tenant_id,subject,job_id,worker_actor,generation,scope_id,scope_generation,seal_sha,source_tuple_sha,job_sha,authority_sha,reservation_id,amount,period_start,model,config_sha,credential_ref,grant_expiry,reservation_expiry,lease_until,provider_owner_ceiling_microusd) VALUES("""+','.join(['%s']*len(vals))+')'
    with db('snapshot_owner') as c:c.execute("INSERT INTO gm_openai_hold_review_v1.binding VALUES(%s,%s,%s)",(reviewer,scope_h,person));c.commit()
    check('actual_independent_exact_final_approval',call(reviewer,'SELECT gm_openai_hold_review_v1.approve(%s,%s,%s,%s)',(scope_h,digest,job_body,expiry)),[(True,)])
    remaining('independent_final_approval_completed')
    with db('production_grant_issuer') as c:
        pg.bind(c,k.tenant);check('actual_exact_canonical_hold_approval',c.execute(hold_sql,vals).rowcount,1);c.commit()
    intent=GMHoldIntent(k,authority.scope_grant_id,authority.scope_generation,_digest(authority.role_job),seal,source,auth_sha)
    sql='SELECT * FROM snapshot_v1.reserve_gm_operating('+','.join(['%s']*11)+')'
    check('actual_canonical_GM_operating_hold_reserved',call('gm_hold_writer',sql,intent._args()),[('reserved','HELD')])
    with admin() as c:
        after=c.execute("SELECT held,settled FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(k.tenant,period)).fetchone()
        check('actual_GM_one_hold_no_settled_cost',after,(before[0]+authority.reserved_microusd//10000,before[1]))
        check('actual_GM_hold_no_role_provider_attempt_dispatch_usage',c.execute("""SELECT
            (SELECT count(*) FROM snapshot_v1.gm_hold_binding WHERE job_id=%s),
            (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),
            (SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s),
            (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),
            (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
            (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(k.job_id,)*6).fetchone(),(1,0,0,0,0,0))
    print(json.dumps({'actual_GM_first_canonical_hold':'HELD','actual_no_role_provider_attempt_dispatch_usage':True,'actual_new_settled_cost':0}),flush=True)
    remaining('canonical_hold_committed')
    phase_stmt='SELECT gm_openai_phase_review_v1.held_source_current(%s,%s,%s,%s,%s,%s)'
    phase_args=(k.tenant,k.subject,k.job_id,k.lease_generation,scope_h)
    check('actual_held_PLANNED_source_phase_current',call('gm_hold_writer',phase_stmt,phase_args+('PLANNED',)),[(True,)])
    remaining('held_PLANNED_source_current')
    cr='gm_openai_claim_reviewer';cp='fixture-independent-claim';broker_key=secrets.token_bytes(32)
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,cp));c.commit()
        check('actual_pg_hmac_matches_independent_python',c.execute("SELECT gm_openai_claim_only_v1.hmac32(%s,%s)",(broker_key,b'fixture-hmac')).fetchone(),(hmac.new(broker_key,b'fixture-hmac',sha256).hexdigest(),))
        claim_sha=c.execute("SELECT gm_openai_claim_only_v1.claim_sha(c,d,%s) FROM gm_openai_commitment_v1.commitment c JOIN gm_openai_payload_custody_v1.receipt d USING(scope_sha) WHERE scope_sha=%s",(sha256(broker_key).hexdigest(),scope_h)).fetchone()[0]
    with db('snapshot_owner') as c:
        c.execute('INSERT INTO gm_openai_claim_only_v1.binding VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(scope_h,cr,cp,k.tenant,k.subject,k.job_id,k.lease_generation,claim_sha,expiry,broker_key));c.commit()
    check('actual_independent_claim_only_approval',call(cr,'SELECT gm_openai_claim_only_v1.decide(%s,%s,%s)',(scope_h,claim_sha,'approve')),[(True,)])
    with admin() as c:
        check('claim_ordinary_worker_no_schema_or_raw_and_hold_writer_no_direct_queue_update',c.execute("SELECT NOT has_schema_privilege('role_attempt_runtime','gm_openai_claim_only_v1','USAGE'),NOT has_schema_privilege('role_attempt_runtime','gm_openai_payload_custody_v1','USAGE'),NOT has_table_privilege('gm_hold_writer','snapshot_v1.queue_job','UPDATE')").fetchone(),(True,True,True))
    # Use the unchanged original canonical 15..60-second claim window.
    # The protected broker itself executes locked current-source checks.
    from gm_actual_launch_wire_case import WireFixture
    wire=WireFixture()
    remain=remaining('independent_claim_approval_completed')
    time.sleep(max(0,remain-57))
    remain=remaining('original_canonical_claim_window')
    check('actual_original_canonical_lease_window',15<remain<=60,True)
    attempt=dict(claim=dict(broker_key_hex=broker_key.hex(),binding=payload_binding,scope=scope_h,tenant=k.tenant,subject=k.subject,job=k.job_id,generation=k.lease_generation),password=pg.ROLES['gm_hold_writer'],ca=ca)
    result=supervisor('--claim-payload',attempt,timeout=50)
    check('actual_isolated_broker_canonical_claim_generation',result,dict(ok=True,canonical_generation=k.lease_generation,lease_until=authority.lease_until,raw_to_worker=False,provider_authorized=False))
    with admin() as c:
        check('actual_canonical_RUNNING_event_and_claim_marker',c.execute("""SELECT q.state,q.generation,q.lease_owner,floor(extract(epoch FROM q.lease_until))::bigint,e.state,o.claimed FROM snapshot_v1.queue_job q JOIN snapshot_v1.queue_event e ON (q.tenant_id,q.subject,q.request_key,q.revision,q.state)=(e.tenant_id,e.subject,e.request_key,e.revision,e.state) JOIN gm_openai_claim_only_v1.opened o ON (o.tenant,o.subject,o.job,o.generation)=(q.tenant_id,q.subject,q.request_key,q.generation) WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s)""",(k.tenant,k.subject,k.job_id)).fetchone(),('RUNNING',k.lease_generation,k.worker_actor,authority.lease_until,'RUNNING',True))
        check('held_but_no_execution_authority',c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(k.job_id,)*4).fetchone(),(0,0,0,0))
    from gm_actual_postclaim_lineage_case import postclaim
    lineage,candidate=postclaim(admin,db,authority,scope_h,check)
    from gm_actual_grant_issue_case import issue as issue_grant
    issue_grant(admin,db,authority,scope_h,candidate,check)
    from gm_actual_provider_issue_case import issue as issue_provider
    issue_provider(admin,db,authority,scope_h,check)
    from gm_actual_attempt_issue_case import issue as issue_attempt
    issue_attempt(admin,db,authority,scope_h,check,broker_key,payload_binding,ca)
    from gm_actual_launch_wire_case import issue as issue_launch
    try:issue_launch(admin,db,authority,scope_h,check,broker_key,payload_binding,ca,wire)
    finally:wire.close()
    if os.getenv('SMARTON_SPECIALIST_GM_HANDOFF_ONLY')=='yes':
        from specialist_actual_gm_handoff_case import run as specialist_handoff
        specialist_ctx=specialist_handoff(admin,db,authority)
        if os.getenv('SMARTON_MEDIA_ACTUAL_PARENT_ONLY')=='yes':specialist_ctx['gm_authority']=authority
        if os.getenv('SMARTON_SPECIALIST_GM_A06_CLAIM_ONLY')=='yes':
            from specialist_actual_gm_a06_claim_case import run as specialist_A06_claim
            specialist_A06_claim(specialist_ctx)
            if os.getenv('SMARTON_FULL_ROUND_ACTUAL_MIXED_ONLY')=='yes':
                from full_round_actual_mixed_case import observe,ALL
                assert os.getenv('SMARTON_MEDIA_ACTUAL_PARENT_ONLY')=='yes' and os.getenv('SMARTON_SPECIALIST_GM_DEPENDENT_ROLES_ONLY')=='yes' and os.getenv('SMARTON_SPECIALIST_PROSPECTIVE_SOURCE_WINDOW_ONLY')=='yes'
                observe(specialist_ctx,expected_roles=ALL,media=True)
    print(json.dumps(dict(gm_openai_positive_hold_pg16=True,passed=len(checks),checks=checks,prior_materialization_checks=len(prior_checks),synthetic_hold_rows=1,canonical_claim_rows=1,external_provider_calls=0,gm_dispatch_rows=1,wire_started_rows=1,usage_receipt_rows=1,terminal_attempt_rows=1,canonical_accepted_rows=1,customer_projection_rows=1,role_grant_rows=1,provider_approval_rows=1,attempt_rows=1,execution_authorized=False,provider_authorized=False)),flush=True)
