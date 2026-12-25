"""Actual disposable canonical GM hold from exact independently approved durable commitment.
No role grant/attempt/key/provider wire. Existing DeepSeek profile unchanged.
"""
from dataclasses import asdict
from hashlib import sha256
import json,os,time,secrets,hmac
import psycopg
from psycopg.types.json import Jsonb
import w07_service_harness as pg
from customer_run_case import _logins
from internal.skills.role_attempts import _digest,_COLUMNS
from internal.skills.role_execution import _json
from internal.runtime.gm_atomic_hold import GMHoldIntent

def run(admin,db,authority,scope_h,prior_checks,payload_binding=None,ca=None):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_OPENAI_POSITIVE_HOLD_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    assert authority.provider=='openai'
    k=authority.key;checks=[];reviewer='gm_openai_commit_reviewer';person='fixture-independent-final-hold'
    def check(n,a,b):
        assert n not in checks and a==b,(n,a,b);checks.append(n)
    def call(role,stmt,args=()):
        with db(role) as c:return c.execute(stmt,args).fetchall()
    with admin() as c:
        _logins(c,(reviewer,))
        c.execute((pg.ROOT/'internal/db/gm_openai_commit_hold_v1.proposal.sql').read_text(),prepare=False);c.commit()
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,person));c.commit()
        row=c.execute("SELECT gm_openai_hold_review_v1.commit_sha(c),c.expiry,c.authority_sha,c.seal_sha,c.source_tuple_sha,c.request_sha,c.payload_sha FROM gm_openai_commitment_v1.commitment c WHERE scope_sha=%s",(scope_h,)).fetchone()
        raw=c.execute("SELECT gm_descriptor FROM gm_raw_openai_purpose_v1.enrollment").fetchone()[0]
        period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
        before=c.execute("SELECT held FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(k.tenant,period)).fetchone()[0]
    digest,expiry,auth_sha,seal,source,request,payload=row
    check('actual_durable_projection_authority',auth_sha,_digest(authority))
    check('actual_durable_projection_lease_bound',expiry,authority.lease_until)
    assert expiry>time.time()+10
    job_body=_json(asdict(authority.role_job)).decode('ascii')
    vals=(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,authority.scope_grant_id,authority.scope_generation,seal,source,_digest(authority.role_job),auth_sha,authority.reservation_id,authority.reserved_microusd//10000,period,authority.model,raw['config_sha'],raw['credential_ref'],authority.grant_expires_at,authority.reservation_expires_at,authority.lease_until,raw['cap_micro'])
    hold_sql="""INSERT INTO snapshot_v1.gm_hold_approval(tenant_id,subject,job_id,worker_actor,generation,scope_id,scope_generation,seal_sha,source_tuple_sha,job_sha,authority_sha,reservation_id,amount,period_start,model,config_sha,credential_ref,grant_expiry,reservation_expiry,lease_until,provider_owner_ceiling_microusd) VALUES("""+','.join(['%s']*len(vals))+')'
    def deny_hold(n,a):
        try:
            with db('production_grant_issuer') as c:pg.bind(c,k.tenant);c.execute(hold_sql,a)
        except psycopg.errors.InsufficientPrivilege as ex:check(n,ex.diag.message_primary,'managed OpenAI GM hold awaits exact approved commitment')
        else:raise AssertionError(n)
    deny_hold('actual_hold_default_off_no_final_approval',vals)
    check('unbound_reviewer_cannot_approve',call(reviewer,'SELECT gm_openai_hold_review_v1.approve(%s,%s,%s,%s)',(scope_h,digest,job_body,expiry)),[(False,)])
    with db('snapshot_owner') as c:c.execute("INSERT INTO gm_openai_hold_review_v1.binding VALUES(%s,%s,%s)",(reviewer,scope_h,person));c.commit()
    def appr(h=digest,b=job_body):return call(reviewer,'SELECT gm_openai_hold_review_v1.approve(%s,%s,%s,%s)',(scope_h,h,b,expiry))
    check('wrong_final_commitment_denied',appr('0'*64),[(False,)])
    wrong=json.loads(job_body);wrong['actor_id']='different-actor'
    check('wrong_canonical_role_job_denied',appr(b=_json(wrong).decode('ascii')),[(False,)])
    check('actual_independent_exact_final_approval',appr(),[(True,)])
    check('final_approval_replay_denied',appr(),[(False,)])
    bad=vals[:9]+('0'*64,)+vals[10:]
    deny_hold('final_approved_wrong_role_job_still_denied',bad)
    with db('production_grant_issuer') as c:
        pg.bind(c,k.tenant);check('actual_exact_canonical_hold_approval',c.execute(hold_sql,vals).rowcount,1);c.commit()
    intent=GMHoldIntent(k,authority.scope_grant_id,authority.scope_generation,_digest(authority.role_job),seal,source,auth_sha)
    sql='SELECT * FROM snapshot_v1.reserve_gm_operating('+','.join(['%s']*11)+')'
    check('actual_canonical_GM_operating_hold_reserved',call('gm_hold_writer',sql,intent._args()),[('reserved','HELD')])
    check('actual_canonical_GM_hold_replay_no_second_reservation',call('gm_hold_writer',sql,intent._args()),[('replay','HELD')])
    with admin() as c:
        check('exact_one_synthetic_hold_no_usage_or_dispatch',c.execute("""SELECT
         (SELECT held FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'),
         (SELECT count(*) FROM snapshot_v1.gm_hold_binding WHERE tenant_id=%s AND job_id=%s),
         (SELECT state FROM snapshot_v1.outbox WHERE tenant_id=%s AND request_key=%s),
         (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),
         (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),
         (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
         (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(k.tenant,period,k.tenant,k.job_id,k.tenant,authority.reservation_id,k.job_id,k.job_id,k.job_id,k.job_id)).fetchone(),(before+authority.reserved_microusd//10000,1,'HELD',0,0,0,0))
    if os.getenv('SMARTON_GM_OPENAI_PHASE_CURRENT_ONLY')=='yes':
        with admin() as c:
            c.execute((pg.ROOT/'internal/db/gm_openai_phase_current_v1.proposal.sql').read_text(),prepare=False);c.commit()
            if os.getenv('SMARTON_GM_OPENAI_LATE_FULL_BRIDGE_REGRESSION_ONLY')=='yes':
                reader='customer_strategy_gm_openai_metadata_reader'
                before_metadata=c.execute("SELECT pg_get_functiondef('snapshot_v1.attest_managed_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint)'::regprocedure),(SELECT jsonb_agg(to_jsonb(b)) FROM snapshot_v1.managed_openai_review_binding b)").fetchone()
                _logins(c,(reader,))
                for name in ('gm_managed_openai_late_actual_source_v1.proposal.sql','gm_managed_openai_late_actual_binding_bridge_v1.proposal.sql'):
                    c.execute((pg.ROOT/'internal/db'/name).read_text(),prepare=False);c.commit()
                check('late_full_exact_raw_plan_repin',c.execute('SELECT gm_raw_openai_purpose_v1.plan_pinned()').fetchone(),(True,))
                check('old_manifest_remains_old_no_owner_refinement',c.execute('SELECT count(*) FROM snapshot_v1.manifest_gm_late_source').fetchone(),(0,))
                check('actual_GM_binding_no_legacy_binding_mutation',c.execute("SELECT pg_get_functiondef('snapshot_v1.attest_managed_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint)'::regprocedure),(SELECT jsonb_agg(to_jsonb(b)) FROM snapshot_v1.managed_openai_review_binding b)").fetchone(),before_metadata)
                check('actual_GM_metadata_reader_no_raw_table_acl',c.execute("SELECT NOT has_table_privilege(%s,'snapshot_v1.managed_gm_actual_review_binding','SELECT'),NOT has_table_privilege(%s,'snapshot_v1.managed_openai_review_binding','SELECT'),NOT has_function_privilege(%s,'snapshot_v1.attest_managed_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint)','EXECUTE')",(reader,)*3).fetchone(),(True,True,True))
                check('actual_GM_empty_binding_no_metadata_authority',call(reader,'SELECT snapshot_v1.attest_actual_gm_openai_review_metadata(%s,%s,%s,%s,%s,%s,%s)',('0'*64,'0'*64,authority.model,1,10000,1000,10000)),[(False,)])

        phase_stmt='SELECT gm_openai_phase_review_v1.held_source_current(%s,%s,%s,%s,%s,%s)'
        phase_args=(k.tenant,k.subject,k.job_id,k.lease_generation,scope_h)
        check('actual_held_PLANNED_source_phase_current',call('gm_hold_writer',phase_stmt,phase_args+('PLANNED',)),[(True,)])
        check('actual_PLANNED_not_RUNNING_phase_denied',call('gm_hold_writer',phase_stmt,phase_args+('RUNNING',)),[(False,)])
        check('wrong_phase_commitment_denied',call('gm_hold_writer',phase_stmt,phase_args[:-1]+('0'*64,'PLANNED')),[(False,)])
        # Recognized state exercise only: admin mutates exact synthetic queue
        # fixture inside a rollback-only transaction. Not a canonical claim.
        def inspect_running(worker,lease,which,diagnostic=False):
            with admin() as c:
                rev=c.execute("UPDATE snapshot_v1.queue_job SET state='RUNNING',revision=revision+1,generation=%s,lease_owner=%s,lease_until=to_timestamp(%s) WHERE (tenant_id,subject,request_key)=(%s,%s,%s) RETURNING revision",(k.lease_generation,worker,lease,k.tenant,k.subject,k.job_id)).fetchone()[0]
                c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,%s,'RUNNING')",(k.tenant,k.subject,k.job_id,rev))
                if diagnostic:
                    # Disposable rollback-only branch codes. Do not print rows,
                    # identities, secrets or payloads; original body/ACL restored
                    # by transaction rollback, no claim or fixture lease changes.
                    import re
                    for sig in ('gm_openai_phase_review_v1.scope_matches(gm_raw_openai_purpose_v1.enrollment,text,bigint)','gm_openai_phase_review_v1.current(text,bigint,text,bigint)','gm_openai_phase_review_v1.held_source_current(text,text,text,bigint,text,text)','gm_openai_hold_review_v1.form2_current(gm_raw_openai_purpose_v1.enrollment,bigint)'):
                        body=c.execute('SELECT pg_get_functiondef(%s::regprocedure)',(sig,)).fetchone()[0]
                        idx=[0];label=sig.split('(')[0].split('.')[-1]
                        def failure(m):
                            idx[0]+=1
                            return "RAISE EXCEPTION 'gm_phase_diagnostic_"+label+"_"+str(idx[0])+"';"
                        body=re.sub(r'RETURN false;',failure,body)
                        body=body.replace("RETURN gm_openai_phase_review_v1.scope_matches(a,phase,lease_value) IS TRUE AND gm_openai_hold_review_v1.form2_current(a,expires) IS TRUE;", "IF gm_openai_phase_review_v1.scope_matches(a,phase,lease_value) IS DISTINCT FROM true THEN RAISE EXCEPTION 'gm_phase_diagnostic_scope_return';END IF; IF gm_openai_hold_review_v1.form2_current(a,expires) IS DISTINCT FROM true THEN RAISE EXCEPTION 'gm_phase_diagnostic_form2_return';END IF; RETURN true;")
                        body=body.replace("RETURN FOUND AND o.state='HELD';","IF NOT FOUND OR o.state<>'HELD' THEN RAISE EXCEPTION 'gm_phase_diagnostic_outbox';END IF; RETURN true;")
                        c.execute(body,prepare=False)
                c.execute("SET LOCAL SESSION AUTHORIZATION gm_hold_writer")
                try:actual=c.execute(phase_stmt,phase_args+(which,)).fetchall()
                except psycopg.errors.RaiseException as exc:
                    if not diagnostic:raise
                    code=str(exc).splitlines()[0]
                    if not re.fullmatch(r'gm_phase_diagnostic_[a-z_0-9]+',code):raise AssertionError('unexpected phase diagnostic code') from None
                    print(code,flush=True);c.rollback();return [(False,)]
                c.rollback();return actual
        running=inspect_running(k.worker_actor,authority.lease_until,'RUNNING')
        if running!=[(True,)] and os.getenv('SMARTON_GM_OPENAI_LATE_FULL_BRIDGE_REGRESSION_ONLY')=='yes':
            inspect_running(k.worker_actor,authority.lease_until,'RUNNING',diagnostic=True)
        check('exact_fixture_RUNNING_lease_phase_recognized_no_claim',running,[(True,)])
        check('fixture_RUNNING_wrong_worker_denied',inspect_running('different-worker',authority.lease_until,'RUNNING'),[(False,)])
        check('fixture_RUNNING_wrong_lease_denied',inspect_running(k.worker_actor,authority.lease_until+1,'RUNNING'),[(False,)])
        check('fixture_RUNNING_not_PLANNED_denied',inspect_running(k.worker_actor,authority.lease_until,'PLANNED'),[(False,)])
        with admin() as c:check('phase_fixture_rolled_back_no_canonical_claim',c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(k.tenant,k.subject,k.job_id)).fetchone(),('PLANNED',0))
    claim_enabled=os.getenv('SMARTON_GM_OPENAI_CLAIM_ONLY')=='yes'
    if claim_enabled:
        from gm_openai_materialize_case import supervisor
        assert payload_binding is not None and ca is not None
        cr='gm_openai_claim_reviewer';cp='fixture-independent-claim';broker_key=secrets.token_bytes(32)
        with admin() as c:
            _logins(c,(cr,))
            c.execute((pg.ROOT/'internal/db/gm_openai_claim_only_v1.proposal.sql').read_text(),prepare=False);c.commit()
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,cp));c.commit()
            check('actual_pg_hmac_matches_independent_python',c.execute("SELECT gm_openai_claim_only_v1.hmac32(%s,%s)",(broker_key,b'fixture-hmac')).fetchone(),(hmac.new(broker_key,b'fixture-hmac',sha256).hexdigest(),))
            claim_sha=c.execute("SELECT gm_openai_claim_only_v1.claim_sha(c,d,%s) FROM gm_openai_commitment_v1.commitment c JOIN gm_openai_payload_custody_v1.receipt d USING(scope_sha) WHERE scope_sha=%s",(sha256(broker_key).hexdigest(),scope_h)).fetchone()[0]
        osql='SELECT * FROM gm_openai_claim_only_v1.open_claim(%s,%s,%s,%s,%s)'
        oargs=(k.tenant,k.subject,k.job_id,k.lease_generation,scope_h)
        check('actual_claim_default_off_no_independent_binding',call('gm_hold_writer',osql,oargs),[])
        check('unbound_claim_reviewer_denied',call(cr,'SELECT gm_openai_claim_only_v1.decide(%s,%s,%s)',(scope_h,claim_sha,'approve')),[(False,)])
        with db('snapshot_owner') as c:
            c.execute('INSERT INTO gm_openai_claim_only_v1.binding VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(scope_h,cr,cp,k.tenant,k.subject,k.job_id,k.lease_generation,claim_sha,expiry,broker_key));c.commit()
        check('wrong_claim_commitment_denied',call(cr,'SELECT gm_openai_claim_only_v1.decide(%s,%s,%s)',(scope_h,'0'*64,'approve')),[(False,)])
        check('claim_binding_without_review_denied',call('gm_hold_writer',osql,oargs),[])
        check('actual_independent_claim_only_approval',call(cr,'SELECT gm_openai_claim_only_v1.decide(%s,%s,%s)',(scope_h,claim_sha,'approve')),[(True,)])
        check('claim_approval_replay_denied',call(cr,'SELECT gm_openai_claim_only_v1.decide(%s,%s,%s)',(scope_h,claim_sha,'approve')),[(False,)])
        with admin() as c:
            check('claim_ordinary_worker_no_schema_or_raw_and_hold_writer_no_direct_queue_update',c.execute("SELECT NOT has_schema_privilege('role_attempt_runtime','gm_openai_claim_only_v1','USAGE'),NOT has_schema_privilege('role_attempt_runtime','gm_openai_payload_custody_v1','USAGE'),NOT has_table_privilege('gm_hold_writer','snapshot_v1.queue_job','UPDATE')").fetchone(),(True,True,True))
        # The materialization fixture enrolled a fresh longer bounded lease.
        # Do not modify or extend it: enter original canonical 15..60s
        # claim window only after current DB clock says it is near expiry.
        with admin() as c:remaining=c.execute("SELECT %s-extract(epoch FROM clock_timestamp())",(authority.lease_until,)).fetchone()[0]
        time.sleep(max(0,float(remaining)-57.0))
        with admin() as c:
            remain=float(c.execute("SELECT %s-extract(epoch FROM clock_timestamp())",(authority.lease_until,)).fetchone()[0])
            check('actual_original_canonical_lease_window',15<remain<=60,True)
        check('actual_current_source_still_valid_at_claim_window',call('gm_hold_writer',phase_stmt,phase_args+('PLANNED',)),[(True,)])
        # The SQL caller knows all receipt metadata but lacks the broker-only
        # HMAC key. Echoed metadata with a forged tag cannot claim.
        with db('gm_hold_writer') as c:
            opened=c.execute(osql,oargs).fetchall()
            check('actual_same_xid_challenge_issued_without_payload_bytes',len(opened),1)
            ch,dig,dev,ino,size,uid,_=opened[0]
            check('forged_metadata_echo_without_broker_key_denied',c.execute('SELECT gm_openai_claim_only_v1.finish_claim(%s,%s,%s,%s,%s,%s,%s,%s)',(scope_h,ch,dig,dev,ino,size,uid,'0'*64)).fetchone(),(None,))
            try:c.commit()
            except psycopg.errors.CheckViolation as ex:
                check('uncompleted_challenge_cannot_commit',ex.diag.message_primary,'broker claim challenge not completed');c.rollback()
            else:raise AssertionError('abandoned challenge committed')
        check('cross_transaction_challenge_replay_denied',call('gm_hold_writer','SELECT gm_openai_claim_only_v1.finish_claim(%s,%s,%s,%s,%s,%s,%s,%s)',(scope_h,ch,dig,dev,ino,size,uid,'0'*64)),[(None,)])
        attempt=dict(claim=dict(broker_key_hex=broker_key.hex(),binding=payload_binding,scope=scope_h,tenant=k.tenant,subject=k.subject,job=k.job_id,generation=k.lease_generation),password=pg.ROLES['gm_hold_writer'],ca=ca)
        bad=supervisor('--claim-payload',dict(attempt,fixture_bad_mode=True),timeout=50)
        check('actual_broker_bad_file_mode_denies_and_rolls_back',(bad['ok'],bad['phase']),(False,'payload custody file'))
        with admin() as c:
            check('bad_file_no_queue_claim_or_marker',c.execute("SELECT (SELECT state FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)),(SELECT count(*) FROM gm_openai_claim_only_v1.opened)",(k.tenant,k.subject,k.job_id)).fetchone(),('PLANNED',0))
        result=supervisor('--claim-payload',attempt,timeout=50)
        check('actual_isolated_broker_canonical_claim_generation',result,dict(ok=True,canonical_generation=k.lease_generation,lease_until=authority.lease_until,raw_to_worker=False,provider_authorized=False))
        with admin() as c:
            check('actual_canonical_RUNNING_event_and_claim_marker',c.execute("""SELECT q.state,q.generation,q.lease_owner,floor(extract(epoch FROM q.lease_until))::bigint,e.state,o.claimed FROM snapshot_v1.queue_job q JOIN snapshot_v1.queue_event e ON (q.tenant_id,q.subject,q.request_key,q.revision,q.state)=(e.tenant_id,e.subject,e.request_key,e.revision,e.state) JOIN gm_openai_claim_only_v1.opened o ON (o.tenant,o.subject,o.job,o.generation)=(q.tenant_id,q.subject,q.request_key,q.generation) WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s)""",(k.tenant,k.subject,k.job_id)).fetchone(),('RUNNING',k.lease_generation,k.worker_actor,authority.lease_until,'RUNNING',True))
        check('canonical_claim_replay_denied',call('gm_hold_writer',osql,oargs),[])
        check('actual_claim_reviewer_revoked',call(cr,'SELECT gm_openai_claim_only_v1.decide(%s,%s,%s)',(scope_h,claim_sha,'revoke')),[(True,)])
    # Exact canonical role grant is deliberately still prohibited, despite hold or claim.
    a=authority
    row=(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,'GM',a.skill,a.version,a.skill_sha256,a.envelope_sha256,a.manifest_sha256,_digest(a.role_job),_digest(a),a.policy_version,a.scope_grant_id,a.scope_generation,a.reservation_id,a.reservation_generation,a.reserved_microusd,a.model,a.route,a.idempotency_key,a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at,a.max_input_tokens,a.max_output_tokens,False,True,True,True)
    assert len(row)==len(_COLUMNS)
    try:
        with db('production_grant_issuer') as c:
            pg.bind(c,k.tenant);c.execute('INSERT INTO snapshot_v1.role_attempt_grant('+','.join(_COLUMNS)+') VALUES('+','.join(['%s']*len(row))+')',row)
    except psycopg.errors.InsufficientPrivilege as ex:check('exact_held_GM_role_grant_still_denied',ex.diag.message_primary,'managed OpenAI GM attempt/transport separately disabled')
    else:raise AssertionError('GM grant unexpectedly allowed')
    check('actual_independent_final_approval_revoked',call(reviewer,'SELECT gm_openai_hold_review_v1.revoke()'),[(True,)])
    check('revoked_final_reviewer_stops_canonical_hold_replay',call('gm_hold_writer',sql,intent._args()),[('stopped',None)])
    if os.getenv('SMARTON_GM_OPENAI_PHASE_CURRENT_ONLY')=='yes':check('revocation_denies_held_phase_current',call('gm_hold_writer',phase_stmt,phase_args+('PLANNED',)),[(False,)])
    if claim_enabled:check('revoked_final_reviewer_denies_RUNNING_source_current',call('gm_hold_writer',phase_stmt,phase_args+('RUNNING',)),[(False,)])
    with admin() as c:
        check('held_but_no_execution_authority',c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(k.job_id,)*4).fetchone(),(0,0,0,0))
    print(json.dumps(dict(gm_openai_positive_hold_pg16=True,passed=len(checks),checks=checks,prior_materialization_checks=len(prior_checks),synthetic_hold_rows=1,canonical_claim_rows=1 if claim_enabled else 0,external_provider_calls=0,gm_dispatch_rows=0,role_grant_rows=0,execution_authorized=False,provider_authorized=False)),flush=True)


