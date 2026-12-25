"""A14 bounded hold only; independently accepted A13 and sealed history. Disposable only."""
import copy,json,os
from hashlib import sha256
from pathlib import Path
from psycopg.types.json import Jsonb
import psycopg
from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST,AttemptBinding,AuditEvent
from internal.runtime.worker_authority import _reviewed
from internal.runtime.a14_atomic_hold import A14AtomicHold
from internal.runtime.a14_claim import A14Claim
from internal.runtime.worker import WorkerScope
from internal.skills.role_attempts import RoleAttemptRepository
from internal.budget.postgres import StorageError
import w07_service_harness as pg
import customer_run_case as customer
import role_provider_055 as rp

def run(factory,db,admin,t,s,key,job,plan,a,vals,config,vref,period,refs):
    tests=[]
    def check(name,actual,wanted):
        assert actual==wanted,(name,actual,wanted)
        tests.append(name)
    def h(v):return sha256(v.encode() if isinstance(v,str) else v).hexdigest()
    def call(role,stmt,args):
        with factory(role)() as c:
            r=c.execute(stmt,args).fetchone()[0];c.commit();return r
    assert rp.FRESH and customer.ON and pg.HOST=='127.0.0.1' and pg.ADMIN_USER=='smarton_ci'
    mig=Path(__file__).resolve().parents[2]/'internal/db'
    up=(mig/'customer_strategy_manifest_a14_hold_bridge.proposal.sql').read_text();down=(mig/'customer_strategy_manifest_a14_hold_bridge_down.proposal.sql').read_text()
    with admin() as c:
        customer._logins(c,('customer_strategy_manifest_gate','customer_strategy_manifest_a14_gate'))
        c.execute((mig/'customer_strategy_manifest_v1.proposal.sql').read_text(),prepare=False);c.commit()
        c.execute(up,prepare=False);c.commit()
        c.execute(down,prepare=False);c.commit()
        check('empty_rollback',c.execute("SELECT to_regprocedure('snapshot_v1.prepare_manifest_a14(text,text,text,text,jsonb,jsonb)') IS NULL").fetchone()[0],True)
        c.execute(up,prepare=False);c.commit()
        form2=os.getenv('MANIFEST_A14_FORM2_ONLY')=='yes'
        if form2:
            formup=(mig/'customer_strategy_manifest_a14_form2.proposal.sql').read_text()
            formdown=(mig/'customer_strategy_manifest_a14_form2_down.proposal.sql').read_text()
            c.execute(formup,prepare=False);c.commit()
            c.execute(formdown,prepare=False);c.commit()
            check('form2_empty_rollback',c.execute("SELECT to_regprocedure('snapshot_v1.manifest_a14_latest_ga4_fence()') IS NULL").fetchone()[0],True)
            c.execute(formup,prepare=False);c.commit()
        derive=os.getenv('MANIFEST_A14_DERIVE_ONLY')=='yes'
        if derive:
            assert form2
            deriveup=(mig/'customer_strategy_manifest_a14_derivation.proposal.sql').read_text()
            derivedown=(mig/'customer_strategy_manifest_a14_derivation_down.proposal.sql').read_text()
            c.execute(deriveup,prepare=False);c.commit()
            c.execute(derivedown,prepare=False);c.commit()
            check('derive_empty_rollback',c.execute("SELECT to_regprocedure('snapshot_v1.manifest_a14_derive_at_hold()') IS NULL").fetchone()[0],True)
            c.execute(deriveup,prepare=False);c.commit()
            check('derive_canonical_pins',c.execute("SELECT snapshot_v1.manifest_a14_derivation_pins()").fetchone()[0],True)
            check('derive_exact_catalog_seams',c.execute("SELECT snapshot_v1.manifest_a14_derivation_seams()").fetchone()[0],True)
    contract,content=_reviewed()
    _,request=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:None,evidence=plan.planned,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True,provider=rp.PROVIDER)._prepare(key,a)
    with db('production_provider_approver') as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.deepseek_execution_configuration VALUES(%s,%s,%s,%s,%s,clock_timestamp()+interval '1 hour',true)",(t,config,rp.TOKENIZER,rp.PRICE,rp.ds.RATE));c.commit()
    p={'grant':vals,'provider':{'request_sha256':request.request_sha256,'payload_sha256':h(rp._payload(request)),'evidence_sha256':[x.sha256 for x in request.evidence]}}
    root=customer._run['key'];j=key.job_id
    with admin() as c:
        generation=c.execute('SELECT generation FROM snapshot_v1.deepseek_vault WHERE tenant_id=%s',(t,)).fetchone()[0]
        source=c.execute("SELECT encode(sha256(convert_to(%s::jsonb::text,'UTF8')),'hex')",(Jsonb([[r.kind,r.id,r.digest,r.producer_id] for r in sorted(refs,key=lambda v:v.kind)]),)).fetchone()[0]
        check('actual_accepted_A13_predecessor',c.execute("SELECT state FROM snapshot_v1.queue_job WHERE request_key=%s",(customer._run['jobs']['A13'],)).fetchone()[0],'ACCEPTED')
    env={stage:dict(provider='deepseek',model='deepseek-flash',config_sha=config,credential_ref=vref,credential_generation=generation,source_version_sha=source if stage=='A14' else h('fixture-'+stage),purpose='strategy-draft:'+stage,cap_micro=10000) for stage in ('A01','A02','A13','A14','GM')}
    gate='customer_strategy_manifest_a14_gate';owner='customer_strategy_limit_admin'
    def phase(which,other=None,w=None,execution=None):
        return call(gate,'SELECT snapshot_v1.'+which+'_manifest_a14(%s,%s,%s,%s,%s,%s)',(t,s,root,other or j,Jsonb(w or env['A14']),Jsonb(execution or p)))
    def counts():
        with admin() as c:return c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.a14_hold_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.a14_hold_binding WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(j,)*6).fetchone()
    def money():
        with admin() as c:return c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.outbox WHERE request_key=%s)",(a.reservation_id,a.reservation_id)).fetchone()
    holder=A14AtomicHold(factory('a14_hold_writer'),expected_database=pg.DB)
    check('actual_sealed_A14_plan_ready',plan.ready(),True)
    check('default_off',phase('prepare'),False)
    check('missing_manifest_no_hold',(holder.reserve(plan,enabled=True).reason,money()),('stopped',(0,0)))
    check('owner_manifest',call(owner,"SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+interval '5 minutes',50000,%s)",(s,root,Jsonb(env))),True)
    check('missing_later_plan_cannot_prepare',phase('prepare'),False)
    # Deliberately planted fixture hold approval tests that the mapped manifest
    # itself closes ordinary manual hold; no such approval in successful path.
    with db('production_grant_issuer') as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.a14_hold_approval VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
          (t,s,j,key.worker_actor,1,a.scope_grant_id,a.scope_generation,vals['role_job_sha256'],vals['authority_sha256'],a.reservation_id,1,period,a.model,config,vref,a.grant_expires_at,a.reservation_expires_at,a.lease_until));c.commit()
    try:holder.reserve(plan,enabled=True)
    except StorageError:check('mapped_manifest_missing_later_plan_rolls_back',True,True)
    else:raise AssertionError('missing plan hold')
    check('missing_plan_no_financial_side_effect',money(),(0,0))
    with admin() as c:c.execute("DELETE FROM snapshot_v1.a14_hold_approval WHERE job_id=%s",(j,));c.commit()
    check('later_independent_owner_exact_plan',call(owner,'SELECT snapshot_v1.approve_manifest_a14_plan(%s,%s,%s,%s)',(s,root,j,Jsonb(p))),True)
    check('immutable_plan_no_replay',call(owner,'SELECT snapshot_v1.approve_manifest_a14_plan(%s,%s,%s,%s)',(s,root,j,Jsonb(p))),False)
    check('unbound_stage_no_prepare',phase('prepare'),False)
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_gate_binding VALUES('customer_strategy_manifest_gate',%s,%s,%s)",(t,s,root))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_a14_binding VALUES(%s,%s,%s,%s,%s)",(gate,t,s,root,j));c.commit()
    check('no_generic_cap_receipt_no_prepare',phase('prepare'),False)
    check('generic_admission_exact_cap',call('customer_strategy_manifest_gate',"SELECT snapshot_v1.admit_customer_strategy_manifest_stage(%s,%s,%s,%s,'A14',%s,%s)",(t,s,root,j,Jsonb(env['A14']),10000)),True)
    check('separate_gate_exact_job',phase('prepare',other=customer._run['jobs']['A13']),False)
    with admin() as c:
        check('gate_no_generic_source_or_grant_access',c.execute("SELECT NOT has_function_privilege('customer_strategy_manifest_gate','snapshot_v1.prepare_manifest_a14(text,text,text,text,jsonb,jsonb)','EXECUTE'),NOT has_function_privilege(%s,'snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint)','EXECUTE'),NOT has_function_privilege(%s,'snapshot_v1.a14_sources_current(text,text,text,text,bigint,text,bigint,text)','EXECUTE'),NOT has_table_privilege(%s,'snapshot_v1.a14_history_snapshot','SELECT'),NOT has_table_privilege(%s,'snapshot_v1.role_attempt_grant','INSERT')",(gate,gate,gate,gate)).fetchone(),(True,True,True,True,True))
    bad=copy.deepcopy(p);bad['grant']['reserved_microusd']=20000
    check('forged_plan',phase('prepare',execution=bad),False)
    check('forged_source',phase('prepare',w={**env['A14'],'source_version_sha':h('forged')}),False)
    check('forged_key_generation',phase('prepare',w={**env['A14'],'credential_generation':generation+1}),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.deepseek_execution_configuration SET active=false WHERE tenant_id=%s AND configuration_sha256=%s",(t,config));c.commit()
    check('configuration_revoked',phase('prepare'),False)
    with admin() as c:c.execute("UPDATE snapshot_v1.deepseek_execution_configuration SET active=true WHERE tenant_id=%s AND configuration_sha256=%s",(t,config));c.commit()
    check('all_negatives_no_A14_authority',counts(),(0,0,0,0,0,0))
    check('exact_hold_approval_prepared',phase('prepare'),True)
    check('prepare_replay',phase('prepare'),False)
    check('only_hold_approval',counts(),(1,0,0,0,0,0))
    def fixture_sql(stmt,args):
        # Privileged disposable corruption/restoration only, not production paths.
        with admin() as c:c.execute('SET session_replication_role=replica');c.execute(stmt,args);c.commit()
    def actual_hold():
        with factory('a14_hold_writer')() as c:
            c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='5s'")
            r=c.execute("SELECT * FROM snapshot_v1.reserve_a14_operating(%s,%s,%s,%s,%s,%s,%s,%s)",plan._args()).fetchone();c.commit();return r
    def hold_denied():
        try:r=actual_hold()
        except psycopg.errors.InsufficientPrivilege:return True
        return r==('stopped',None)
    with admin() as c:
        c.execute("UPDATE snapshot_v1.deepseek_vault SET generation=generation+1,key_ref=%s WHERE tenant_id=%s",('deepseek-ref-'+'b'*32,t));c.commit()
    check('actual_new_reference_rotation_before_hold_denied',hold_denied(),True)
    fixture_sql("UPDATE snapshot_v1.deepseek_vault SET generation=%s,key_ref=%s WHERE tenant_id=%s",(generation,vref,t))
    # Canonical vault trigger prohibits same-ref generation rotation; deliberate corruption tests exact fence.
    fixture_sql("UPDATE snapshot_v1.deepseek_vault SET generation=generation+1 WHERE tenant_id=%s",(t,))
    try:actual_hold()
    except psycopg.errors.InsufficientPrivilege as exc:check('same_reference_rotation_exact_hold_fence',exc.diag.message_primary,'manifest A14 hold credential generation changed')
    else:raise AssertionError('rotation accepted')
    fixture_sql("UPDATE snapshot_v1.deepseek_vault SET generation=%s WHERE tenant_id=%s",(generation,t))
    with admin() as c:
        queue_exp=c.execute("SELECT expires_at FROM snapshot_v1.queue_grant WHERE (tenant_id,subject)=(%s,%s)",(t,s)).fetchone()[0]
        config_exp=c.execute("SELECT expires_at FROM snapshot_v1.deepseek_execution_configuration WHERE (tenant_id,configuration_sha256)=(%s,%s)",(t,config)).fetchone()[0]
    fixture_sql("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()+interval '5 seconds' WHERE (tenant_id,subject)=(%s,%s)",(t,s))
    check('shortened_queue_grant_before_hold_denied',hold_denied(),True)
    fixture_sql("UPDATE snapshot_v1.queue_grant SET expires_at=%s WHERE (tenant_id,subject)=(%s,%s)",(queue_exp,t,s))
    fixture_sql("UPDATE snapshot_v1.deepseek_execution_configuration SET expires_at=clock_timestamp()+interval '5 seconds' WHERE (tenant_id,configuration_sha256)=(%s,%s)",(t,config))
    check('shortened_config_before_hold_denied',hold_denied(),True)
    fixture_sql("UPDATE snapshot_v1.deepseek_execution_configuration SET expires_at=%s WHERE (tenant_id,configuration_sha256)=(%s,%s)",(config_exp,t,config))
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute("CREATE TEMP TABLE kept_a14_mapping AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(t,s,j))
        c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(t,s,j));c.commit()
        check('missing_actual_stage_map_hold_denied',hold_denied(),True)
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM kept_a14_mapping");c.commit()
    if form2:
        with admin() as c:
            ga4=c.execute("SELECT l.source_receipt_sha256,f.credential_generation,f.credential_sha256,l.account,l.grant_generation,l.binding_generation FROM snapshot_v1.a13_ga4_lineage l JOIN snapshot_v1.ga4_live_request_form f ON (l.tenant_id,l.subject,l.source_receipt_sha256)=(f.tenant_id,f.subject,f.receipt_sha256) JOIN snapshot_v1.ga4_live_setup_proof p ON (f.tenant_id,f.subject,f.receipt_sha256)=(p.tenant_id,p.subject,p.receipt_sha256) WHERE (l.tenant_id,l.subject,l.job_id)=(%s,%s,%s) AND f.form=2",(t,s,customer._run['jobs']['A13'])).fetchone()
            check('accepted_A13_exact_form2_lineage',ga4 is not None,True)
            receipt2,cg,cred,account,gg,bg=ga4
        def form2_denied(expected):
            try:actual_hold()
            except psycopg.errors.InsufficientPrivilege as exc:return exc.diag.message_primary==expected
            return False
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            c.execute("CREATE TEMP TABLE kept_a14_form AS SELECT * FROM snapshot_v1.ga4_live_request_form WHERE receipt_sha256=%s",(receipt2,))
            c.execute("DELETE FROM snapshot_v1.ga4_live_request_form WHERE receipt_sha256=%s",(receipt2,));c.commit()
            check('missing_exact_GA4_request_form_denied',form2_denied('manifest A14 form2 request missing'),True)
            c.execute("INSERT INTO snapshot_v1.ga4_live_request_form SELECT * FROM kept_a14_form");c.commit()
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            c.execute("CREATE TEMP TABLE kept_a14_setup AS SELECT * FROM snapshot_v1.ga4_live_setup_proof WHERE receipt_sha256=%s",(receipt2,))
            c.execute("DELETE FROM snapshot_v1.ga4_live_setup_proof WHERE receipt_sha256=%s",(receipt2,));c.commit()
            check('missing_exact_GA4_setup_proof_hold_denied',form2_denied('manifest A14 form2 setup proof invalid'),True)
            c.execute("INSERT INTO snapshot_v1.ga4_live_setup_proof SELECT * FROM kept_a14_setup");c.commit()
        with admin() as c:
            setup_hash=c.execute("SELECT response_sha256 FROM snapshot_v1.ga4_live_setup_proof WHERE receipt_sha256=%s",(receipt2,)).fetchone()[0]
        fixture_sql("UPDATE snapshot_v1.ga4_live_setup_proof SET response_sha256=%s WHERE receipt_sha256=%s",(bytes.fromhex(h('tampered setup')),receipt2))
        check('changed_setup_response_exact_receipt_denied',form2_denied('manifest A14 form2 receipt proof mismatch'),True)
        fixture_sql("UPDATE snapshot_v1.ga4_live_setup_proof SET response_sha256=%s WHERE receipt_sha256=%s",(setup_hash,receipt2))
        with db('ga4_binding_approver') as c:
            pg.bind(c,t);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(s,))
            c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,%s,%s,%s,'222','333',%s,%s,true,clock_timestamp()+interval '1 hour')",(t,s,account,gg,bg,cg+1,bytes.fromhex(h('rotated latest GA4 fixture'))));c.commit()
        check('latest_GA4_credential_rotation_denied',form2_denied('manifest A14 form2 credential changed'),True)
        fixture_sql("DELETE FROM snapshot_v1.ga4_live_credential WHERE (tenant_id,subject,account,grant_generation,binding_generation,credential_generation)=(%s,%s,%s,%s,%s,%s)",(t,s,account,gg,bg,cg+1))
        with admin() as c:
            cred_exp=c.execute("SELECT expires_at FROM snapshot_v1.ga4_live_credential WHERE (tenant_id,subject,account,grant_generation,binding_generation,credential_generation)=(%s,%s,%s,%s,%s,%s)",(t,s,account,gg,bg,cg)).fetchone()[0]
            check('no_form2_metadata_privilege_on_stage_gate_or_holder',c.execute("SELECT NOT has_table_privilege(%s,'snapshot_v1.ga4_live_setup_proof','SELECT'),NOT has_table_privilege('a14_hold_writer','snapshot_v1.ga4_live_credential','SELECT'),NOT has_function_privilege('a14_hold_writer','snapshot_v1.manifest_a14_latest_ga4_fence()','EXECUTE')",(gate,)).fetchone(),(True,True,True))
        fixture_sql("UPDATE snapshot_v1.ga4_live_credential SET expires_at=clock_timestamp()+interval '5 seconds' WHERE (tenant_id,subject,account,grant_generation,binding_generation,credential_generation)=(%s,%s,%s,%s,%s,%s)",(t,s,account,gg,bg,cg))
        check('shortened_latest_GA4_credential_denied',form2_denied('manifest A14 form2 credential changed'),True)
        fixture_sql("UPDATE snapshot_v1.ga4_live_credential SET expires_at=%s WHERE (tenant_id,subject,account,grant_generation,binding_generation,credential_generation)=(%s,%s,%s,%s,%s,%s)",(cred_exp,t,s,account,gg,bg,cg))
    if derive:
        def pin_denies():
            try:actual_hold()
            except psycopg.errors.InsufficientPrivilege as exc:return exc.diag.message_primary=='manifest A14 derivation prerequisite changed'
            return False
        def mutate(stmt):
            with admin() as c:c.execute(stmt,prepare=False);c.commit()
        # Disposable-only catalog drift; every positive restore restores exact original body.
        for name in ('manifest_a14_hold_binding_fence','manifest_a14_latest_ga4_fence','manifest_a14_dispatch_stopped'):
            with admin() as c:original=c.execute("SELECT pg_get_functiondef(to_regprocedure(%s))",('snapshot_v1.'+name+'()',)).fetchone()[0]
            mutate("CREATE OR REPLACE FUNCTION snapshot_v1."+name+"() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ BEGIN RETURN NEW; END; $$")
            check('tampered_body_'+name+'_denies_atomic_hold',pin_denies(),True)
            mutate(original)
        # A missing form2 guard and a wrong trigger OID/timing cannot be substituted by name alone.
        with admin() as c:
            original=c.execute("SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid='snapshot_v1.a14_hold_binding'::regclass AND tgname='manifest_a14_latest_ga4_fence'").fetchone()[0]
        mutate("DROP TRIGGER manifest_a14_latest_ga4_fence ON snapshot_v1.a14_hold_binding")
        check('missing_form2_trigger_denies_atomic_hold',pin_denies(),True)
        mutate("CREATE TRIGGER manifest_a14_latest_ga4_fence BEFORE INSERT ON snapshot_v1.a14_hold_binding FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a14_hold_binding_fence()")
        check('wrong_trigger_oid_denies_atomic_hold',pin_denies(),True)
        mutate("DROP TRIGGER manifest_a14_latest_ga4_fence ON snapshot_v1.a14_hold_binding")
        mutate("CREATE TRIGGER manifest_a14_latest_ga4_fence AFTER INSERT ON snapshot_v1.a14_hold_binding FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a14_latest_ga4_fence()")
        check('wrong_trigger_timing_denies_atomic_hold',pin_denies(),True)
        mutate("DROP TRIGGER manifest_a14_latest_ga4_fence ON snapshot_v1.a14_hold_binding")
        mutate(original)
        mutate("ALTER TABLE snapshot_v1.production_dispatch DISABLE TRIGGER manifest_a14_dispatch_stopped")
        check('disabled_dispatch_guard_denies_atomic_hold',pin_denies(),True)
        mutate("ALTER TABLE snapshot_v1.production_dispatch ENABLE TRIGGER manifest_a14_dispatch_stopped")
        mutate("GRANT EXECUTE ON FUNCTION snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text) TO customer_strategy_manifest_a14_gate")
        check('unexpected_direct_helper_acl_denies_atomic_hold',pin_denies(),True)
        mutate("REVOKE EXECUTE ON FUNCTION snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text) FROM customer_strategy_manifest_a14_gate")
        with admin() as c:check('exact_catalog_restored',c.execute("SELECT snapshot_v1.manifest_a14_derivation_pins() AND snapshot_v1.manifest_a14_derivation_seams()").fetchone()[0],True)
        check('all_prerequisite_tamper_no_money',money(),(0,0))
        check('all_prerequisite_tamper_no_authority',counts(),(1,0,0,0,0,0))
    check('post_prepare_negatives_no_money',money(),(0,0))
    check('post_prepare_negatives_no_A14_authority',counts(),(1,0,0,0,0,0))
    check('owner_revocation_after_prepare',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(s,root)),True)
    try:holder.reserve(plan,enabled=True)
    except StorageError:check('revoked_hold_rolled_back',True,True)
    else:raise AssertionError('revoked A14 hold')
    check('no_binding_or_grant_after_revoke',counts(),(1,0,0,0,0,0))
    check('no_financial_side_effect_after_revoke',money(),(0,0))
    with admin() as c:
        # Disposable fixture-only rights restoration, not actual recovery.
        c.execute("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root));c.commit()
        receipt=c.execute("SELECT receipt_id FROM snapshot_v1.a14_history_approval WHERE (tenant_id,subject,job_id)=(%s,%s,%s) AND kind='campaign_receipts'",(t,s,j)).fetchone()[0]
    check('actual_history_revocation',call('a14_history_approver','SELECT snapshot_v1.a14_revoke_history(%s,%s,%s)',(t,s,receipt)),True)
    check('revoked_history_blocks_hold',holder.reserve(plan,enabled=True).reason,'stopped')
    check('revoked_history_no_financial_side_effect',money(),(0,0))
    with admin() as c:
        c.execute("DELETE FROM snapshot_v1.a14_history_revocation WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)",(t,s,receipt));c.commit()
        c.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE tenant_id=%s AND subject=%s AND source='ga4_firebase' AND account='acct-a13-fixture' AND generation=1",(t,s));c.commit()
    check('revoked_A13_lineage_blocks_hold',holder.reserve(plan,enabled=True).reason,'stopped')
    check('revoked_A13_lineage_no_financial_side_effect',money(),(0,0))
    with admin() as c:c.execute("UPDATE snapshot_v1.connector_grant SET active=true WHERE tenant_id=%s AND subject=%s AND source='ga4_firebase' AND account='acct-a13-fixture' AND generation=1",(t,s));c.commit()
    try:result=holder.reserve(plan,enabled=True)
    except StorageError:
        # Disposable diagnostic only after transaction rollback; no provider.
        assert money()==(0,0)
        with factory('a14_hold_writer')() as c:
            try:
                c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='5s'")
                why=c.execute("SELECT * FROM snapshot_v1.reserve_a14_operating(%s,%s,%s,%s,%s,%s,%s,%s)",plan._args()).fetchall()
                print("A14_FIXTURE_HOLD_DIAGNOSTIC",why,flush=True)
                c.rollback()
            except psycopg.Error as exc:
                print("A14_FIXTURE_HOLD_DIAGNOSTIC",exc.sqlstate,exc.diag.message_primary,flush=True);c.rollback()
        raise
    check('canonical_A14_hold',(result.reason,result.state),('reserved','HELD'))
    result=holder.reserve(plan,enabled=True);check('canonical_A14_hold_replay',(result.reason,result.state),('replay','HELD'))
    expected_held=(1,1,1,1,1,0) if derive else (1,1,0,0,0,0)
    check('actual_atomic_A14_derived_rows_no_dispatch' if derive else 'no_A14_attempt_provider_or_dispatch',counts(),expected_held)
    if derive:
        with admin() as c:
            check('derived_provider_scope_exact',c.execute("SELECT a.authority_sha256,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref,d.credential_generation,d.evidence_sha256 FROM snapshot_v1.role_attempt_grant a JOIN snapshot_v1.production_provider_approval p USING(tenant_id,subject,job_id,lease_generation) JOIN snapshot_v1.deepseek_approval d USING(tenant_id,subject,job_id,lease_generation) WHERE a.job_id=%s",(j,)).fetchone(),(vals['authority_sha256'],request.request_sha256,h(rp._payload(request)),config,vref,generation,p['provider']['evidence_sha256']))
            check('no_holder_direct_mint_or_stage_gate_derive',c.execute("SELECT NOT has_function_privilege('a14_hold_writer','snapshot_v1.manifest_a14_derive_at_hold()','EXECUTE'),NOT has_table_privilege('a14_hold_writer','snapshot_v1.role_attempt_grant','INSERT'),NOT has_table_privilege(%s,'snapshot_v1.production_provider_approval','INSERT'),NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','EXECUTE')",(gate,)).fetchone(),(True,True,True,True))
    check('one_A14_reservation_outbox',money(),(1,1))
    def financial_evidence():
        with admin() as c:return c.execute("SELECT (SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.reservation x WHERE request_key=%s),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.outbox x WHERE request_key=%s),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.budget x WHERE tenant_id=%s),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.a14_hold_binding x WHERE job_id=%s)",(a.reservation_id,a.reservation_id,t,j)).fetchone()
    check('owner_revocation_after_hold',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(s,root)),True)
    before=financial_evidence()
    # Canonical replay is a read-only HELD report, not authority to execute.
    replay=actual_hold()
    check('revoked_existing_hold_replay_non_authorizing',replay in (('replay','HELD'),('stopped',None)),True)
    check('revoked_replay_financial_evidence_unchanged',financial_evidence(),before)
    check('revoked_replay_authority_rows_unchanged_no_dispatch' if derive else 'revoked_replay_no_A14_attempt_provider_or_dispatch',counts(),expected_held)
    if derive:
        def claim_denied():
            with factory('role_attempt_runtime')() as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
                try:r=c.execute("SELECT snapshot_v1.claim_preapproved_a14(%s,%s,%s,%s,%s,%s,%s)",(t,s,j,key.worker_actor,a.scope_grant_id,vref,config)).fetchone()[0];c.commit();return r is None
                except psycopg.errors.InsufficientPrivilege:c.rollback();return True
        def queue_state():
            with admin() as c:return c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j)).fetchone()
        check('revoked_manifest_denies_actual_claim',claim_denied(),True)
        fixture_sql("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root))
        fixture_sql("UPDATE snapshot_v1.deepseek_vault SET generation=generation+1 WHERE tenant_id=%s",(t,))
        check('posthold_deepseek_generation_denies_claim',claim_denied(),True)
        fixture_sql("UPDATE snapshot_v1.deepseek_vault SET generation=%s WHERE tenant_id=%s",(generation,t))
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            c.execute("CREATE TEMP TABLE kept_a14_claim_mapping AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(t,s,j))
            c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(t,s,j));c.commit()
            check('missing_mapping_after_hold_denies_claim',claim_denied(),True)
            c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM kept_a14_claim_mapping");c.commit()
        check('posthold_history_revocation',call('a14_history_approver','SELECT snapshot_v1.a14_revoke_history(%s,%s,%s)',(t,s,receipt)),True)
        check('posthold_history_revocation_denies_claim',claim_denied(),True)
        fixture_sql("DELETE FROM snapshot_v1.a14_history_revocation WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)",(t,s,receipt))
        fixture_sql("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()+interval '5 seconds' WHERE (tenant_id,subject)=(%s,%s)",(t,s))
        check('posthold_shortened_expiry_denies_claim',claim_denied(),True)
        fixture_sql("UPDATE snapshot_v1.queue_grant SET expires_at=%s WHERE (tenant_id,subject)=(%s,%s)",(queue_exp,t,s))
        check('all_claim_negatives_planned',queue_state(),('PLANNED',0))
        check('claim_negatives_financial_unchanged',financial_evidence(),before)
        claim=A14Claim(factory('role_attempt_runtime'),scope=WorkerScope(t,s,key.worker_actor),job_key=j,scope_grant_id=a.scope_grant_id,credential_ref=vref,configuration_sha256=config,expected_database=pg.DB)
        try:claimed=claim.claim()
        except Exception:
            with factory('role_attempt_runtime')() as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
                try:
                    print("A14_CLAIM_DIAGNOSTIC",c.execute("SELECT snapshot_v1.claim_preapproved_a14(%s,%s,%s,%s,%s,%s,%s)",(t,s,j,key.worker_actor,a.scope_grant_id,vref,config)).fetchone(),flush=True);c.rollback()
                except psycopg.Error as exc:
                    print("A14_CLAIM_DIAGNOSTIC",exc.sqlstate,exc.diag.message_primary,exc.diag.context,flush=True);c.rollback()
            raise
        check('actual_canonical_claim',claimed is not None,True)
        repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True,provider_mode='deepseek')
        check('canonical_current',repo.current(key)==a,True)
        _,req=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=repo.current,evidence=plan.current,claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit,enable_role_artifact_v2=True,provider='deepseek')._prepare(key,a)
        check('exact_same_request',req.request_sha256,request.request_sha256)
        check('preclaim',repo.audit(AuditEvent('PRECLAIM','AUTHORIZED',req.request_sha256)),True)
        if os.getenv('MANIFEST_ATTEMPT_WORKER_RPC_ONLY')=='yes':
            from attempt_worker_rpc_process_case import run_pg_case
            with admin() as c:
                c.execute((mig/'attempt_worker_rpc_current_fence.proposal.sql').read_text(),prepare=False);c.commit()
                check('worker_rpc_private_runtime_still_not_granted',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','EXECUTE')").fetchone()[0],True)
            check('worker_rpc_guarded_current_exact_before_revocation',repo.current(key),a)
            run_pg_case(factory,admin,t,s,key,a,req,owner,root,call,fixture_sql,check)
            print(json.dumps(dict(manifest_a14_attempt_worker_rpc_pg16=True,passed=len(tests),checks=tests,actual_pg16=True,external_provider_calls=0,dispatch_rows=0,provider_presend_rows=0,execution_authorized=False,terminal='UNKNOWN_EXTERNAL',canonical_attempt_path=True,current_form2_lineage=form2)),flush=True)
            return
        check('durable_canonical_attempt',repo.claim(AttemptBinding(a,req.request_sha256)) is not None,True)
        check('manifest_revoked_before_PRESEND',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(s,root)),True)
        check('revoked_manifest_denies_PRESEND',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
        fixture_sql("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root))
        with db('ga4_binding_approver') as c:
            pg.bind(c,t);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(s,))
            c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,%s,%s,%s,'222','333',%s,%s,true,clock_timestamp()+interval '1 hour')",(t,s,account,gg,bg,cg+1,bytes.fromhex(h('rotated GA4 fixture before presend'))));c.commit()
        check('latest_GA4_rotation_denies_PRESEND',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
        fixture_sql("DELETE FROM snapshot_v1.ga4_live_credential WHERE (tenant_id,subject,account,grant_generation,binding_generation,credential_generation)=(%s,%s,%s,%s,%s,%s)",(t,s,account,gg,bg,cg+1))
        with admin() as c:check('denied_PRESEND_stays_claimed',c.execute("SELECT state FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone()[0],'CLAIMED')
        launch=os.getenv('MANIFEST_LAUNCH_OBSERVATION_ONLY')=='yes'
        if launch:
            reviewer_role='customer_strategy_launch_reviewer';reviewer_actor='fixture-independent-launch-reviewer'
            with admin() as c:
                names=('customer_strategy_manifest_a02_gate','customer_strategy_manifest_a13_owner','customer_strategy_manifest_a13_gate',reviewer_role)
                roles=tuple(n for n in names if c.execute("SELECT NOT EXISTS(SELECT FROM pg_roles WHERE rolname=%s)",(n,)).fetchone()[0])
                if roles:customer._logins(c,roles)
                for table,name in (('customer_strategy_manifest_a01_prepared','customer_strategy_manifest_a01_derivation'),('customer_strategy_manifest_a02_plan','customer_strategy_manifest_a02_derivation'),('customer_strategy_manifest_a13_plan','customer_strategy_manifest_a13_derivation')):
                    if c.execute("SELECT to_regclass(%s) IS NULL",('snapshot_v1.'+table,)).fetchone()[0]:
                        c.execute((mig/(name+'.proposal.sql')).read_text(),prepare=False);c.commit()
                for stage in ('a01','a02','a13'):
                    c.execute((mig/('customer_strategy_manifest_'+stage+'_runtime.proposal.sql')).read_text(),prepare=False);c.commit()
                c.execute((mig/'customer_strategy_manifest_transport_deny.proposal.sql').read_text(),prepare=False);c.commit()
                launchup=(mig/'customer_strategy_manifest_launch_observation.proposal.sql').read_text()
                launchdown=(mig/'customer_strategy_manifest_launch_observation_down.proposal.sql').read_text()
                c.execute(launchup,prepare=False);c.commit()
                c.execute(launchdown,prepare=False);c.commit()
                check('launch_empty_rollback',c.execute("SELECT to_regclass('snapshot_v1.manifest_launch_approval') IS NULL").fetchone()[0],True)
                c.execute(launchup,prepare=False);c.commit()
                check('launch_exact_current_runtime_and_shared_deny_prerequisites',c.execute("SELECT snapshot_v1.manifest_launch_prerequisites()").fetchone()[0],True)
                plan_sha=c.execute("SELECT execution_plan_sha FROM snapshot_v1.customer_strategy_manifest_a14_plan WHERE job_id=%s",(j,)).fetchone()[0]
            def approve_launch(plan_hash=plan_sha,request_hash=req.request_sha256,payload_hash=p['provider']['payload_sha256'],expires=a.lease_until):
                return call(reviewer_role,"SELECT snapshot_v1.approve_manifest_launch(%s,%s,%s,to_timestamp(%s))",(plan_hash,request_hash,payload_hash,expires))
            check('launch_unbound_reviewer_denied',approve_launch(),False)
            with db('snapshot_seed') as c:pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'customer_strategy_launch_approver',true)",(t,reviewer_actor));c.commit()
            with factory('snapshot_owner')() as c:
                c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
                c.execute("INSERT INTO snapshot_v1.manifest_launch_binding VALUES(%s,%s,%s,%s,%s,'A14')",(reviewer_role,t,s,j,reviewer_actor));c.commit()
            check('launch_forged_plan_denied',approve_launch(plan_hash=h('fake')),False)
            check('launch_forged_payload_denied',approve_launch(payload_hash=h('fake')),False)
            check('launch_beyond_lease_denied',approve_launch(expires=a.lease_until+1),False)
            with admin() as c:c.execute("ALTER TABLE snapshot_v1.deepseek_presend DISABLE TRIGGER zz_manifest_transport_deny");c.commit()
            check('launch_shared_deny_drift_blocks_approval',approve_launch(),False)
            with admin() as c:c.execute("ALTER TABLE snapshot_v1.deepseek_presend ENABLE TRIGGER zz_manifest_transport_deny");c.commit()
            check('launch_independent_exact_metadata_approval',approve_launch(),True)
            check('launch_reapproval_denied',approve_launch(),False)
            with admin() as c:
                check('launch_approval_only_no_observation',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_launch_approval),(SELECT count(*) FROM snapshot_v1.manifest_launch_observed),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)",(j,)).fetchone(),(1,0,0))
                check('launch_no_reviewer_direct_source_key_or_provider_access',c.execute("SELECT NOT has_table_privilege(%s,'snapshot_v1.deepseek_vault','SELECT'),NOT has_table_privilege(%s,'snapshot_v1.production_dispatch','INSERT'),NOT has_function_privilege(%s,'snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','EXECUTE'),NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_launch_observe_presend()','EXECUTE')",(reviewer_role,reviewer_role,reviewer_role)).fetchone(),(True,True,True,True))
            fixture_sql("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s",(t,reviewer_actor))
            check('launch_inactive_reviewer_denies_observation',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
            fixture_sql("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject=%s",(t,reviewer_actor))
            check('launch_reviewer_revokes',call(reviewer_role,'SELECT snapshot_v1.revoke_manifest_launch()',()),True)
            check('launch_revoked_denies_observation',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
            # Fixture-only restoration of synthetic authorization for the positive.
            fixture_sql("DELETE FROM snapshot_v1.manifest_launch_revoked WHERE job_id=%s",(j,))
        check('actual_canonical_PRESEND',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),True)
        if launch:
            repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)) # canonical replay may report historical status, no new observation
            with admin() as c:
                check('launch_replay_one_observation',c.execute("SELECT count(*) FROM snapshot_v1.manifest_launch_observed WHERE job_id=%s",(j,)).fetchone()[0],1)
                check('launch_actual_single_current_observation',c.execute("SELECT request_sha,payload_sha FROM snapshot_v1.manifest_launch_observed WHERE job_id=%s",(j,)).fetchone(),(req.request_sha256,p['provider']['payload_sha256']))
                check('launch_no_provider_dispatch_or_presend',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(j,j)).fetchone(),(0,0))
                try:c.execute(launchdown,prepare=False)
                except psycopg.errors.RaiseException as exc:check('launch_populated_rollback_refused',exc.diag.message_primary,'launch metadata evidence exists');c.rollback()
                else:raise AssertionError('launch metadata rollback')
            if os.getenv('MANIFEST_BROKER_CAPABILITY_ONLY')=='yes':
                import secrets
                brole='customer_strategy_transport_broker';bactor='fixture-independent-transport-broker';epoch=1
                with admin() as c:
                    customer._logins(c,(brole,))
                    bup=(mig/'customer_strategy_manifest_broker_capability.proposal.sql').read_text();bdown=(mig/'customer_strategy_manifest_broker_capability_down.proposal.sql').read_text()
                    c.execute(bup,prepare=False);c.commit();c.execute(bdown,prepare=False);c.commit()
                    check('broker_empty_rollback',c.execute("SELECT to_regclass('snapshot_v1.manifest_broker_request') IS NULL").fetchone()[0],True)
                    c.execute(bup,prepare=False);c.commit()
                    check('broker_exact_launch_prerequisites',c.execute("SELECT snapshot_v1.broker_metadata_prerequisites()").fetchone()[0],True)
                    check('broker_no_installed_consume_grant_or_raw_key',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)','EXECUTE'),NOT has_function_privilege(%s,'snapshot_v1.resolve_deepseek_key_cipher(text,text,text,text,bigint,text,text)','EXECUTE'),NOT has_function_privilege(%s,'snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','EXECUTE'),NOT has_table_privilege(%s,'snapshot_v1.deepseek_vault','SELECT')",(brole,brole,brole)).fetchone(),(True,True,True,True))
                secret=secrets.token_bytes(32);challenge_hash=sha256(secret).hexdigest()
                def request_broker(e=epoch,pl=plan_sha,rq=req.request_sha256,py=p['provider']['payload_sha256'],ch=challenge_hash,until=a.lease_until):
                    return call(brole,"SELECT snapshot_v1.request_broker_launch(%s,%s,%s,%s,%s,to_timestamp(%s))",(e,pl,rq,py,ch,until))
                check('broker_unbound_request_denied',request_broker(),False)
                with db('snapshot_seed') as c:
                    pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'customer_strategy_transport_broker',true)",(t,bactor));c.commit()
                with factory('snapshot_owner')() as c:
                    c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
                    c.execute("INSERT INTO snapshot_v1.manifest_broker_binding VALUES(%s,%s,%s,%s,'A14',%s,%s)",(brole,t,s,j,bactor,epoch));c.commit()
                if os.getenv('MANIFEST_BROKER_STARTUP_ONLY')=='yes':
                    from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
                    import subprocess,sys,time
                    with admin() as c:
                        for setting in ('log_parameter_max_length','log_parameter_max_length_on_error'):
                            c.execute('ALTER ROLE customer_strategy_transport_broker SET '+setting+'=0')
                        c.commit()
                        # Same canonical approval serialization as the broker
                        # request overlay. Metadata digest only; no source rows.
                        launch_sha=c.execute("SELECT encode(sha256(convert_to(to_jsonb(x)::text,'UTF8')),'hex') FROM snapshot_v1.manifest_launch_approval x WHERE job_id=%s",(j,)).fetchone()[0]
                    expires=min(int(time.time())+90,a.lease_until)
                    def attest(tenant=t,subject=s,job=j,ep=epoch,ld=launch_sha,plan=plan_sha,rq=req.request_sha256,py=p['provider']['payload_sha256'],end=expires):
                        return call(brole,"SELECT snapshot_v1.attest_broker_launch(%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))",(tenant,subject,job,ep,ld,plan,rq,py,end))
                    check('broker_startup_exact_approved_digest_metadata',attest(),True)
                    check('broker_startup_wrong_tenant',attest(tenant='incorrect'),False)
                    check('broker_startup_wrong_job',attest(job='incorrect'),False)
                    check('broker_startup_wrong_epoch',attest(ep=epoch+1),False)
                    check('broker_startup_wrong_launch_digest',attest(ld=h('incorrect')),False)
                    check('broker_startup_wrong_plan',attest(plan=h('incorrect')),False)
                    check('broker_startup_wrong_payload',attest(py=h('incorrect')),False)
                    check('broker_startup_expired',attest(end=int(time.time())-1),False)
                    with admin() as c:
                        check('broker_startup_no_new_metadata_request',c.execute("SELECT count(*) FROM snapshot_v1.manifest_broker_request").fetchone()[0],0)
                    fixture={'fixture':'disposable-pg16-broker-startup','host':pg.HOST,'port':int(pg.PORT),
                      'database':pg.DB,'password':pg.ROLES[brole],'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),
                      'tenant':t,'subject':s,'job':j,'worker_actor':key.worker_actor,'generation':key.lease_generation,
                      'launch_sha':launch_sha,'epoch':epoch,'request_sha':req.request_sha256,
                      'payload_sha':p['provider']['payload_sha256'],'shape_sha':exact_request_shape_sha256(req),
                      'plan_sha':plan_sha,'expires':expires}
                    # Actual repository and TLS catalog pin check separate
                    # from the supervised process, to isolate DB vs IPC failures.
                    from internal.runtime.provider_broker_startup import BrokerMetadataRepository,_EXPECTED_FUNCTIONS,_PINS,_PIN_SQL,ROLE
                    from internal.runtime.provider_broker_process_proposal import ProviderPeerBinding
                    from internal.runtime.role_process_preflight import verify_connection
                    connect_broker=lambda:psycopg.connect(host=pg.HOST,port=pg.PORT,dbname=pg.DB,user=brole,
                        password=pg.ROLES[brole],sslmode='verify-full',sslrootcert=os.environ['ROLE052_TEST_CA'])
                    test_binding=ProviderPeerBinding(42041,11,1,42042,12,1,t,s,key.worker_actor,j,key.lease_generation,
                       launch_sha,epoch,req.request_sha256,p['provider']['payload_sha256'],exact_request_shape_sha256(req),expires)
                    with connect_broker() as c:
                        verify_connection(c,ROLE,pg.DB,{ROLE:{'tablePrivilegeException':False,'functions':_EXPECTED_FUNCTIONS,'zeroParameterLogging':True}})
                        with c.transaction():
                            for sig,digest,definer,volatility,granted in _PINS:
                                assert c.execute(_PIN_SQL,(granted,sig)).fetchone()==(digest,definer,volatility,'snapshot_owner',True,granted,True),('broker pin mismatch',sig)
                    check('broker_startup_actual_TLS_repository',BrokerMetadataRepository(connect_broker,pg.DB,test_binding,plan_sha,lambda:True).attest_once(),True)
                    # stdin is disposable synthetic credential, no args or
                    # logged process output containing secrets. Entry point
                    # executes with same independently bound PID, UID and socket.
                    assert os.environ.get('GITHUB_ACTIONS')=='true'
                    result=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).with_name('broker_startup_process_case.py'))],
                      input=json.dumps(fixture),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
                    try: process_result=json.loads(result.stdout)
                    except json.JSONDecodeError:
                        import re
                        process_result={'safe_stderr_classes':re.findall(r'(?m)^([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)):',result.stderr)}
                    check('broker_startup_actual_cli_separate_OS_peer_TLS_HOLD', (result.returncode,process_result),(0,{'metadata_verified':True,'broker_exit':78,'private_dsn_denied':True,'no_ipc_payload':True}))
                    with admin() as c:check('broker_startup_actual_cli_no_broker_request_or_dispatch',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_request),(SELECT count(*) FROM snapshot_v1.manifest_broker_consumed),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)",(j,)).fetchone(),(0,0,0))
                check('broker_wrong_epoch_rejected',request_broker(e=2),False)
                check('broker_wrong_plan_rejected',request_broker(pl=h('other')),False)
                check('broker_wrong_payload_rejected',request_broker(py=h('other')),False)
                check('broker_beyond_launch_expiry_rejected',request_broker(until=a.lease_until+1),False)
                check('broker_independent_authenticated_exact_request',request_broker(),True)
                check('broker_request_replay_denied',request_broker(),False)
                if os.getenv('MANIFEST_BROKER_STARTUP_ONLY')=='yes':check('broker_startup_existing_request_denied',attest(),False)
                check('broker_unknown_before_consume_denied',call(brole,'SELECT snapshot_v1.broker_mark_unknown(%s,%s)',(epoch,challenge_hash)),False)
                # Test-only temporary callback allowance: the isolated fixture
                # represents the future broker-exclusive original runtime connection.
                # Product overlay does NOT grant this function to the worker.
                with admin() as c:
                    prior_config=dict(x.split('=',1) for x in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname='role_attempt_runtime'").fetchone()[0] or []))
                    c.execute("ALTER ROLE role_attempt_runtime SET log_parameter_max_length=0");c.execute("ALTER ROLE role_attempt_runtime SET log_parameter_max_length_on_error=0")
                    c.execute("GRANT EXECUTE ON FUNCTION snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea) TO role_attempt_runtime");c.commit()
                with factory('role_attempt_runtime')() as c:
                    check('broker_fixture_logging_parameters_disabled',c.execute("SELECT current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')").fetchone(),('0','0'))
                def consume(e=epoch,token=secret):
                    with factory('role_attempt_runtime')() as c:
                        assert c.execute("SELECT current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')").fetchone()==('0','0')
                        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
                        # bind capability as parameter; never print it.
                        r=c.execute("SELECT snapshot_v1.broker_consume_launch(%s,%s,%s,%s,%s,%s,%s)",(t,s,j,key.worker_actor,1,e,token)).fetchone()[0];c.commit();return r
                try:
                    check('broker_wrong_challenge_denied',consume(token=secrets.token_bytes(32)),False)
                    check('broker_wrong_epoch_consume_denied',consume(e=2),False)
                    with factory('snapshot_owner')() as c:
                        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
                        c.execute("INSERT INTO snapshot_v1.manifest_broker_disabled(tenant_id,subject,job_id,epoch) VALUES(%s,%s,%s,%s)",(t,s,j,epoch));c.commit()
                    check('broker_owner_disable_denies_consumption',consume(),False)
                    fixture_sql("DELETE FROM snapshot_v1.manifest_broker_disabled WHERE job_id=%s",(j,))
                    check('broker_launch_revoked_before_consume',call(reviewer_role,'SELECT snapshot_v1.revoke_manifest_launch()',()),True)
                    check('broker_revoked_launch_denies_consume',consume(),False)
                    fixture_sql("DELETE FROM snapshot_v1.manifest_launch_revoked WHERE job_id=%s",(j,))
                    fixture_sql("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s",(t,bactor))
                    check('broker_inactive_identity_denies_consume',consume(),False)
                    fixture_sql("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject=%s",(t,bactor))
                    fixture_sql("UPDATE snapshot_v1.deepseek_vault SET generation=generation+1 WHERE tenant_id=%s",(t,))
                    check('broker_rotated_credential_denies_consume',consume(),False)
                    fixture_sql("UPDATE snapshot_v1.deepseek_vault SET generation=%s WHERE tenant_id=%s",(generation,t))
                    check('broker_owner_manifest_revoke_after_observation',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(s,root)),True)
                    check('broker_owner_manifest_revoked_denies_consume',consume(),False)
                    fixture_sql("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root))
                    check('broker_source_history_revoke_after_observation',call('a14_history_approver','SELECT snapshot_v1.a14_revoke_history(%s,%s,%s)',(t,s,receipt)),True)
                    check('broker_revoked_history_denies_consume',consume(),False)
                    fixture_sql("DELETE FROM snapshot_v1.a14_history_revocation WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)",(t,s,receipt))
                    fixture_sql("UPDATE snapshot_v1.outbox SET state='UNKNOWN_EXTERNAL' WHERE (tenant_id,request_key)=(%s,%s)",(t,a.reservation_id))
                    check('broker_non_HELD_denies_consume',consume(),False)
                    fixture_sql("UPDATE snapshot_v1.outbox SET state='HELD' WHERE (tenant_id,request_key)=(%s,%s)",(t,a.reservation_id))
                    fixture_sql("UPDATE snapshot_v1.manifest_broker_request SET expires_at=clock_timestamp()-interval '1 second' WHERE job_id=%s",(j,))
                    check('broker_expired_request_denies_consume',consume(),False)
                    fixture_sql("UPDATE snapshot_v1.manifest_broker_request SET expires_at=to_timestamp(%s) WHERE job_id=%s",(a.lease_until,j))
                    with admin() as c:
                        c.execute('SET session_replication_role=replica')
                        c.execute("CREATE TEMP TABLE kept_broker_stage_map AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE job_key=%s",(j,))
                        c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE job_key=%s",(j,));c.commit()
                        check('broker_missing_actual_stage_map_denies_consume',consume(),False)
                        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM kept_broker_stage_map");c.commit()
                        c.execute("CREATE TEMP TABLE kept_broker_launch_binding AS SELECT * FROM snapshot_v1.manifest_launch_binding WHERE job_id=%s",(j,))
                        c.execute("DELETE FROM snapshot_v1.manifest_launch_binding WHERE job_id=%s",(j,));c.commit()
                        check('broker_missing_independent_reviewer_binding_denies_consume',consume(),False)
                        c.execute("INSERT INTO snapshot_v1.manifest_launch_binding SELECT * FROM kept_broker_launch_binding");c.commit()
                    with admin() as c:check('broker_negatives_no_consume',c.execute("SELECT count(*) FROM snapshot_v1.manifest_broker_consumed").fetchone()[0],0)
                    check('broker_actual_current_one_shot_metadata_consume',consume(),True)
                    check('broker_consume_replay_denied',consume(),False)
                finally:
                    from psycopg import sql
                    with admin() as c:
                        c.execute("REVOKE EXECUTE ON FUNCTION snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea) FROM role_attempt_runtime")
                        for setting in ('log_parameter_max_length','log_parameter_max_length_on_error'):
                            if setting in prior_config:c.execute(sql.SQL('ALTER ROLE role_attempt_runtime SET {} TO {}').format(sql.Identifier(setting),sql.Literal(prior_config[setting])))
                            else:c.execute(sql.SQL('ALTER ROLE role_attempt_runtime RESET {}').format(sql.Identifier(setting)))
                        c.commit()
                        check('broker_fixture_logging_role_config_restored',dict(x.split('=',1) for x in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname='role_attempt_runtime'").fetchone()[0] or [])),prior_config)
                check('broker_wrong_terminal_epoch_denied',call(brole,'SELECT snapshot_v1.broker_mark_unknown(%s,%s)',(epoch+1,challenge_hash)),False)
                check('broker_simulated_UNKNOWN_terminal_once',call(brole,'SELECT snapshot_v1.broker_mark_unknown(%s,%s)',(epoch,challenge_hash)),True)
                check('broker_UNKNOWN_replay_denied',call(brole,'SELECT snapshot_v1.broker_mark_unknown(%s,%s)',(epoch,challenge_hash)),False)
                check('broker_no_second_challenge_after_UNKNOWN',request_broker(ch=sha256(secrets.token_bytes(32)).hexdigest()),False)
                with admin() as c:
                    check('broker_durable_metadata_only_no_provider_rows',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_request),(SELECT count(*) FROM snapshot_v1.manifest_broker_consumed),(SELECT count(*) FROM snapshot_v1.manifest_broker_unknown),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(j,j)).fetchone(),(1,1,1,0,0))
                    check('broker_fixture_consume_grant_removed',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)','EXECUTE')").fetchone()[0],True)
                    try:c.execute(bdown,prepare=False)
                    except psycopg.errors.RaiseException as exc:check('broker_populated_rollback_refused',exc.diag.message_primary,'broker metadata evidence exists');c.rollback()
                    else:raise AssertionError('broker metadata rollback')
            check('launch_final_revoke',call(reviewer_role,'SELECT snapshot_v1.revoke_manifest_launch()',()),True)
            check('launch_revocation_replay_denied',call(reviewer_role,'SELECT snapshot_v1.revoke_manifest_launch()',()),False)

        with factory('role_attempt_runtime')() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            try:c.execute("SELECT * FROM snapshot_v1.deepseek_dispatch(%s,%s,%s,%s,%s,%s,%s,false)",(t,s,j,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'])).fetchall()
            except psycopg.errors.InsufficientPrivilege as exc:check('actual_dispatch_stopped',exc.diag.message_primary,'manifest A14 send remains disabled');c.rollback()
            else:raise AssertionError('actual A14 dispatch not fenced')
        check('final_no_dispatch',counts(),expected_held)
    with admin() as c:
        check('exact_A14_current_held_amount_month',c.execute("SELECT r.amount,r.period_start,o.state FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o USING(tenant_id,request_key) WHERE r.request_key=%s",(a.reservation_id,)).fetchone(),(1,period,'HELD'))
        before=counts()
        if derive:
            try:c.execute(derivedown,prepare=False)
            except psycopg.errors.RaiseException as exc:check('derived_populated_rollback_refused',exc.diag.message_primary,'manifest A14 derivation evidence exists');c.rollback()
            else:raise AssertionError('derive rollback accepted')
        if form2:
            try:c.execute(formdown,prepare=False)
            except psycopg.errors.RaiseException as exc:check('form2_populated_rollback_refused',exc.diag.message_primary,'manifest A14 form2 plan evidence exists');c.rollback()
            else:raise AssertionError('form2 rollback accepted')
        try:c.execute(down,prepare=False)
        except psycopg.errors.RaiseException as exc:check('populated_rollback_refused',exc.diag.message_primary,'manifest A14 authority evidence exists');c.rollback()
        else:raise AssertionError('rollback accepted')
        check('populated_evidence_preserved',counts(),before)
    if os.getenv('SMARTON_BROKER_POPULATED_RESTORE_ONLY')=='yes':
        from broker_populated_restore_case import run as restore_broker
        restore_broker(factory,admin,t,s,j,epoch)
    print(json.dumps(dict(manifest_a14_hold_pg16=True,passed=len(tests),checks=tests,canonical_hold_rows=1,canonical_attempt_grant_rows=int(derive),canonical_provider_approval_rows=int(derive),external_provider_calls=0,dispatch_rows=0,execution_authorized=False,independent_later_plan=True,current_form2_lineage=form2,canonical_attempt_path=derive)),flush=True)
