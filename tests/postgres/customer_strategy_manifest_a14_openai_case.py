"""Disposable OpenAI A14 coinstalled canonical hold/claim; historical synthetic accepted A13, sealed form2 and no A14 sends."""
import copy,json,os,time,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from dataclasses import asdict
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.skills.role_execution import _json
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
    assert rp.PROVIDER=='openai' and customer.ON and pg.HOST=='127.0.0.1' and pg.ADMIN_USER=='smarton_ci'
    mig=Path(__file__).resolve().parents[2]/'internal/db'
    form2=derive=True
    with admin() as c:
        customer._logins(c,('customer_strategy_manifest_gate','customer_strategy_manifest_a14_gate','customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner','customer_strategy_openai_metadata_reader','customer_strategy_manifest_a02_gate'))
        for name in ('customer_strategy_manifest_v1.proposal.sql','customer_strategy_manifest_openai_metadata_v1.proposal.sql','customer_strategy_manifest_a13_openai_derivation.proposal.sql','customer_strategy_manifest_a13_openai_runtime.proposal.sql','customer_strategy_manifest_a01_openai_derivation.proposal.sql','customer_strategy_manifest_a01_openai_runtime.proposal.sql','customer_strategy_manifest_a02_openai_derivation.proposal.sql','customer_strategy_manifest_a02_openai_runtime.proposal.sql','customer_strategy_manifest_a14_openai_hold_bridge.proposal.sql','customer_strategy_manifest_a14_form2.proposal.sql','customer_strategy_manifest_a14_openai_derivation.proposal.sql'):
            c.execute((mig/name).read_text(),prepare=False);c.commit()
        check('coinstalled_four_profiles_initial',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams(),snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams()").fetchone(),(True,)*8)
    cfg=OpenAIReviewedConfiguration(t,'openai',rp.MODEL,rp.TOKENIZER,rp.PRICE,2000,1000,1000000,1000000,int(time.time())+3600)
    config=cfg.commitment()
    cfg_body=_json({'domain':'smarton-managed-openai-config-v1-review','configuration':asdict(cfg)}).decode('ascii')
    contract,content=_reviewed()
    _,request=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:None,evidence=plan.planned,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True,provider=rp.PROVIDER)._prepare(key,a)
    p={'grant':vals,'provider':{'request_sha256':request.request_sha256,'payload_sha256':h(rp._payload(request)),'evidence_sha256':[x.sha256 for x in request.evidence]}}
    root=customer._run['key'];j=key.job_id
    with admin() as c:
        generation=c.execute('SELECT generation FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s',(t,)).fetchone()[0]
        source=c.execute("SELECT encode(sha256(convert_to(%s::jsonb::text,'UTF8')),'hex')",(Jsonb([[r.kind,r.id,r.digest,r.producer_id] for r in sorted(refs,key=lambda v:v.kind)]),)).fetchone()[0]
        check('actual_accepted_A13_predecessor',c.execute("SELECT state FROM snapshot_v1.queue_job WHERE request_key=%s",(customer._run['jobs']['A13'],)).fetchone()[0],'ACCEPTED')
    env={stage:dict(provider='openai',model=rp.MODEL,config_sha=config,credential_ref=vref,credential_generation=generation,source_version_sha=source if stage=='A14' else h('fixture-'+stage),purpose='strategy-draft:'+stage,cap_micro=10000) for stage in ('A01','A02','A13','A14','GM')}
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
    reviewer='fixture-a14-openai-reviewer'
    with db('snapshot_seed') as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(t,reviewer));c.commit()
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(t,s,root))
        c.execute("INSERT INTO snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,%s)",(t,config,cfg_body,reviewer))
        c.execute("INSERT INTO snapshot_v1.managed_openai_a14_review_binding VALUES(%s,%s,%s,%s,'A14',%s,%s,%s,1000,1000,10000)",(t,s,root,j,reviewer,config,source));c.commit()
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
    def revoke_config():
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true)",(t,))
            c.execute("INSERT INTO snapshot_v1.managed_openai_review_config_revoked(tenant_id,configuration_sha) VALUES(%s,%s)",(t,config));c.commit()
    revoke_config()
    check('configuration_revoked',phase('prepare'),False)
    with admin() as c:c.execute("DELETE FROM snapshot_v1.managed_openai_review_config_revoked WHERE configuration_sha=%s",(config,));c.commit()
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
    fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1,key_ref=%s WHERE tenant_id=%s",(vref[:-1]+('b' if vref[-1]!='b' else 'c'),t))
    check('actual_new_reference_rotation_before_hold_denied',hold_denied(),True)
    fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=%s,key_ref=%s WHERE tenant_id=%s",(generation,vref,t))
    # Canonical vault trigger prohibits same-ref generation rotation; deliberate corruption tests exact fence.
    fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s",(t,))
    try:actual_hold()
    except psycopg.errors.InsufficientPrivilege as exc:check('same_reference_rotation_exact_hold_fence',exc.diag.message_primary,'manifest A14 hold credential generation changed')
    else:raise AssertionError('rotation accepted')
    fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s",(generation,t))
    with admin() as c:
        queue_exp=c.execute("SELECT expires_at FROM snapshot_v1.queue_grant WHERE (tenant_id,subject)=(%s,%s)",(t,s)).fetchone()[0]
    fixture_sql("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()+interval '5 seconds' WHERE (tenant_id,subject)=(%s,%s)",(t,s))
    check('shortened_queue_grant_before_hold_denied',hold_denied(),True)
    fixture_sql("UPDATE snapshot_v1.queue_grant SET expires_at=%s WHERE (tenant_id,subject)=(%s,%s)",(queue_exp,t,s))
    revoke_config()
    check('revoked_config_before_hold_denied',hold_denied(),True)
    fixture_sql("DELETE FROM snapshot_v1.managed_openai_review_config_revoked WHERE configuration_sha=%s",(config,))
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
    expected_held=(1,1,1,1,0,0) if derive else (1,1,0,0,0,0)
    check('actual_atomic_A14_derived_rows_no_dispatch' if derive else 'no_A14_attempt_provider_or_dispatch',counts(),expected_held)
    if derive:
        with admin() as c:
            check('derived_provider_scope_exact',c.execute("SELECT a.authority_sha256,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref,p.provider,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million FROM snapshot_v1.role_attempt_grant a JOIN snapshot_v1.production_provider_approval p USING(tenant_id,subject,job_id,lease_generation) WHERE a.job_id=%s",(j,)).fetchone(),(vals['authority_sha256'],request.request_sha256,h(rp._payload(request)),config,vref,'openai',1000000,1000000))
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
        fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s",(t,))
        check('posthold_OpenAI_generation_denies_claim',claim_denied(),True)
        fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s",(generation,t))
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
        repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True,provider_mode='openai')
        check('canonical_current',repo.current(key)==a,True)
        _,req=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=repo.current,evidence=plan.current,claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit,enable_role_artifact_v2=True,provider='openai')._prepare(key,a)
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
        check('actual_presend_metadata',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),True)
        with factory('role_attempt_runtime')() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            check('no_direct_key_before_dispatch',c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,1,%s,%s)",(t,s,j,key.worker_actor,vref,config)).fetchone()[0],0)
            try:c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,1,%s,%s,%s)",(t,s,j,key.worker_actor,req.request_sha256,p['provider']['payload_sha256'],rp.MODEL)).fetchall()
            except psycopg.errors.InsufficientPrivilege:check('A14_provider_dispatch_denied',True,True);c.rollback()
            else:raise AssertionError('A14 provider dispatch unexpectedly allowed')
        with admin() as c:
            check('coinstalled_four_profiles_final',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams(),snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams()").fetchone(),(True,)*8)
            check('no_A14_dispatch_or_presend',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(j,j)).fetchone(),(0,0))
    print(json.dumps(dict(manifest_a14_openai_pg16=True,passed=len(tests),checks=tests,actual_pg16=True,external_provider_calls=0,dispatch_rows=0,execution_authorized=False,current_form2_lineage=True)),flush=True)

def main():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_OPENAI_A14_DISPOSABLE_ONLY')=='yes'
    assert os.getenv('GM_CASE')=='first' and os.getenv('MANIFEST_A14_HOLD_ONLY')=='yes' and os.getenv('MANIFEST_A14_FORM2_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    path=Path(__file__).with_name('full_chain_055_a14.py')
    raw=path.read_bytes()
    assert sha256(raw).hexdigest()=='76859de719587fa6fd0679d0bc14e18931343f3891ada164948f54d4f5c7e55d'
    old="        assert rp.FRESH and run.ON and pg.HOST=='127.0.0.1' and pg.ADMIN_USER=='smarton_ci'"
    new="        assert rp.PROVIDER=='openai' and run.ON and pg.HOST=='127.0.0.1' and pg.ADMIN_USER=='smarton_ci'"
    assert raw.decode().count(old)==1
    # Only the fixture's form2 provider guard changes; original source unchanged.
    path.write_text(raw.decode().replace(old,new))
    try:
        import customer_strategy_manifest_a14_hold_case as hook
        hook.run=run
        import full_chain_055_harness as harness
        harness.main()
    finally:
        path.write_bytes(raw)
    raise AssertionError('must exit before A14 production worker')
if __name__=='__main__':main()
