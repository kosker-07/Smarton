"""Disposable actual canonical GM stale dispatch/managed send stop proof.
No real provider credential resolution or network transport is invoked.
"""
import json,os,sys
from hashlib import sha256
from pathlib import Path
from psycopg.types.json import Jsonb
import psycopg
import w07_service_harness as pg
import customer_run_case as customer
from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST,AuditEvent,AttemptBinding
from internal.skills.deepseek_strategy_transport import DeepSeekDispatchPermit

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_GM_DENY_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')

def run(admin,factory,gm_claim,gm_repo,gm_key,gm_authority,gm_request,gm_payload,gm_config,vref,ds_generation,seal,accepted,manifest,content,expected_ev,expires):
    safety();checks=[]
    def ck(name,actual,wanted=True):
        assert actual==wanted,(name,actual,wanted)
        checks.append(name)
    t,s,j=gm_key.tenant,gm_key.subject,gm_key.job_id
    assert gm_authority.role=='GM' and gm_authority.provider=='deepseek' and j==customer._run['key']
    mig=Path(__file__).resolve().parents[2]/'internal/db'
    with admin() as c:
        customer._logins(c,('customer_strategy_manifest_gate',))
        c.execute((mig/'customer_strategy_manifest_v1.proposal.sql').read_text(),prepare=False);c.commit()
        # Actual prior accepted fictional descriptors and the sealed GM metadata.
        env={role:dict(provider='deepseek',model='deepseek-flash',config_sha=gm_config,credential_ref=vref,
                      credential_generation=ds_generation,source_version_sha=next((row[3] for kind,row in accepted.items() if kind.startswith(role+'_')),seal),
                      purpose='strategy-draft:'+role,cap_micro=10000)
             for role in ('A01','A02','A13','A14','GM')}
    with factory('customer_strategy_limit_admin')() as c:
        ck('actual_managed_GM_owner_manifest',c.execute("SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,to_timestamp(%s),50000,%s)",(s,j,expires,Jsonb(env))).fetchone(),(True,));c.commit()
    ck('actual_GM_canonical_lease',gm_claim.claim() is not None)
    ck('actual_GM_authority_current',gm_repo.current(gm_key)==gm_authority)
    coordinator=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
        model_routes={'gpt-primary':frozenset({'deepseek-flash'})},current=gm_repo.current,evidence=expected_ev,claim=gm_repo.claim,
        finish=gm_repo.finish,transport=lambda _:None,audit=gm_repo.audit,enable_gm_strategy_v2=True,provider='deepseek')
    _,req=coordinator._prepare(gm_key,gm_authority)
    ck('exact_GM_runtime_request',req.request_sha256,gm_request.request_sha256)
    ck('actual_GM_PRECLAIM',gm_repo.audit(AuditEvent('PRECLAIM','AUTHORIZED',req.request_sha256)))
    ck('actual_GM_single_attempt',gm_repo.claim(AttemptBinding(gm_authority,req.request_sha256)) is not None)
    ck('actual_GM_PRESEND_metadata',gm_repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)))
    def counts():
        with admin() as c:return c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_dispatch_binding WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(j,)*3).fetchone()
    ck('initial_no_dispatch',counts(),(0,0,0))
    # Witness the real old metadata seam, never resolve any key or send body.
    permit=gm_repo.consume_dispatch(req,gm_payload)
    ck('old_GM_canonical_consumed_metadata_only',isinstance(permit,DeepSeekDispatchPermit))
    ck('stale_GM_dispatch_without_presend',counts(),(1,1,0))
    with admin() as c:
        original=c.execute("SELECT tgname,pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid IN ('snapshot_v1.production_dispatch'::regclass,'snapshot_v1.deepseek_presend'::regclass) AND NOT tgisinternal ORDER BY oid").fetchall()
        c.execute((mig/'managed_gm_transport_deny_v1.proposal.sql').read_text(),prepare=False);c.commit()
        ck('new_GM_exact_catalog',c.execute('SELECT snapshot_v1.managed_gm_transport_catalog()').fetchone(),(True,))
        after=c.execute("SELECT tgname,pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid IN ('snapshot_v1.production_dispatch'::regclass,'snapshot_v1.deepseek_presend'::regclass) AND NOT tgisinternal AND tgname<>'zz_managed_gm_transport_deny' ORDER BY oid").fetchall()
        ck('all_prior_trigger_definitions_unchanged',after,original)
        ck('GM_private_identity_no_worker_execute',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.managed_gm_transport_identity(text,text,text)','EXECUTE'),NOT has_function_privilege('role_attempt_runtime','snapshot_v1.managed_gm_transport_deny()','EXECUTE')").fetchone(),(True,True))
    def dispatch(presend):
        with factory('role_attempt_runtime')() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,gm_key.worker_actor))
            try:
                c.execute("SELECT * FROM snapshot_v1.deepseek_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,j,gm_key.worker_actor,gm_key.lease_generation,req.request_sha256,gm_payload,presend)).fetchall()
                c.rollback();return 'not_denied'
            except psycopg.errors.InsufficientPrivilege as exc:
                reason=exc.diag.message_primary;c.rollback();return reason
    ck('stale_GM_actual_canonical_presend_denied',dispatch(True),'managed GM transport send remains disabled')
    ck('stale_GM_dispatch_unchanged_zero_presend',counts(),(1,1,0))
    with admin() as c:
        c.execute("SET session_replication_role=replica")
        c.execute("CREATE TEMP TABLE gm_managed_kept_mapping AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(t,s,j))
        c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(t,s,j));c.commit()
        ck('missing_GM_mapping_actual_canonical_presend_denied',dispatch(True),'managed GM transport send remains disabled')
        ck('missing_mapping_stale_no_presend',counts(),(1,1,0))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM gm_managed_kept_mapping");c.commit()
        # Strictly synthetic fixture cleanup, not a runtime recovery path.
        c.execute("DELETE FROM snapshot_v1.deepseek_dispatch_binding WHERE job_id=%s",(j,))
        c.execute("DELETE FROM snapshot_v1.production_dispatch WHERE job_id=%s",(j,));c.commit()
    ck('fixture_cleanup_no_dispatch_presend',counts(),(0,0,0))
    ck('fresh_GM_canonical_dispatch_denied',dispatch(False),'managed GM transport send remains disabled')
    ck('fresh_GM_denial_no_dispatch_presend',counts(),(0,0,0))
    print(json.dumps(dict(managed_gm_transport_deny_pg16=True,passed=len(checks),checks=checks,actual_GM_current=True,
       old_fixture_dispatch_metadata_rows=1,provider_calls=0,dispatch_rows=0,presend_rows=0,execution_authorized=False)),flush=True)

def install():
    safety()
    path=Path(__file__).with_name('full_chain_055_harness.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='b465de5205ab8863185b2f3931f31a837777cd4d38f08fea384c995f4e7949e9'
    mark="    from role_worker_supervisor_055 import start_worker\n"
    code="""    from managed_gm_transport_deny_fixture_hook import run as managed_GM_transport_deny
    managed_GM_transport_deny(admin,factory,gm_claim,gm_repo,gm_key,gm_authority,gm_request,gm_payload,gm_config,vref,ds_generation,seal,accepted,manifest,content,expected_ev,expires)
    return
"""
    text=raw.decode();assert text.count(mark)==1
    path.write_text(text.replace(mark,code+mark,1))

if __name__=='__main__':install()
