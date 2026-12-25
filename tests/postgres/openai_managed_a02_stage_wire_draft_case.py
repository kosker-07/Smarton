"""Review-only stage-wire catalog compile on actual PG16. No A02 dispatch or wire."""
import os
from hashlib import sha256
from pathlib import Path
from openai_managed_a02_stage_broker_case import safety

def run(factory,admin,t,s,j,ep,key,a,req,p,check):
    safety()
    with admin() as c:
        old=c.execute("SELECT snapshot_v1.stage_broker_catalog_fingerprint(),snapshot_v1.broker_wire_catalog_fingerprint()").fetchone()
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a02_stage_wire_draft.proposal.sql').read_text(),prepare=False);c.commit()
        check('stage_wire_draft_exact_prereqs',c.execute("SELECT snapshot_v1.stage_a02_wire_prereqs(),snapshot_v1.stage_broker_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.managed_a01_response_prereqs()").fetchone(),(True,)*4)
        print("STAGE_A02_WIRE_FINGERPRINT="+c.execute("SELECT snapshot_v1.stage_a02_wire_catalog_fingerprint()").fetchone()[0],flush=True)
        check('stage_wire_draft_prior_catalog_unchanged',c.execute("SELECT snapshot_v1.stage_broker_catalog_fingerprint(),snapshot_v1.broker_wire_catalog_fingerprint()").fetchone(),old)
        functions=('stage_a02_arm_dispatch','stage_a02_admit_wire','stage_a02_committed_wire_current','stage_a02_finish_wire_unknown')
        check('stage_wire_draft_private_no_grants',c.execute("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND p.proname=ANY(%s) AND (has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE') OR has_function_privilege('customer_strategy_stage_transport_broker',p.oid,'EXECUTE'))",(list(functions),)).fetchone(),(0,))
        check('stage_wire_draft_all_tables_empty',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_stage_a02_send_enable),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_dispatch_scope),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_wire_admission),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)",(j,)).fetchone(),(0,0,0,0))
        c.execute("ALTER POLICY stage_a02_wire_read ON snapshot_v1.manifest_stage_a02_wire_admission USING(false)");c.commit()
        check('stage_wire_draft_policy_drift_denied',c.execute("SELECT snapshot_v1.stage_a02_wire_prereqs()").fetchone(),(False,))
        c.execute("ALTER POLICY stage_a02_wire_read ON snapshot_v1.manifest_stage_a02_wire_admission USING(session_user IN ('snapshot_owner','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.stage_broker_job',true) AND epoch::text=current_setting('smarton.stage_broker_epoch',true))");c.commit()
        check('stage_wire_draft_policy_restored',c.execute("SELECT snapshot_v1.stage_a02_wire_prereqs()").fetchone(),(True,))
        c.execute("GRANT SELECT ON snapshot_v1.manifest_stage_a02_wire_admission TO customer_strategy_stage_transport_broker");c.commit()
        check('stage_wire_draft_stage_login_grant_drift_denied',c.execute("SELECT snapshot_v1.stage_a02_wire_prereqs()").fetchone(),(False,))
        c.execute("REVOKE SELECT ON snapshot_v1.manifest_stage_a02_wire_admission FROM customer_strategy_stage_transport_broker");c.commit()
        check('stage_wire_draft_stage_login_grant_restored',c.execute("SELECT snapshot_v1.stage_a02_wire_prereqs()").fetchone(),(True,))
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
        args=(t,s,j,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'],a.model)
        check('stage_wire_draft_no_direct_dispatch',c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchall(),[])
        check('stage_wire_draft_no_direct_reverify',c.execute("SELECT * FROM snapshot_v1.reverify_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",args).fetchall(),[])

def install():
    safety()
    path=Path(__file__).with_name('openai_managed_a02_stage_broker_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='c6090bdec6de13d4669f75ef85eca747a10ba1701ca0b3fe6c27d819f9f6aaa0'
    marker='\ndef install():'
    extra='\n    from openai_managed_a02_stage_wire_draft_case import run as continue_wire\n    continue_wire(factory,admin,t,s,j,ep,key,a,req,p,check)\n'
    text=raw.decode();assert text.count(marker)==1;path.write_text(text.replace(marker,extra+marker,1))
    from openai_managed_a02_stage_broker_case import install as prior
    prior()

if __name__=='__main__':install()
