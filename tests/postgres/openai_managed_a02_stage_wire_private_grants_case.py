"""Review-only private stage wire grants, no canonical dispatch or network."""
from hashlib import sha256
from pathlib import Path
from openai_managed_a02_stage_broker_case import safety
from psycopg import sql

def run(factory,admin,t,s,j,ep,key,a,req,p,check):
    safety()
    with admin() as c:
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a02_stage_wire_private_grants.proposal.sql').read_text(),prepare=False);c.commit()
        check('stage_wire_private_grant_profile',c.execute("SELECT snapshot_v1.stage_a02_wire_prereqs(),snapshot_v1.stage_broker_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone(),(True,)*3)
        check('stage_wire_four_private_callbacks_only',c.execute("SELECT count(*) FILTER(WHERE has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE')),count(*) FILTER(WHERE has_function_privilege('customer_strategy_stage_transport_broker',p.oid,'EXECUTE')) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND p.proname IN ('stage_a02_arm_dispatch','stage_a02_admit_wire','stage_a02_committed_wire_current','stage_a02_finish_wire_unknown','stage_a02_wire_authority','stage_a02_dispatch_scope_current','stage_a02_wire_prereqs')").fetchone(),(4,0))
        settings=('log_parameter_max_length','log_parameter_max_length_on_error');before=dict(x.split('=',1) for x in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname='role_attempt_runtime'").fetchone()[0] or []))
        for val in settings:c.execute(sql.SQL("ALTER ROLE role_attempt_runtime SET {}=0").format(sql.Identifier(val)))
        c.commit()
    try:
        with factory('role_attempt_runtime')() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            args=(t,s,j,key.worker_actor,1,ep,b'g'*32,req.request_sha256,p['provider']['payload_sha256'],a.model)
            for name in ('stage_a02_arm_dispatch','stage_a02_admit_wire','stage_a02_committed_wire_current','stage_a02_finish_wire_unknown'):
                check('stage_wire_disabled_'+name,c.execute('SELECT snapshot_v1.'+name+'('+','.join(['%s']*10)+')',args).fetchone(),(False,))
        with admin() as c:
            check('stage_wire_no_grant_burn_or_dispatch',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_stage_a02_dispatch_scope),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_wire_admission),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)",(j,)).fetchone(),(0,0,0))
    finally:
        with admin() as c:
            for val in settings:
                if val in before:c.execute(sql.SQL('ALTER ROLE role_attempt_runtime SET {} TO {}').format(sql.Identifier(val),sql.Literal(before[val])))
                else:c.execute(sql.SQL('ALTER ROLE role_attempt_runtime RESET {}').format(sql.Identifier(val)))
            c.commit()

def install():
    safety()
    path=Path(__file__).with_name('openai_managed_a02_stage_wire_draft_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='199adb90f50e0f27e40eb93a15042ead73b9592954f02bca67bb3180b56b1a2a'
    marker='\ndef install():'
    extra='\n    from openai_managed_a02_stage_wire_private_grants_case import run as continue_grant\n    continue_grant(factory,admin,t,s,j,ep,key,a,req,p,check)\n'
    text=raw.decode();assert text.count(marker)==1;path.write_text(text.replace(marker,extra+marker,1))
    from openai_managed_a02_stage_wire_draft_case import install as prior
    prior()

if __name__=='__main__':install()
