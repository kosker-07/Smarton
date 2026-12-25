"""Fresh A02 same-XID canonical dispatch/admission proof, no A02 provider bytes.
The earlier A01 test result remains accepted. A02 never reuses the terminal
metadata-only broker fixture; this continuation starts before its UNKNOWN.
"""
import time
from hashlib import sha256
from pathlib import Path
import psycopg
from openai_managed_a02_stage_broker_case import safety
def run(factory,admin,t,s,j,ep,key,a,req,p,root,launch,request,check):
    safety()
    paths=('customer_strategy_manifest_openai_a02_stage_wire_draft.proposal.sql','customer_strategy_manifest_openai_a02_stage_wire_private_grants.proposal.sql','customer_strategy_manifest_openai_a02_dispatch_route.proposal.sql')
    with admin() as c:
        c.execute("REVOKE EXECUTE ON FUNCTION snapshot_v1.consume_stage_a02_broker(text,text,text,text,bigint,bigint,bytea) FROM role_attempt_runtime");c.commit()
        for path in paths:
            c.execute((Path(__file__).resolve().parents[2]/'internal/db'/path).read_text(),prepare=False);c.commit()
        check('stage_wire_fresh_composed_guards',c.execute("SELECT snapshot_v1.stage_a02_wire_prereqs(),snapshot_v1.stage_broker_prereqs(),snapshot_v1.manifest_transport_catalog(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.managed_a01_response_prereqs()").fetchone(),(True,)*5)
        prior=c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.manifest_broker_response_reviewed x").fetchone()[0]
        check('stage_wire_fresh_no_direct_consume_grant',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.consume_stage_a02_broker(text,text,text,text,bigint,bigint,bytea)','EXECUTE')").fetchone(),(True,))
    challenge=b'Q'*32;digest=sha256(challenge).hexdigest();expires=min(int(time.time())+25,a.lease_until-1)
    assert expires>time.time()+8
    check('stage_wire_fresh_actual_request',request(challenge=digest,expires=expires),True)
    canonical='role_attempt_runtime'
    args=(t,s,j,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'],a.model)
    cap=(t,s,j,key.worker_actor,1,ep,challenge,req.request_sha256,p['provider']['payload_sha256'],a.model)
    def bind(c):
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
    def call(c,n,v=cap):
        return c.execute("SELECT snapshot_v1."+n+"("+','.join(['%s']*len(v))+")",v).fetchone()
    def scoped(c):
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.stage_broker_job',%s,true),set_config('smarton.stage_broker_epoch',%s,true)",(t,s,j,str(ep)))
    def counts(c):
        return c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_stage_broker_consumed WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_dispatch_scope WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.manifest_stage_a02_wire_admission WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)",(j,)*4).fetchone()
    with admin() as c:
        held_before=c.execute("SELECT r.amount,b.held,b.settled,(SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key) FROM snapshot_v1.reservation r JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key=%s",(t,a.reservation_id)).fetchone()
        assert held_before is not None and held_before[0]>0
    try:
        with factory(canonical)() as c:
            bind(c);call(c,'stage_a02_arm_dispatch');raise AssertionError('no-enable arm did not fail closed')
    except psycopg.errors.InsufficientPrivilege:pass
    with admin() as c:check('stage_wire_fresh_no_enable_rollback',counts(c),(0,0,0,0))
    with factory('snapshot_owner')() as c:
        scoped(c)
        c.execute("INSERT INTO snapshot_v1.manifest_stage_a02_send_enable(tenant_id,subject,job_id,epoch,launch_sha,expires_at) VALUES(%s,%s,%s,%s,%s,to_timestamp(%s))",(t,s,j,ep,launch,expires));c.commit()
    with factory(canonical)() as c:
        bind(c)
        dispatch="SELECT * FROM snapshot_v1.consume_production_dispatch("+','.join(['%s']*8)+")"
        reverify="SELECT * FROM snapshot_v1.reverify_production_dispatch("+','.join(['%s']*8)+")"
        check('stage_wire_fresh_direct_before_arm',c.execute(dispatch,args).fetchall(),[])
        wrong=cap[:6]+(b'X'*32,)+cap[7:]
        check('stage_wire_fresh_wrong_challenge',call(c,'stage_a02_arm_dispatch',wrong),(False,))
        check('stage_wire_fresh_same_XID_arm',call(c,'stage_a02_arm_dispatch'),(True,))
        check('stage_wire_fresh_arm_replay_denied',call(c,'stage_a02_arm_dispatch'),(False,))
        permit=c.execute(dispatch,args).fetchall()
        check('stage_wire_fresh_actual_canonical_dispatch',len(permit),1)
        check('stage_wire_fresh_exact_permit_reverify',c.execute(reverify,args).fetchall(),permit)
        check('stage_wire_fresh_wrong_payload_denied',c.execute(reverify,args[:6]+('0'*64,args[7])).fetchall(),[])
        key_args=args[:5]+permit[0][:2]
        check('stage_wire_fresh_exact_cipher_in_scope',c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher("+','.join(['%s']*7)+")",key_args).fetchone(),(1,))
        check('stage_wire_fresh_no_duplicate_dispatch',c.execute(dispatch,args).fetchall(),[])
        check('stage_wire_fresh_no_premature_wire',call(c,'stage_a02_committed_wire_current'),(False,))
        check('stage_wire_fresh_admitted_MAY_HAVE_SENT',call(c,'stage_a02_admit_wire'),(True,))
        check('stage_wire_fresh_admission_replay_denied',call(c,'stage_a02_admit_wire'),(False,))
        check('stage_wire_fresh_no_same_XID_wire',call(c,'stage_a02_committed_wire_current'),(False,));c.commit()
    with admin() as c:
        check('stage_wire_fresh_one_scope_one_dispatch_one_admission',counts(c),(1,1,1,1))
        check('stage_wire_fresh_durable_XID_exact',c.execute("SELECT x.transaction_id=z.transaction_id,z.state,z.request_sha,z.payload_sha FROM snapshot_v1.manifest_stage_a02_dispatch_scope x JOIN snapshot_v1.manifest_stage_a02_wire_admission z USING(tenant_id,subject,job_id,epoch) WHERE z.job_id=%s",(j,)).fetchone(),(True,'MAY_HAVE_SENT',req.request_sha256,p['provider']['payload_sha256']))
    with factory(canonical)() as c:
        bind(c)
        check('stage_wire_fresh_postcommit_exact_wire_current',call(c,'stage_a02_committed_wire_current'),(True,))
        check('stage_wire_fresh_postcommit_reverify_denied',c.execute(reverify,args).fetchall(),[])
        check('stage_wire_fresh_postcommit_cipher_denied',c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher("+','.join(['%s']*7)+")",key_args).fetchone(),(0,))
        check('stage_wire_fresh_postcommit_arm_denied',call(c,'stage_a02_arm_dispatch'),(False,));c.commit()
    with factory('snapshot_owner')() as c:
        scoped(c);c.execute("DELETE FROM snapshot_v1.manifest_stage_a02_send_enable WHERE job_id=%s",(j,));c.commit()
    with factory(canonical)() as c:
        bind(c)
        check('stage_wire_fresh_revoked_before_bytes_denied',call(c,'stage_a02_committed_wire_current'),(False,))
        check('stage_wire_fresh_unknown_wrong_challenge_denied',call(c,'stage_a02_finish_wire_unknown',wrong),(False,))
        check('stage_wire_fresh_canonical_unknown',call(c,'stage_a02_finish_wire_unknown'),(True,));c.commit()
    with factory('customer_strategy_stage_transport_broker')() as c:
        check('stage_wire_fresh_durable_metadata_unknown',c.execute("SELECT snapshot_v1.mark_stage_a02_broker_unknown(%s,%s,%s,%s,%s)",(t,s,j,ep,digest)).fetchone(),(True,));c.commit()
    with admin() as c:
        check('stage_wire_fresh_no_A02_receipt_or_output',c.execute("SELECT a.state,o.state,a.output_sha256,(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s) FROM snapshot_v1.role_attempt a JOIN snapshot_v1.role_attempt_grant g USING(tenant_id,subject,job_id,lease_generation) JOIN snapshot_v1.outbox o ON (g.tenant_id,g.reservation_id)=(o.tenant_id,o.request_key) WHERE a.job_id=%s",(j,j)).fetchone(),('UNKNOWN_EXTERNAL','UNKNOWN_EXTERNAL',None,0))
        check('stage_wire_fresh_reservation_money_unchanged',c.execute("SELECT r.amount,b.held,b.settled,(SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key) FROM snapshot_v1.reservation r JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key=%s",(t,a.reservation_id)).fetchone(),held_before)
        check('stage_wire_fresh_old_A01_receipt_immutable',c.execute("SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.manifest_broker_response_reviewed x").fetchone()[0],prior)
        check('stage_wire_fresh_one_admission_no_resend',counts(c),(1,1,1,1))
def install():
    safety()
    path=Path(__file__).with_name('openai_managed_a02_stage_broker_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='c6090bdec6de13d4669f75ef85eca747a10ba1701ca0b3fe6c27d819f9f6aaa0'
    marker="        process(True,'consumed')"
    extra="        from openai_managed_a02_fresh_wire_admission_case import run as continue_wire\n        continue_wire(factory,admin,t,s,j,ep,key,a,req,p,root,launch,request,check)\n        return\n"
    data=raw.decode();assert data.count(marker)==1;path.write_text(data.replace(marker,extra+marker,1))
    from openai_managed_a02_stage_broker_case import install as prior
    prior()
if __name__=='__main__':install()
