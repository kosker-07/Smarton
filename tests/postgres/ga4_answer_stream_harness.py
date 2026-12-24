"""Actual disposable PG: upgrade to GA4 request form 2 and back. Fixture answers only, no provider call."""
from dataclasses import replace
from datetime import datetime,timezone,timedelta
from hashlib import sha256
from pathlib import Path
import json,sys,time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.contracts.service import Context,Submission
from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,GA4StrategyReader,GA4ReportClient,ScopedToken,SCOPE,_request,_stream_request
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.postgres import PostgresReadBroker
from internal.db.migration_authority import migrate
from internal.queue.postgres import PostgresQueue

def main():
    pg.ROLES.update({r:"fixture_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
       "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review","budget_runtime",
       "budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime","artifact_writer","artifact_evidence_writer",
       "artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor","role_attempt_runtime",
       "role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed",
       "budget_read_revoker","ga4_observation_writer","ga4_binding_approver","ga4_strategy_reader")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name+': '+repr(a)[:200])
        checks.append(name)
    def run(name):
        with db("snapshot_owner") as c:c.execute((pg.ROOT/("internal/db/"+name+".proposal.sql")).read_text(),prepare=False)
    def refused(name,call,state):
        try:call()
        except Exception as e:expect(name,e.sqlstate,state)
        else:raise AssertionError(name)
    def admin(q):
        with pg.admin_connect(pg.DB) as c:return c.execute(q).fetchall()
    def catalog():return admin("""SELECT p.proname||pg_get_function_identity_arguments(p.oid),md5(p.prosrc),p.proacl::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1'
       UNION ALL SELECT c.relname,c.relkind::text,c.relacl::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' ORDER BY 1,2""")
    with db("snapshot_owner") as conn:migrate(conn,expected_database=pg.DB)
    pg.seed()
    def bind(c,t="Lale"):
        pg.bind(c,t);c.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
    def grant(t,generation=1,ttl=3600):
        with db("connector_seed") as conn:
            bind(conn,t)
            conn.execute("""INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at)
               VALUES(%s,'Okur','ga4_firebase','acct','property:read:sessions',%s,floor(extract(epoch FROM clock_timestamp()))+%s)""",(t,generation,ttl))
    def binding(g,bg=1,ttl=3600):
        b=Binding(MarketingBinding("Lale",GOOGLE,"acct","111","com.fixture.app",None,"222","333","Android","1:111:android:af1200","UTC","EUR",bg,g),"Okur","fixture")
        with db("ga4_binding_approver") as conn:
            bind(conn)
            conn.execute("""INSERT INTO snapshot_v1.ga4_live_binding
             (tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at)
             VALUES('Lale','Okur','acct',%s,%s,'222','333','Android','UTC',%s,clock_timestamp()+%s*interval '1 second')""",(g,bg,b.inventory.fingerprint,ttl))
        return b
    grant("Lale");b=binding(1);ctx=Context("Lale","Okur",True,True)
    broker=PostgresReadBroker(factory("connector_reader"),factory("connector_audit"),expected_database=pg.DB)
    writer=PostgresObservationWriter(factory("ga4_observation_writer"),expected_database=pg.DB)
    g=broker._grant(ctx,"Lale","Okur",GOOGLE,"acct")
    def old(marker):
        now=int(time.time());d=(datetime.fromtimestamp(now,timezone.utc).date()-timedelta(days=1)).isoformat()
        return Observation(b.inventory.fingerprint,1,sha256(_request(b,d)).digest(),sha256(marker.encode()).digest(),d,now,7)
    asked=[]
    def report(change=lambda o:o,sessions="7"):
        """The real client; the fixture answers exactly what the request asked for."""
        def wire(path,body,token):
            q=json.loads(body);asked.append((path,body));stream=q["dimensionFilter"]["andGroup"]["expressions"][0]["filter"]["stringFilter"]["value"]
            return json.dumps(change({"kind":"analyticsData#runReport","dimensionHeaders":q["dimensions"],"metricHeaders":[{"name":"sessions","type":"TYPE_INTEGER"}],
               "rows":[{"dimensionValues":[{"value":stream}],"metricValues":[{"value":sessions}]}],"rowCount":1,"metadata":{"timeZone":"UTC","currencyCode":"EUR"}})).encode()
        return GA4ReportClient(lambda ref:ScopedToken("x"*24,SCOPE,int(time.time())+600,ref),enabled=True,transport=wire).read(b,g)
    first=writer(ctx,b,g,old("before"));expect("old_form_receipt_before_upgrade",type(first),bytes)
    expect("new_form_refused_before_upgrade",writer(ctx,b,g,report()),False)
    rows="SELECT to_jsonb(o)::text FROM snapshot_v1.ga4_live_observation o ORDER BY recorded_at";kept=admin(rows);before=catalog()
    run("ga4_answer_stream_v1");expect("old_receipt_unchanged",admin(rows),kept)
    run("ga4_answer_stream_v1_down");expect("way_back_restores_every_function_and_right",catalog(),before)
    run("ga4_answer_stream_v1")
    refused("second_upgrade_refused",lambda:run("ga4_answer_stream_v1"),"42P07")
    expect("old_form_closed_after_upgrade",writer(ctx,b,g,old("after")),False)
    obs=report();path,body=asked[-1]
    expect("exact_property_path",path,"/v1beta/properties/222:runReport");expect("exact_request_form",body,_stream_request(b,obs.day));expect("request_names_stream",json.loads(body)["dimensions"],[{"name":"streamId"}])
    for name,change in (("other_stream",lambda o:{**o,"rows":[{**o["rows"][0],"dimensionValues":[{"value":"444"}]}]}),("no_stream",lambda o:{**o,"rows":[{"metricValues":[{"value":"7"}]}]}),
        ("old_answer_shape",lambda o:{k:v for k,v in o.items() if k!="dimensionHeaders"}),("absent_row_is_not_zero",lambda o:{**o,"rows":[],"rowCount":0})):
        try:report(change)
        except ValueError:expect("client_refuses_"+name,True,True)
        else:raise AssertionError(name)
    expect("form_1_digest_refused",writer(ctx,b,g,replace(obs,request_sha256=sha256(_request(b,obs.day)).digest())),False)
    expect("other_credential_refused",writer(ctx,b,g,replace(obs,credential_sha256=b"x"*32)),False)
    expect("other_binding_refused",writer(ctx,replace(b,inventory=replace(b.inventory,stream_id="999")),g,obs),False)
    expect("other_tenant_refused",writer(Context("Çam","Okur",True,True),b,g,obs),False)
    receipt=writer(ctx,b,g,obs);expect("new_form_receipt",type(receipt),bytes)
    expect("same_answer_not_stored_twice",writer(ctx,b,g,obs),False)
    want=["ga4-stream-2","Lale","Okur","acct",1,1,b.inventory.fingerprint.hex(),"222","333","Android",obs.request_sha256.hex(),obs.response_sha256.hex(),obs.day,obs.as_of,7,sha256(b"fixture").hexdigest(),"OK"]
    expect("receipt_binds_every_field",sha256(json.dumps(want,ensure_ascii=False).encode()).digest(),receipt)
    expect("form_and_credential_recorded",admin("SELECT form,receipt_sha256,credential_sha256 FROM snapshot_v1.ga4_live_request_form"),[(2,receipt,sha256(b"fixture").digest())])
    with db("snapshot_seed") as conn:
        pg.bind(conn,"Lale");conn.execute("INSERT INTO snapshot_v1.membership VALUES('Lale','A13-worker','artifact_producer_A13',true)")
        conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES('Lale','Okur',true,statement_timestamp()+interval '1 hour')")
    queue=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"));expect("a13_job",queue.submit(ctx,"strategy"),Submission.COMMITTED)
    lease=queue.claim("Lale","Okur","strategy","A13-worker",seconds=60);reader=GA4StrategyReader(factory("ga4_strategy_reader"),expected_database=pg.DB)
    read=lambda r,tenant="Lale":reader.read(tenant=tenant,subject="Okur",job_id="strategy",worker="A13-worker",generation=lease.generation,account="acct",receipt_sha=r.hex())
    expect("a13_reads_new_receipt",(read(receipt) or {}).get("sessions"),7);expect("a13_old_receipt_still_readable",(read(first) or {}).get("receiptSha"),first.hex());expect("a13_other_tenant",read(receipt,"Çam"),None)
    for role in ("ga4_observation_writer","ga4_strategy_reader","connector_reader"):
        for word,q in (("read","SELECT * FROM snapshot_v1.ga4_live_request_form"),("delete","DELETE FROM snapshot_v1.ga4_live_request_form")):
            def call():
                with db(role) as c:c.execute(q)
            refused(role+"_cannot_"+word,call,"42501")
    refused("way_back_refused_with_new_receipts",lambda:run("ga4_answer_stream_v1_down"),"P0001")
    expect("nothing_lost_after_refusal",(admin("SELECT count(*) FROM snapshot_v1.ga4_live_request_form"),admin(rows)[:1]),([(1,)],kept))
    with db("connector_revoker") as c:bind(c);c.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE account='acct' AND generation=1")
    expect("revoked_grant_stops_new_form",writer(ctx,b,g,report(sessions="8")),False);expect("revoked_grant_stops_reading",read(receipt),None)
    print(json.dumps({"passed":len(checks),"failed":0,"checks":checks,"actual_pg16":True,"external_calls":0}))
if __name__=="__main__":main()
