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
        b=Binding(MarketingBinding("Lale",GOOGLE,"acct","111","com.fixture.app",None,"222","333","Android","1:111:android:af1200","UTC","EUR",bg,g),"Okur","fixture",1)
        with db("ga4_binding_approver") as conn:
            bind(conn)
            conn.execute("""INSERT INTO snapshot_v1.ga4_live_binding
             (tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at)
             VALUES('Lale','Okur','acct',%s,%s,'222','333','Android','UTC',%s,clock_timestamp()+%s*interval '1 second')""",(g,bg,b.inventory.fingerprint,ttl))
        return b
    def approve(cg,ref="fixture",active=True,ttl=3600,stream="333",bg=1):
        with db("ga4_binding_approver") as c:
            bind(c);c.execute("""INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at)
              VALUES('Lale','Okur','acct',1,%s,'222',%s,%s,%s,%s,clock_timestamp()+%s*interval '1 second')""",(bg,stream,cg,sha256(ref.encode()).digest(),active,ttl))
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
    run("ga4_answer_stream_v1");approve(1);refused("way_back_refused_with_approval",lambda:run("ga4_answer_stream_v1_down"),"P0001")
    with pg.admin_connect(pg.DB) as c:c.execute("DELETE FROM snapshot_v1.ga4_live_credential") # disposable administrator, only to go on
    refused("second_upgrade_refused",lambda:run("ga4_answer_stream_v1"),"42P07")
    expect("old_form_closed_after_upgrade",writer(ctx,b,g,old("after")),False)
    expect("not_approved_no_source",writer.authorize(ctx,b,g),False);expect("not_approved_no_receipt",writer(ctx,b,g,report()),False)
    approve(1);expect("approved_source",writer.authorize(ctx,b,g),True)
    obs=report();path,body=asked[-1]
    def direct(o,cred,cg):
        """The writer login itself, past every check of the connector."""
        i=b.inventory
        with db("ga4_observation_writer") as c:
            bind(c);return c.execute("SELECT snapshot_v1.ga4_append_stream(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::date,%s,%s,%s,%s)",("Lale","Okur","acct",1,1,i.fingerprint,"222","333","Android",o.request_sha256,o.response_sha256,o.day,o.as_of,o.sessions,cred,cg)).fetchone()[0]
    good=sha256(b"fixture").digest()
    expect("direct_wrong_hash",direct(obs,sha256(b"other").digest(),1),None);expect("direct_short_hash",direct(obs,b"x",1),None);expect("direct_no_hash",direct(obs,None,1),None)
    expect("direct_future_generation",direct(obs,good,2),None);expect("direct_no_generation",direct(obs,good,None),None)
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
    want=["ga4-stream-2","Lale","Okur","acct",1,1,b.inventory.fingerprint.hex(),"222","333","Android",obs.request_sha256.hex(),obs.response_sha256.hex(),obs.day,obs.as_of,7,sha256(b"fixture").hexdigest(),1,"OK"]
    expect("receipt_binds_every_field",sha256(json.dumps(want,ensure_ascii=False).encode()).digest(),receipt)
    expect("form_and_credential_recorded",admin("SELECT form,receipt_sha256,credential_sha256,credential_generation FROM snapshot_v1.ga4_live_request_form"),[(2,receipt,sha256(b"fixture").digest(),1)])
    with db("snapshot_seed") as conn:
        pg.bind(conn,"Lale");conn.execute("INSERT INTO snapshot_v1.membership VALUES('Lale','A13-worker','artifact_producer_A13',true)")
        conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES('Lale','Okur',true,statement_timestamp()+interval '1 hour')")
    queue=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"));expect("a13_job",queue.submit(ctx,"strategy"),Submission.COMMITTED)
    lease=queue.claim("Lale","Okur","strategy","A13-worker",seconds=60);reader=GA4StrategyReader(factory("ga4_strategy_reader"),expected_database=pg.DB)
    read=lambda r,tenant="Lale":reader.read(tenant=tenant,subject="Okur",job_id="strategy",worker="A13-worker",generation=lease.generation,account="acct",receipt_sha=r.hex())
    expect("a13_reads_new_receipt",(read(receipt) or {}).get("sessions"),7);expect("a13_old_receipt_still_readable",(read(first) or {}).get("receiptSha"),first.hex());expect("a13_other_tenant",read(receipt,"Çam"),None)
    # Every later approval replaces the older one; nothing is changed in place.
    approve(2,ref="rotated");expect("stale_generation_direct",direct(report(),good,1),None);expect("old_reference_in_new_generation",direct(report(),good,2),None)
    expect("stale_generation_no_source",writer.authorize(ctx,b,g),False);expect("stale_generation_no_receipt",writer(ctx,b,g,report()),False)
    b=replace(b,credential_ref="rotated",credential_generation=2);expect("rotated_reference_works",(writer.authorize(ctx,b,g),type(writer(ctx,b,g,report(sessions="9")))),(True,bytes))
    approve(3,ref="rotated",active=False);b=replace(b,credential_generation=3);expect("taken_back",(writer.authorize(ctx,b,g),writer(ctx,b,g,report(sessions="10"))),(False,False))
    approve(4,ref="rotated",stream="999");b=replace(b,credential_generation=4);expect("approval_for_other_stream",(writer.authorize(ctx,b,g),writer(ctx,b,g,report(sessions="11"))),(False,False))
    approve(5,ref="rotated",ttl=-1);b=replace(b,credential_generation=5);expect("approval_over",(writer.authorize(ctx,b,g),writer(ctx,b,g,report(sessions="12"))),(False,False))
    expect("three_receipts_and_no_other",admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation"),[(3,)])
    for word,q in (("change","UPDATE snapshot_v1.ga4_live_credential SET active=true"),("delete","DELETE FROM snapshot_v1.ga4_live_credential")):
        def edit():
            with db("ga4_binding_approver") as c:bind(c);c.execute(q)
        refused("approval_cannot_"+word,edit,"42501")
    for role in ("ga4_observation_writer","ga4_strategy_reader","connector_reader"):
        def look():
            with db(role) as c:c.execute("SELECT * FROM snapshot_v1.ga4_live_credential")
        refused(role+"_cannot_read_approvals",look,"42501")
        for word,q in (("read","SELECT * FROM snapshot_v1.ga4_live_request_form"),("delete","DELETE FROM snapshot_v1.ga4_live_request_form")):
            def call():
                with db(role) as c:c.execute(q)
            refused(role+"_cannot_"+word,call,"42501")
    refused("way_back_refused_with_new_receipts",lambda:run("ga4_answer_stream_v1_down"),"P0001")
    expect("nothing_lost_after_refusal",(admin("SELECT count(*) FROM snapshot_v1.ga4_live_request_form"),admin(rows)[:1]),([(2,)],kept))
    approve(6);b=replace(b,credential_ref="fixture",credential_generation=6);expect("approved_again",writer.authorize(ctx,b,g),True)
    # Setup proof: from here a receipt needs Google's own confirmation of the stream.
    import internal.connectors.ga4_admin_stream as admin_api, internal.connectors.ga4_live as live
    from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier
    from internal.connectors.read_broker import Decision
    token=lambda ref:ScopedToken("x"*24,SCOPE,int(time.time())+600,ref);stream_answer={"name":"properties/222/dataStreams/333","type":"ANDROID_APP_DATA_STREAM","androidAppStreamData":{"firebaseAppId":"1:111:android:af1200","packageName":"com.fixture.app"}}
    after=[None];gets=[];posts=[]
    def get(path,value,*,before_send):
        if before_send() is not True:raise ValueError()
        gets.append(path)
        if after[0]:after[0]()
        return json.dumps(stream_answer).encode()
    def post(path,body,value,*,before_send):
        if before_send() is not True:raise ValueError()
        posts.append(path);q=json.loads(body)
        return json.dumps({"kind":"analyticsData#runReport","dimensionHeaders":q["dimensions"],"metricHeaders":[{"name":"sessions","type":"TYPE_INTEGER"}],"rows":[{"dimensionValues":[{"value":"333"}],"metricValues":[{"value":"21"}]}],"rowCount":1,"metadata":{"timeZone":"UTC","currencyCode":"EUR"}}).encode()
    admin_api._fixed_get=get;live._https=post # only the two fixed HTTPS calls are replaced; every class is the real one
    verifier=GA4AdminStreamVerifier(token,writer.authorize,enabled=True)
    whole=lambda:live.GA4LiveBroker(broker,lambda *_:b,GA4ReportClient(token,enabled=True),writer,source_authorizer=writer.authorize,setup_verifier=verifier).handle(ctx,{"action":"read_authorized_aggregate","source":GOOGLE,"account":"acct","metric":"sessions"})
    count=lambda:admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation")[0][0]
    n=count();expect("proof_refused_before_its_upgrade",(whole().decision,count()),(Decision.UNAVAILABLE,n))
    kept2=admin(rows);before=catalog();run("ga4_setup_proof_v1");expect("proof_upgrade_keeps_receipts",admin(rows),kept2)
    run("ga4_setup_proof_v1_down");expect("proof_way_back_restores_every_function_and_right",catalog(),before);run("ga4_setup_proof_v1")
    expect("report_without_proof_closed",(writer(ctx,b,g,report(sessions="20")),count()),(False,n))
    proof=verifier.verify(ctx,b,g);o=report(sessions="20")
    for name,change in (("foreign_binding",{"binding_sha256":b"x"*32}),("other_grant",{"grant_generation":2}),("other_credential",{"credential_sha256":b"x"*32}),("other_credential_generation",{"credential_generation":5}),
        ("fixture_transport",{"fixed_transport":False}),("old",{"observed_at":o.as_of-121}),("future",{"observed_at":o.as_of+1}),("other_address",{"request_sha256":b"x"*32}),("short_answer",{"response_sha256":b"x"})):
        expect("proof_refused_"+name,writer(ctx,b,g,o,replace(proof,**change)),False)
    def raw(o,req,resp,at):
        """The writer login itself, past every check of the connector."""
        with db("ga4_observation_writer") as c:
            bind(c);return c.execute("SELECT snapshot_v1.ga4_append_proven(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::date,%s,%s,%s,%s,%s,%s,%s)",("Lale","Okur","acct",1,1,b.inventory.fingerprint,"222","333","Android",o.request_sha256,o.response_sha256,o.day,o.as_of,o.sessions,good,6,req,resp,at)).fetchone()[0]
    for name,args in (("no_address",(None,proof.response_sha256,o.as_of)),("other_stream",(sha256(b"GET https://analyticsadmin.googleapis.com/v1beta/properties/222/dataStreams/444").digest(),proof.response_sha256,o.as_of)),
        ("no_answer",(proof.request_sha256,None,o.as_of)),("no_time",(proof.request_sha256,proof.response_sha256,None)),("old",(proof.request_sha256,proof.response_sha256,o.as_of-121)),("later",(proof.request_sha256,proof.response_sha256,o.as_of+1))):
        expect("direct_proof_refused_"+name,raw(o,*args),None)
    expect("nothing_stored_by_refusals",count(),n)
    result=whole();expect("whole_reader_ok",(result.decision,result.data["sessions"],count()),(Decision.OK,21,n+1));proven=bytes.fromhex(result.data["receiptSha"])
    line=admin("""SELECT o.request_sha256,o.response_sha256,o.day::text,o.as_of,p.request_sha256,p.response_sha256,p.observed_at FROM snapshot_v1.ga4_live_observation o JOIN snapshot_v1.ga4_live_setup_proof p USING(tenant_id,subject,receipt_sha256)""")
    expect("one_proof",len(line),1);q=line[0]
    want=["ga4-stream-proven-1","Lale","Okur","acct",1,1,b.inventory.fingerprint.hex(),"222","333","Android",q[0].hex(),q[1].hex(),q[2],q[3],21,sha256(b"fixture").hexdigest(),6,q[4].hex(),q[5].hex(),q[6],"OK"]
    expect("receipt_binds_the_proof",sha256(json.dumps(want,ensure_ascii=False).encode()).digest(),proven);expect("proof_is_of_the_answer",q[5],sha256(json.dumps(stream_answer).encode()).digest())
    expect("a13_reads_proven_receipt",(read(proven) or {}).get("sessions"),21);expect("a13_receipts_without_proof_closed",(read(first),read(receipt)),(None,None));expect("older_receipts_unchanged",admin(rows)[:len(kept2)],kept2)
    # The approval is withdrawn while Google answers the stream check: no report is asked for and nothing is stored.
    reports=len(posts);after[0]=lambda:approve(7,active=False);expect("withdrawn_between_check_and_report",(whole().decision,len(posts),count()),(Decision.UNAVAILABLE,reports,n+1));after[0]=None
    refused("proof_way_back_refused_with_receipt",lambda:run("ga4_setup_proof_v1_down"),"P0001")
    for word,q in (("read","SELECT * FROM snapshot_v1.ga4_live_setup_proof"),("delete","DELETE FROM snapshot_v1.ga4_live_setup_proof")):
        def touch():
            with db("ga4_observation_writer") as c:c.execute(q)
        refused("proof_cannot_"+word,touch,"42501")
    approve(8);b=replace(b,credential_generation=8);expect("approved_after_proof",writer.authorize(ctx,b,g),True)
    # A receipt belongs to the binding generation it was made under, in both request forms.
    b2=binding(1,2);expect("new_binding_ends_old_receipts",(read(first),read(receipt)),(None,None));expect("approval_is_not_inherited",writer.authorize(ctx,b2,g),False)
    approve(1,bg=2);expect("new_binding_approved",writer.authorize(ctx,b2,g),True);b=b2
    with db("connector_revoker") as c:bind(c);c.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE account='acct' AND generation=1")
    expect("revoked_grant_stops_new_form",(writer(ctx,b,g,report(sessions="8")),whole().decision!=Decision.OK),(False,True))
    print(json.dumps({"passed":len(checks),"failed":0,"checks":checks,"actual_pg16":True,"external_calls":0}))
if __name__=="__main__":main()
