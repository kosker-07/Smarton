"""Disposable PG16 actual media gateway proof. No provider calls or real secrets."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import json,os,sys,time
from unittest.mock import patch
import psycopg
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from internal.connectors.higgsfield_media import HiggsfieldMediaAdapter,MediaRequest,request_digest,ORIGIN
from internal.runtime.higgsfield_media_gateway import PostgresMediaGateway,PostgresMediaReserver,MediaLeaseBinding
from internal.vault.higgsfield_credentials import HiggsfieldCredential,MediaCredentialScope
ROOT=Path(__file__).resolve().parents[2]
DB="smarton_media_disposable"
HOST="127.0.0.1"
PORT=int(os.environ["PGPORT"])
PW="synthetic_media_role_only"
ROLES="snapshot_owner snapshot_reader snapshot_seed budget_fixture snapshot_revoke queue_runtime queue_reviewer artifact_writer artifact_evidence_writer artifact_reviewer artifact_reader artifact_audit_review media_gateway_runtime media_budget_reserver".split()
RID="d7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff"
NOW=int(time.time())
H=lambda s:sha256(s.encode()).hexdigest()
def conn(role,db=DB):
    return psycopg.connect(host=HOST,port=PORT,dbname=db,user=role,
         password=(os.environ["PGPASSWORD"] if role=="smarton_ci" else PW),autocommit=False)
def admin():return conn("smarton_ci")
def setup():
    with conn("smarton_ci","postgres") as d:
        d.autocommit=True
        for role in ROLES:
            d.execute("CREATE ROLE "+role+" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+PW+"'")
        d.execute("CREATE DATABASE "+DB+" OWNER snapshot_owner")
    with conn("snapshot_owner") as d:
        d.autocommit=True
        for name in ("002_snapshot_v1_up.sql","003_snapshot_revocation_up.sql","004_snapshot_queue_up.sql","009_artifact_receipts_up.sql","higgsfield_media_gateway.proposal.sql"):
            d.execute((ROOT/"internal/db"/name).read_text())
def ensure_tenant(tenant,funds=10_000_000,enrollment_sha256=None):
    with admin() as d:
        d.execute("INSERT INTO snapshot_v1.tenant VALUES(%s)",(tenant,))
        for sub,role in (("subject-test","operator"),("worker-A04","artifact_producer_A04"),("worker-A05","artifact_producer_A05"),("worker-A06","artifact_producer_A06"),("reviewer","artifact_reviewer_A15"),("evidence","artifact_evidence")):
            d.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(tenant,sub,role))
        d.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,'subject-test',true,clock_timestamp()+interval '20 minutes')",(tenant,))
        for i in range(1,6):
            d.execute("INSERT INTO snapshot_v1.source VALUES(%s,%s,'verified')",(tenant,"src"+str(i)))
        d.execute("""INSERT INTO media_v1.account VALUES(%s,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,1,%s,%s,0,%s,%s,clock_timestamp()+interval '20 minutes',true)""",(tenant,10_000_000,funds,H("cap"),H("fund")))
        d.execute("INSERT INTO media_v1.credential VALUES(%s,'subject-test','development',1,%s,true)",(tenant,enrollment_sha256 or H("enrollment")))
def job(tenant,name,role="A04",digests=None,**flags):
    digests=tuple(digests or (H(name+str(i)) for i in range(4 if role=="A04" else 5)))
    req=MediaRequest(tenant,"subject-test",name,role,"Synthetic geometric object","idem-"+name,digests,NOW+600)
    digest=request_digest(req); worker="worker-"+role
    with admin() as d:
        d.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,generation,lease_owner,lease_until,deadline)
          VALUES(%s,'subject-test',%s,'RUNNING',1,%s,to_timestamp(%s),to_timestamp(%s))""",(tenant,name,worker,NOW+900,NOW+1000))
        d.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,'subject-test',%s,0,'RUNNING')",(tenant,name))
        d.execute("""INSERT INTO media_v1.launch VALUES(%s,'subject-test',%s,%s,1,%s,%s,%s,%s,%s,%s,'reviewer',%s,%s,1,
          date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,'development',1,%s,to_timestamp(%s),%s,%s,%s,%s,%s)""",
          (tenant,name,worker,role,"grant-"+name,digest,req.idempotency_key,list(digests),["src"+str(i) for i in range(1,len(digests)+1)],
           flags.get("rights_override",digests[2 if role=="A04" else 3]),H("review-"+name),req.deadline,NOW+800,flags.get("active",True),True,True,True,True))
    b=MediaLeaseBinding(tenant,"subject-test",name,worker,1,"development",role,digest)
    def gateway():return PostgresMediaGateway(lambda:conn("media_gateway_runtime"),DB,b,enabled=True)
    def reserve():return PostgresMediaReserver(lambda:conn("media_budget_reserver"),DB,b,enabled=True)
    return req,gateway,reserve,b
def accepted(tenant,name,role,digest):
    worker="worker-"+role
    with admin() as d:
        d.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,generation,producer,reviewer,draft_sha256,deadline)
          VALUES(%s,'subject-test',%s,'ACCEPTED',1,%s,'reviewer',%s,to_timestamp(%s))""",(tenant,name,worker,digest,NOW+1000))
        d.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,'subject-test',%s,0,'ACCEPTED')",(tenant,name))
        d.execute("""INSERT INTO snapshot_v1.artifact_receipt(tenant_id,receipt_id,job_subject,job_key,generation,kind,digest,provenance,actor_id,actor_role)
           VALUES(%s,%s,'subject-test',%s,1,'draft',%s,'AGENT_ARTIFACT',%s,%s)""",(tenant,name+"-draft",name,digest,worker,role))
        d.execute("""INSERT INTO snapshot_v1.artifact_receipt(tenant_id,receipt_id,job_subject,job_key,generation,kind,digest,provenance,actor_id,actor_role,target_id,target_sha256,target_producer)
           VALUES(%s,%s,'subject-test',%s,1,'exact_test_evidence',%s,'VERIFIED_TEST_EVIDENCE','evidence','EVIDENCE',%s,%s,%s)""",
           (tenant,name+"-test",name,H(name+"test"),name+"-draft",digest,worker))
        d.execute("""INSERT INTO snapshot_v1.artifact_receipt(tenant_id,receipt_id,job_subject,job_key,generation,kind,digest,provenance,actor_id,actor_role,target_id,target_sha256,target_producer,evidence_id,verdict)
           VALUES(%s,%s,'subject-test',%s,1,'A15_exact_artifact_verdict',%s,'INDEPENDENT_VERDICT','reviewer','A15',%s,%s,%s,%s,'PASS')""",
           (tenant,name+"-verdict",name,H(name+"verdict"),name+"-draft",digest,worker,name+"-test"))
def snapshot(t,j):
    with admin() as d:
        return d.execute("""SELECT (SELECT held_microusd FROM media_v1.account WHERE tenant_id=%s),
         (SELECT state FROM media_v1.hold WHERE tenant_id=%s AND job_id=%s),
         (SELECT state FROM media_v1.operation WHERE tenant_id=%s AND job_id=%s AND operation='submit')""",(t,t,j,t,j)).fetchone()
def main(credential_fixture=None):
    setup()
    checks=[]
    def check(name,actual,expected):
        if actual!=expected:raise AssertionError(name+" actual="+repr(actual)+" expected="+repr(expected))
        if name in checks:raise AssertionError("duplicate check")
        checks.append(name);print("PASS "+name,flush=True)
    with admin() as d:check("actual_pg16",d.execute("SHOW server_version_num").fetchone()[0][:2],"16")
    for t,f in (("zero",0),("paid",10_000_000),("race",500_000),("video",10_000_000),("revoke",10_000_000),("cred-rev",10_000_000),("cap-rev",10_000_000)):
        enrollment=None if credential_fixture is None else credential_fixture.enroll(MediaCredentialScope(t,"subject-test","development",1))
        ensure_tenant(t,f,enrollment)
        if credential_fixture is not None:
            with admin() as d:
                check("fd_ciphertext_enrollment_binding_"+t,d.execute("SELECT enrollment_sha256 FROM media_v1.credential WHERE tenant_id=%s AND generation=1",(t,)).fetchone()[0],enrollment)
    wires=[];resolved=[]
    def resolver(scope):
        assert type(scope) is MediaCredentialScope
        resolved.append(scope)
        return HiggsfieldCredential("synthetic-id","synthetic-secret")
    def wire(method,path,body,headers,timeout,presend):
        presend()
        wires.append(path)
        if path.startswith("/estimate/"):return 200,b'{"usd":"0.5"}'
        if path.endswith("/status"):return 200,json.dumps({"status":"completed","request_id":RID,"images":[{"url":"https://example.invalid/output"}]}).encode()
        return 200,json.dumps({"status":"queued","request_id":RID,"status_url":ORIGIN+"/requests/"+RID+"/status","cancel_url":ORIGIN+"/requests/"+RID+"/cancel"}).encode()
    def adapter(g,**kwargs):
        if credential_fixture is None:
            return HiggsfieldMediaAdapter(gateway=g(),load_credential=resolver,send_once=kwargs.get("wire",wire),
                generation_enabled=True,quote_enabled=True,status_enabled=True)
        gateway=g()
        selected_wire=kwargs.get("wire",wire)
        # Test-only operation binding. The real adapter invokes the private
        # resolver, which checks the same actual current PG authority again.
        class BoundFixtureAdapter:
            def inner(self,req,operation,handle):
                def open_scoped(scope):
                    resolved.append(scope)
                    return credential_fixture.resolve(gateway,req,operation,handle,scope)
                def checked_wire(method,path,body,headers,timeout,presend):
                    credential_fixture.verify_auth(req,headers)
                    return selected_wire(method,path,body,headers,timeout,presend)
                return HiggsfieldMediaAdapter(gateway=gateway,load_credential=open_scoped,
                    send_once=checked_wire,generation_enabled=True,quote_enabled=True,status_enabled=True)
            def execute(self,req,operation,handle_id=None):
                return self.inner(req,operation,handle_id).execute(req,operation,handle_id)
            def readiness(self,req):
                return self.inner(req,"submit",None).readiness(req)
        return BoundFixtureAdapter()
    req,g,res,b=job("zero","zero-job")
    a=adapter(g)
    with patch("socket.create_connection",side_effect=AssertionError("actual provider/network forbidden")):
        check("zero_funding_metadata",a.readiness(req).funded,False)
        check("zero_funding_submit_no_secret",a.execute(req,"submit").state,"NOT_SENT")
        check("zero_funding_wire_count",len(wires),0)
        check("zero_funding_resolution_count",len(resolved),0)
        if credential_fixture is not None:
            check("zero_funding_actual_vault_open_count",credential_fixture.opens,0)
            check("zero_funding_actual_auth_count",credential_fixture.auth_checks,0)
    # A mock estimate explicitly authorized by fixture; no live estimate.
    check("zero_quote_mock",a.execute(req,"estimate").state,"QUOTED")
    check("zero_reserve_deny",res().reserve_exact(req),False)
    check("zero_held",snapshot("zero",req.job_id),(0,None,None))
    req,g,res,b=job("paid","normal")
    a=adapter(g);d=request_digest(req)
    disabled=PostgresMediaGateway(lambda:conn("media_gateway_runtime"),DB,b)
    check("default_disabled",disabled.current(req,d,"submit",None),None)
    check("wrong_hash_denied",g().current(req,"0"*64,"submit",None),None)
    check("unknown_quote_no_hold",res().reserve_exact(req),False)
    check("normal_quote",a.execute(req,"estimate").quote_microusd,500000)
    check("same_quote_no_replay",a.execute(req,"estimate").state,"NOT_SENT")
    check("normal_reserve",res().reserve_exact(req),True)
    check("reserve_replay",res().reserve_exact(req),False)
    check("exact_held",snapshot("paid",req.job_id),(500000,"HELD",None))
    p=g().current(req,d,"submit",None)
    check("typed_credential_scope",p.credential_scope,MediaCredentialScope("paid","subject-test","development",1))
    check("wrong_permit_funds",g().consume_presend(req,d,replace(p,funded_microusd=p.funded_microusd+1)),False)
    check("wrong_generation",g().consume_presend(req,d,replace(p,credential_scope=MediaCredentialScope("paid","subject-test","development",2))),False)
    if credential_fixture is not None:
        wrong=MediaCredentialScope("paid","subject-test","development",2)
        credential_fixture.enroll(wrong)
        before=credential_fixture.opens
        check("wrong_generation_ciphertext_stored",credential_fixture.has_ciphertext(wrong),True)
        check("wrong_generation_actual_vault_denied",credential_fixture.denied(g(),req,"submit",None,wrong),True)
        check("cross_tenant_actual_vault_denied",credential_fixture.denied(g(),req,"submit",None,MediaCredentialScope("zero","subject-test","development",1)),True)
        check("wrong_scope_actual_vault_no_open",credential_fixture.opens,before)
    # Concurrent actual PG consume after TLS simulation; one winner only.
    with ThreadPoolExecutor(max_workers=2) as pool:
        out=list(pool.map(lambda _:g().consume_presend(req,d,p),range(2)))
    check("atomic_presend_winner_count",out.count(True),1)
    check("ambiguous_hold_immediate",snapshot("paid",req.job_id),(500000,"UNKNOWN_EXTERNAL","PRESEND"))
    from internal.connectors.higgsfield_media import MediaResult
    check("unknown_record",g().record(req,d,p,MediaResult("UNKNOWN_EXTERNAL")),True)
    check("unknown_held_retained",snapshot("paid",req.job_id),(500000,"UNKNOWN_EXTERNAL","UNKNOWN_EXTERNAL"))
    check("restart_cannot_resend",adapter(g).execute(req,"submit").state,"NOT_SENT")
    check("unknown_cannot_status",g().current(req,d,"status",RID),None)
    req2,g2,res2,b2=job("paid","success")
    a2=adapter(g2)
    check("queued_quote",a2.execute(req2,"estimate").state,"QUOTED")
    check("queued_reserve",res2().reserve_exact(req2),True)
    check("queued_submit",a2.execute(req2,"submit").state,"QUEUED")
    check("queued_hold_not_settled",snapshot("paid",req2.job_id),(1000000,"UNKNOWN_EXTERNAL","QUEUED"))
    check("wrong_handle",a2.execute(req2,"status","aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").state,"NOT_SENT")
    check("known_status",a2.execute(req2,"status",RID).state,"COMPLETED")
    check("status_does_not_settle",snapshot("paid",req2.job_id),(1000000,"UNKNOWN_EXTERNAL","QUEUED"))
    check("completed_cannot_cancel",g2().current(req2,request_digest(req2),"cancel",RID),None)
    # Two jobs competing for one funded amount: only one durable hold possible.
    j1,g1,r1,_=job("race","race1");j2,g2,r2,_=job("race","race2")
    check("race_quote1",adapter(g1).execute(j1,"estimate").state,"QUOTED")
    check("race_quote2",adapter(g2).execute(j2,"estimate").state,"QUOTED")
    with ThreadPoolExecutor(max_workers=2) as pool:out=list(pool.map(lambda x:x[1]().reserve_exact(x[0]),[(j1,r1),(j2,r2)]))
    check("concurrent_reserve_one",out.count(True),1)
    check("race_cap_exact",snapshot("race",j1.job_id)[0],500000)
    # Real current source revocation after permit and prior to actual wire callback.
    req,g,res,_=job("revoke","revoked")
    check("revoke_quote",adapter(g).execute(req,"estimate").state,"QUOTED")
    check("revoke_reserve",res().reserve_exact(req),True)
    before=len(wires)
    def revoke_wire(method,path,body,headers,timeout,presend):
        with admin() as c:c.execute("UPDATE snapshot_v1.source SET state='revoked' WHERE tenant_id='revoke' AND source_ref='src1'")
        presend()
        wires.append(path)
        raise AssertionError("revoked source sent")
    check("after_tls_source_revoked",adapter(g,wire=revoke_wire).execute(req,"submit").state,"NOT_SENT")
    check("revocation_zero_wire",len(wires),before)
    check("revocation_hold_unchanged",snapshot("revoke",req.job_id),(500000,"HELD",None))
    # Independent credential and cap decisions revoke after a real durable hold.
    req,g,res,_=job("cred-rev","credential-revoke")
    check("cred_revoke_quote",adapter(g).execute(req,"estimate").state,"QUOTED")
    check("cred_revoke_reserve",res().reserve_exact(req),True)
    before=len(wires)
    def revoke_cred(method,path,body,headers,timeout,presend):
        with admin() as c:c.execute("UPDATE media_v1.credential SET configured=false WHERE tenant_id='cred-rev'")
        presend()
        wires.append(path)
        raise AssertionError("revoked credential sent")
    check("credential_revoke_after_tls",adapter(g,wire=revoke_cred).execute(req,"submit").state,"NOT_SENT")
    check("credential_revoked_no_wire",len(wires),before)
    check("credential_revoked_hold_retained",snapshot("cred-rev",req.job_id),(500000,"HELD",None))
    if credential_fixture is not None:
        revoked=MediaCredentialScope("cred-rev","subject-test","development",1)
        before=credential_fixture.opens
        check("revoked_ciphertext_still_stored",credential_fixture.has_ciphertext(revoked),True)
        check("revoked_actual_vault_denied",credential_fixture.denied(g(),req,"submit",None,revoked),True)
        check("revoked_actual_vault_no_open",credential_fixture.opens,before)
    req,g,res,_=job("cap-rev","cap-revoke")
    check("cap_revoke_quote",adapter(g).execute(req,"estimate").state,"QUOTED")
    check("cap_revoke_reserve",res().reserve_exact(req),True)
    with admin() as c:c.execute("UPDATE media_v1.account SET approval_generation=2,cap_microusd=0 WHERE tenant_id='cap-rev'")
    check("lower_cap_blocks_new_send",adapter(g).execute(req,"submit").state,"NOT_SENT")
    check("lower_cap_keeps_obligation",snapshot("cap-rev",req.job_id),(500000,"HELD",None))
    try:
        job("paid","bad-rights",rights_override=H("not-input-rights"))
        rights_denied=False
    except psycopg.errors.CheckViolation:
        rights_denied=True
    check("rights_input_digest_exact",rights_denied,True)
    # Real A05 acceptance requires existing exact canonical A04 and A06 artifacts.
    dig=(H("brief"),H("image"),H("script"),H("rights"),H("budget"))
    req,g,res,_=job("video","video-job","A05",dig)
    check("video_no_accepted_inputs",adapter(g).execute(req,"estimate").state,"NOT_SENT")
    accepted("video","image-job","A04",dig[1])
    check("video_missing_script",adapter(g).execute(req,"estimate").state,"NOT_SENT")
    accepted("video","script-job","A06",dig[2])
    check("actual_video_accepted_sources",adapter(g).execute(req,"estimate").state,"QUOTED")
    with admin() as c:c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id='video' AND subject='worker-A06'")
    check("upstream_producer_revoked",res().reserve_exact(req),False)
    # Verify role separation and restricted ACLs through actual PG catalog.
    with admin() as c:
        for role in ("media_gateway_runtime","media_budget_reserver"):
            check("no_table_acl_"+role,c.execute("SELECT has_table_privilege(%s,'media_v1.launch','SELECT'),has_table_privilege(%s,'media_v1.hold','UPDATE'),has_table_privilege(%s,'snapshot_v1.membership','SELECT')",(role,role,role)).fetchone(),(False,False,False))
        check("gateway_cannot_reserve",c.execute("SELECT has_function_privilege('media_gateway_runtime','media_v1.reserve(text,text,text,text,bigint,text,text,text,text[],bigint,text)','EXECUTE')").fetchone(),(False,))
        check("reserver_cannot_consume",c.execute("SELECT has_function_privilege('media_budget_reserver','media_v1.consume(text,text,text,text,bigint,text,text,text,text[],bigint,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,text,bigint)','EXECUTE')").fetchone(),(False,))
    if credential_fixture is not None:
        check("root_fd_enrollment_count",len(credential_fixture.enrolled),8)
        check("actual_vault_opened_for_mock_wire",credential_fixture.opens>0,True)
        check("all_actual_vault_opens_header_checked",credential_fixture.auth_checks,credential_fixture.opens)
        check("distinct_tenant_auth",len(credential_fixture.auth_tenants)>=7,True)
        check("actual_provider_socket_zero",credential_fixture.network_zero(),True)
        print("MEDIA_VAULT_GATEWAY_RESULT "+str(len(checks))+" unique checks PASS; external=0 paid=0 actual_customer=false",flush=True)
    else:
        print("MEDIA_GATEWAY_RESULT "+str(len(checks))+" unique checks PASS; external=0 paid=0 actual_customer=false",flush=True)
if __name__=="__main__":main()
