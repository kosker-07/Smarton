"""Actual canonical development-fixture media claim, vault, gateway and receipt chain."""
import os,sys,json,time,hashlib,tempfile,struct,zlib,subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from psycopg import sql, Error
sys.path.insert(0,str(Path(__file__).resolve().parent))
import customer_strategy_specialist_dag_case as base
from higgsfield_vault_gateway_case import RootFDVaultFixture
from internal.connectors.higgsfield_media import HiggsfieldMediaAdapter,MediaRequest,request_digest,ORIGIN
from internal.runtime.higgsfield_media_gateway import PostgresMediaGateway,PostgresMediaReserver,MediaLeaseBinding
from internal.vault.higgsfield_credentials import MediaCredentialScope
ROOT=Path(__file__).resolve().parents[2]
H=lambda raw:hashlib.sha256(raw if type(raw) is bytes else raw.encode()).hexdigest()
def png_bytes():
    def chunk(k,v):return struct.pack(">I",len(v))+k+v+struct.pack(">I",zlib.crc32(k+v)&0xffffffff)
    pixels=b"".join(b"\x00"+bytes([20,80,180])*16 for _ in range(16))
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",16,16,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(pixels))+chunk(b"IEND",b"")
def main():
    if os.getenv("SMARTON_MEDIA_EXECUTION_DISPOSABLE_ONLY")!="yes" or os.geteuid()!=0:raise RuntimeError("disposable root fixture only")
    ctx=base.main(setup_only=True)
    t,s,k=ctx["tenant"],ctx["subject"],ctx["request"];admin=ctx["admin"];conn=ctx["connect"]
    checks=[]
    def check(n,a,b=True):
        assert a==b,(n,a,b)
        assert n not in checks
        checks.append(n);print("PASS EXEC "+n,flush=True)
    def call(role,query,args=()):
        with conn(role) as c:return c.execute(query,args).fetchone()[0]
    def bound_call(role,actor,query,args=()):
        with conn(role) as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.artifact_actor',%s,true)",(t,actor))
            return c.execute(query,args).fetchone()[0]
    with admin() as c:
        for role in ("media_gateway_runtime","media_budget_reserver","media_canonical_operator","media_asset_custodian"):
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL").format(sql.Identifier(role)))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(base.DB),sql.Identifier(role)))
        c.execute("SET LOCAL ROLE snapshot_owner")
        c.execute((ROOT/"internal/db/higgsfield_media_gateway.proposal.sql").read_text(),prepare=False);c.commit()
        for name in ("customer_strategy_media_dag_v1.proposal.sql","customer_strategy_media_execution_v1.proposal.sql"):
            c.execute((ROOT/"internal/db"/name).read_text(),prepare=False);c.commit()
        for r in ("A04","A05"):
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(t,"fixture-producer-"+r,"artifact_producer_"+r))
        for i in range(1,6):c.execute("INSERT INTO snapshot_v1.source VALUES(%s,%s,'verified')",(t,"media-source-"+str(i)))
    check("owner_media_opt_in",call(base.ROLE_OWNER,"SELECT snapshot_v1.approve_customer_strategy_media(%s,%s,clock_timestamp()+interval '10 minutes')",(s,k)))
    check("canonical_media_plan",call(base.ROLE_START,"SELECT snapshot_v1.plan_customer_strategy_media(%s,%s)",(s,k)),"PLANNED")
    ctx["synthetic_history"]("A06",ctx["jobs"]["A06"])
    with admin() as c:
        gm=c.execute("SELECT draft_sha256 FROM snapshot_v1.queue_job WHERE request_key=%s",(k,)).fetchone()[0]
        copy=c.execute("SELECT draft_sha256 FROM snapshot_v1.queue_job WHERE request_key=%s",(ctx["jobs"]["A06"],)).fetchone()[0]
        cap=H("fixture approved media cap");fund=H("fixture synthetic funds")
        c.execute("INSERT INTO media_v1.account VALUES(%s,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,1,1000000,0,0,%s,%s,clock_timestamp()+interval '1 hour',true)",(t,cap,fund))
    job=lambda r:"md1-"+k+"-"+r
    rid={"A04":"b7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff","A05":"c7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff"}
    def build(r,evidence):
        req=MediaRequest(t,s,job(r),r,"Synthetic geometric fixture","idem-"+r+"-"+k,evidence,int(time.time())+300)
        b=MediaLeaseBinding(t,s,job(r),"fixture-producer-"+r,1,"development",r,request_digest(req))
        gate=PostgresMediaGateway(lambda:conn("media_gateway_runtime"),base.DB,b,enabled=True)
        reserver=PostgresMediaReserver(lambda:conn("media_budget_reserver"),base.DB,b,enabled=True)
        return req,gate,reserver
    def issue(req,gen,environment='development'):
        with conn("snapshot_owner") as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
            c.execute("""INSERT INTO media_v1.launch VALUES(%s,%s,%s,%s,1,%s,%s,%s,%s,%s,%s,'fixture-independent-A15',%s,%s,%s,
            date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,%s,1,%s,to_timestamp(%s),true,true,true,true,false)""",
             (t,s,req.job_id,"fixture-producer-"+req.role,req.role,"grant-"+req.role,request_digest(req),req.idempotency_key,list(req.evidence_sha256),
              ["media-source-"+str(i) for i in range(1,len(req.evidence_sha256)+1)],req.evidence_sha256[2 if req.role=="A04" else 3],H("fixture rights review "+req.role),gen,environment,req.deadline,req.deadline))
    def claim(req):
        return call("media_canonical_operator","SELECT media_v1.claim_canonical(%s,%s,%s,%s,%s)",(t,s,req.job_id,"fixture-producer-"+req.role,request_digest(req)))
    def receipt(req,actor,role,operation,kind,idv,digest,target=None,target_digest=None,producer=None,ev=None,ev_hash=None,verdict=None):
        dbrole={"draft":"artifact_writer","test":"artifact_evidence_writer","review":"artifact_reviewer"}[operation]
        return bound_call(dbrole,actor,"SELECT snapshot_v1.record_artifact_receipt(%s,%s,%s,1,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
         (t,s,req.job_id,actor,role,idv,kind,digest,operation,target,target_digest,producer,ev,ev_hash,verdict))
    with tempfile.TemporaryDirectory(prefix="canonical-media-fixture-") as tmp:
        fixture=RootFDVaultFixture(tmp)
        scope=MediaCredentialScope(t,s,"development",1);enrollment=fixture.enroll(scope)
        with admin() as c:c.execute("INSERT INTO media_v1.credential VALUES(%s,%s,'development',1,%s,true)",(t,s,enrollment))
        req,gate,res=build("A04",(gm,H("synthetic brand reference"),H("synthetic image rights"),cap))
        try:issue(req,1)
        except Error:blocked=True
        else:blocked=False
        check("zero_funds_launch_refused",blocked)
        check("zero_funds_claim_refused",claim(req),False)
        check("zero_funds_no_key_open",fixture.opens,0)
        with admin() as c:c.execute("UPDATE media_v1.account SET approval_generation=2,funded_microusd=1000000 WHERE tenant_id=%s",(t,))
        try:issue(req,2,"production")
        except Error:blocked=True
        else:blocked=False
        check("production_launch_explicitly_denied",blocked)
        issue(req,2)
        early,_,_=build("A05",(gm,H("not accepted image"),copy,H("video rights"),cap))
        try:issue(early,2)
        except Error:blocked=True
        else:blocked=False
        check("A05_launch_waits_real_A04",blocked)
        wires=[]
        def run_role(req,gate,res,content):
            with ThreadPoolExecutor(max_workers=2) as pool:result=list(pool.map(lambda _:claim(req),range(2)))
            check(req.role+"_claim_atomic",result.count(True),1)
            def execute(op,handle=None):
                def load_key(sc):return fixture.resolve(gate,req,op,handle,sc)
                def mock_wire(method,path,body,headers,timeout,presend):
                    fixture.verify_auth(req,headers);presend();wires.append((req.role,op))
                    if op=="estimate":return 200,b'{"usd":"0.5"}'
                    if op=="submit":return 200,json.dumps({"status":"queued","request_id":rid[req.role],"status_url":ORIGIN+"/requests/"+rid[req.role]+"/status","cancel_url":ORIGIN+"/requests/"+rid[req.role]+"/cancel"}).encode()
                    return 200,json.dumps({"status":"completed","request_id":rid[req.role],**({"images":[{"url":"https://example.invalid/fixture.png"}]} if req.role=="A04" else {"video":{"url":"https://example.invalid/fixture.mp4"}})}).encode()
                return HiggsfieldMediaAdapter(gateway=gate,load_credential=load_key,send_once=mock_wire,quote_enabled=True,generation_enabled=True,status_enabled=True).execute(req,op,handle)
            check(req.role+"_actual_quote_mock",execute("estimate").quote_microusd,500000)
            check(req.role+"_actual_hold",res.reserve_exact(req))
            check(req.role+"_actual_submit_mock",execute("submit").state,"QUEUED")
            result=execute("status",rid[req.role]);check(req.role+"_actual_completed_mock",result.state,"COMPLETED")
            check(req.role+"_wrong_receipt_no_custody",call("media_asset_custodian","SELECT media_v1.custody_fixture(%s,%s,%s,%s,%s,%s)",(t,s,req.job_id,rid[req.role],"0"*64,content)),False)
            check(req.role+"_actual_private_custody",call("media_asset_custodian","SELECT media_v1.custody_fixture(%s,%s,%s,%s,%s,%s)",(t,s,req.job_id,rid[req.role],result.receipt_sha256,content)))
            digest=H(content);producer="fixture-producer-"+req.role;draft="media-draft-"+req.role;proof="media-proof-"+req.role;verdict="media-review-"+req.role
            kind="A04_approved_image_artifact" if req.role=="A04" else "A05_approved_video_artifact"
            check(req.role+"_generic_media_receipt_stays_denied",receipt(req,producer,req.role,"draft",kind,draft,digest),"denied")
            check(req.role+"_actual_artifact_receipt",bound_call("artifact_writer",producer,"SELECT media_v1.record_fixture_draft(%s,%s,%s,%s,%s,%s,%s)",(t,s,req.job_id,producer,draft,kind,digest)),"registered")
            proof_bytes=bound_call("artifact_evidence_writer","fixture-test-proof","SELECT media_v1.review_fixture_bytes(%s,%s,%s)",(t,s,req.job_id))
            check(req.role+"_independent_exact_bytes",H(proof_bytes),digest)
            ph=H(proof_bytes+b" independently validated fixture")
            check(req.role+"_actual_test_receipt",receipt(req,"fixture-test-proof","EVIDENCE","test","exact_test_evidence",proof,ph,draft,digest,producer),"registered")
            review_bytes=bound_call("artifact_reviewer","fixture-independent-A15","SELECT media_v1.review_fixture_bytes(%s,%s,%s)",(t,s,req.job_id))
            check(req.role+"_A15_exact_custody",H(review_bytes),digest)
            check(req.role+"_actual_A15_PASS",receipt(req,"fixture-independent-A15","A15","review","A15_exact_artifact_verdict",verdict,H(review_bytes+b" A15 review"),draft,digest,producer,proof,ph,"PASS"),"registered")
            with conn("queue_reviewer") as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
                row=c.execute("UPDATE snapshot_v1.queue_job SET state='ACCEPTED',reviewer='fixture-independent-A15',revision=revision+1 WHERE request_key=%s RETURNING revision",(req.job_id,)).fetchone()
                check(req.role+"_canonical_acceptance",row is not None)
                c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,%s,'ACCEPTED')",(t,s,req.job_id,row[0]))
            return digest
        image=png_bytes()
        path=Path(tmp)/"synthetic.mp4"
        subprocess.run(["ffmpeg","-v","error","-f","lavfi","-i","color=c=blue:s=32x32:d=0.2","-an","-c:v","libx264","-movflags","+faststart","-y",str(path)],check=True,capture_output=True)
        clip=path.read_bytes()
        with patch("internal.connectors.higgsfield_media._https_once",side_effect=AssertionError("provider forbidden")) as provider,patch("http.client.HTTPSConnection",side_effect=AssertionError("HTTPS forbidden")) as https:
            image_digest=run_role(req,gate,res,image)
            for label,stmt in (("mutation","UPDATE media_v1.canonical_asset SET content=content WHERE role='A04'"),("deletion","DELETE FROM media_v1.canonical_asset WHERE role='A04'")):
                try:
                    with admin() as c:c.execute(stmt)
                except Error:blocked=True
                else:blocked=False
                check("A04_immutable_custody_"+label,blocked)
            wrong,_,_=build("A05",(gm,H("wrong image digest"),copy,H("synthetic video rights"),cap))
            try:issue(wrong,2)
            except Error:blocked=True
            else:blocked=False
            check("A05_wrong_accepted_image_digest_denied",blocked)
            video,vg,vr=build("A05",(gm,image_digest,copy,H("synthetic video rights"),cap));issue(video,2)
            video_digest=run_role(video,vg,vr,clip)
            check("actual_mock_calls_exact",wires,[(r,o) for r in ("A04","A05") for o in ("estimate","submit","status")])
            check("provider_socket_zero",provider.call_count+https.call_count,0)
            check("actual_scoped_vault_opens",fixture.opens,6)
        with admin() as c:
            check("both_exact_accepted_media",c.execute("SELECT request_key,draft_sha256,state FROM snapshot_v1.queue_job WHERE request_key LIKE 'md1-%' ORDER BY request_key").fetchall(),[(job("A04"),image_digest,"ACCEPTED"),(job("A05"),video_digest,"ACCEPTED")])
            check("held_amount_not_settled",c.execute("SELECT held_microusd FROM media_v1.account WHERE tenant_id=%s",(t,)).fetchone()[0],1000000)
            check("holds_unknown_no_inferred_usage",c.execute("SELECT state FROM media_v1.hold ORDER BY job_id").fetchall(),[("UNKNOWN_EXTERNAL",),("UNKNOWN_EXTERNAL",)])
            check("no_GPT_dispatch",c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone()[0],0)
    print(json.dumps({"MEDIA_EXECUTION_RESULT":True,"unique":len(checks),"external":0,"paid":0,"actual_customer":False,"synthetic_asset_bytes":True}),flush=True)
if __name__=="__main__":main()
