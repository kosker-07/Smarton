"""Actual canonical development-fixture media claim, vault, gateway and receipt chain."""
import os,sys,json,time,hashlib,tempfile,struct,zlib,subprocess,secrets,traceback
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
def run_media(ctx, *, actual_parent=False):
    if os.getenv("SMARTON_MEDIA_EXECUTION_DISPOSABLE_ONLY")!="yes" or os.geteuid()!=0:raise RuntimeError("disposable root fixture only")
    database=ctx.get("database",base.DB)
    if database not in (base.DB,"smarton_w07_service") or actual_parent!=(database=="smarton_w07_service"):raise RuntimeError("wrong disposable profile")
    reviewer=ctx.get("reviewer","fixture-independent-A15");evidence_actor=ctx.get("evidence_actor","fixture-test-proof")
    t,s,k=ctx["tenant"],ctx["subject"],ctx["request"];admin=ctx["admin"];conn=ctx["connect"]
    producer_name=lambda r:("media-fixture-"+r+"-"+k[:12]) if actual_parent else "fixture-producer-"+r
    source_name=lambda i:("media-"+k[:12]+"-source-"+str(i)) if actual_parent else "media-source-"+str(i)
    child=ctx.get("copy_job",ctx["jobs"]["A06"])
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
        if c.execute("SELECT to_regnamespace('media_v1') IS NULL AND to_regclass('snapshot_v1.customer_strategy_media_job') IS NULL").fetchone()!=(True,):raise RuntimeError("media catalog already provisioned")
        before_parent=c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q WHERE (tenant_id,subject)=(%s,%s) AND request_key=ANY(%s) ORDER BY request_key",(t,s,[k,ctx["jobs"]["A06"],child])).fetchall()
        for role in ("media_gateway_runtime","media_budget_reserver","media_canonical_operator","media_asset_custodian"):
            password=secrets.token_hex(32) if actual_parent else None
            if actual_parent:ctx["role_passwords"][role]=password
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD {}").format(sql.Identifier(role),sql.Literal(password)))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database),sql.Identifier(role)))
        c.execute("SET LOCAL ROLE snapshot_owner")
        c.execute((ROOT/"internal/db/higgsfield_media_gateway.proposal.sql").read_text(),prepare=False);c.commit()
        for name in ("customer_strategy_media_dag_v1.proposal.sql","customer_strategy_media_execution_v1.proposal.sql"):
            c.execute((ROOT/"internal/db"/name).read_text(),prepare=False);c.commit()
        if actual_parent:
            c.execute((ROOT/"internal/db/customer_strategy_media_copy_handoff_v1.proposal.sql").read_text(),prepare=False);c.commit()
        for r in ("A04","A05"):
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(t,producer_name(r),"artifact_producer_"+r))
        for i in range(1,6):c.execute("INSERT INTO snapshot_v1.source VALUES(%s,%s,'verified')",(t,source_name(i)))
    with admin() as c:
        until=c.execute("SELECT least(x.expires_at,clock_timestamp()+interval '10 minutes') FROM snapshot_v1.customer_strategy_specialist_policy x WHERE (x.tenant_id,x.subject,x.request_key)=(%s,%s,%s)",(t,s,k)).fetchone()[0]
        request_deadline=min(int(until.timestamp())-2,int(time.time())+300)
        if request_deadline<int(time.time())+90:raise RuntimeError("original media window too short")
    check("owner_media_opt_in",call(base.ROLE_OWNER,"SELECT snapshot_v1.approve_customer_strategy_media(%s,%s,%s)",(s,k,until)))
    check("canonical_media_plan",call(base.ROLE_START,"SELECT snapshot_v1.plan_customer_strategy_media(%s,%s)",(s,k)),"PLANNED")
    with admin() as c:
        gm=c.execute("SELECT draft_sha256 FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,k)).fetchone()[0]
        copy=c.execute("SELECT draft_sha256 FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,child)).fetchone()[0]
        cap=H("fixture approved media cap");fund=H("fixture synthetic funds")
        c.execute("INSERT INTO media_v1.account VALUES(%s,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,1,1000000,0,0,%s,%s,clock_timestamp()+interval '1 hour',true)",(t,cap,fund))
    job=lambda r:"md1-"+k+"-"+r
    rid={"A04":"b7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff","A05":"c7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff"}
    def build(r,evidence):
        req=MediaRequest(t,s,job(r),r,"Synthetic geometric fixture","idem-"+r+"-"+k,evidence,request_deadline)
        b=MediaLeaseBinding(t,s,job(r),producer_name(r),1,"development",r,request_digest(req))
        gate=PostgresMediaGateway(lambda:conn("media_gateway_runtime"),database,b,enabled=True)
        reserver=PostgresMediaReserver(lambda:conn("media_budget_reserver"),database,b,enabled=True)
        return req,gate,reserver
    def issue(req,gen,environment='development'):
        with conn("snapshot_owner") as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
            c.execute("""INSERT INTO media_v1.launch VALUES(%s,%s,%s,%s,1,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,
            date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,%s,1,%s,to_timestamp(%s),true,true,true,true,false)""",
             (t,s,req.job_id,producer_name(req.role),req.role,"grant-"+req.role,request_digest(req),req.idempotency_key,list(req.evidence_sha256),
              [source_name(i) for i in range(1,len(req.evidence_sha256)+1)],reviewer,req.evidence_sha256[2 if req.role=="A04" else 3],H("fixture rights review "+req.role),gen,environment,req.deadline,req.deadline))
    def claim(req):
        return call("media_canonical_operator","SELECT media_v1.claim_canonical(%s,%s,%s,%s,%s)",(t,s,req.job_id,producer_name(req.role),request_digest(req)))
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
            digest=H(content);producer=producer_name(req.role);draft="media-draft-"+req.role+"-"+k[:12];proof="media-proof-"+req.role+"-"+k[:12];verdict="media-review-"+req.role+"-"+k[:12]
            kind="A04_approved_image_artifact" if req.role=="A04" else "A05_approved_video_artifact"
            check(req.role+"_generic_media_receipt_stays_denied",receipt(req,producer,req.role,"draft",kind,draft,digest),"denied")
            check(req.role+"_actual_artifact_receipt",bound_call("artifact_writer",producer,"SELECT media_v1.record_fixture_draft(%s,%s,%s,%s,%s,%s,%s)",(t,s,req.job_id,producer,draft,kind,digest)),"registered")
            proof_bytes=bound_call("artifact_evidence_writer",evidence_actor,"SELECT media_v1.review_fixture_bytes(%s,%s,%s)",(t,s,req.job_id))
            check(req.role+"_independent_exact_bytes",H(proof_bytes),digest)
            ph=H(proof_bytes+b" independently validated fixture")
            check(req.role+"_actual_test_receipt",receipt(req,evidence_actor,"EVIDENCE","test","exact_test_evidence",proof,ph,draft,digest,producer),"registered")
            review_bytes=bound_call("artifact_reviewer",reviewer,"SELECT media_v1.review_fixture_bytes(%s,%s,%s)",(t,s,req.job_id))
            check(req.role+"_A15_exact_custody",H(review_bytes),digest)
            check(req.role+"_actual_A15_PASS",receipt(req,reviewer,"A15","review","A15_exact_artifact_verdict",verdict,H(review_bytes+b" A15 review"),draft,digest,producer,proof,ph,"PASS"),"registered")
            with conn("queue_reviewer") as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
                row=c.execute("UPDATE snapshot_v1.queue_job SET state='ACCEPTED',reviewer=%s,revision=revision+1 WHERE (tenant_id,subject,request_key)=(%s,%s,%s) RETURNING revision",(reviewer,t,s,req.job_id)).fetchone()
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
            check("no_media_GPT_dispatch",c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id LIKE 'md1-%'").fetchone()[0],0)
            check("original_parent_copy_rows_unchanged",c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q WHERE (tenant_id,subject)=(%s,%s) AND request_key=ANY(%s) ORDER BY request_key",(t,s,[k,ctx["jobs"]["A06"],child])).fetchall(),before_parent)
    print(json.dumps({"MEDIA_EXECUTION_RESULT":True,"unique":len(checks),"external":0,"paid":0,"actual_customer":False,"synthetic_asset_bytes":True,"actual_parent_same_catalog":actual_parent}),flush=True)
    return {"unique":len(checks),"actual_parent_same_catalog":actual_parent}

def main():
    if os.getenv("SMARTON_MEDIA_EXECUTION_DISPOSABLE_ONLY")!="yes" or os.geteuid()!=0:raise RuntimeError("disposable root fixture only")
    ctx=base.main(setup_only=True)
    ctx["synthetic_history"]("A06",ctx["jobs"]["A06"])
    return run_media(ctx)

# Exact same-catalog parent handoff. Both the unprivileged caller and distinct
# root fixture child repeat the proof before any media schema/account changes.
def actual_parent_context(admin,t,s,gm_job):
    if not all(type(x) is str and x for x in (t,s,gm_job)):raise RuntimeError("invalid fixture binding")
    with admin() as c:
        if c.execute("SELECT current_database()").fetchone()!=("smarton_w07_service",):
            raise RuntimeError("not the mixed disposable database")
        row=c.execute("""SELECT r.request_key,r.deadline>clock_timestamp()
          FROM snapshot_v1.customer_strategy_run r JOIN snapshot_v1.customer_strategy_run_job m
          ON (r.tenant_id,r.subject,r.request_key)=(m.tenant_id,m.subject,m.request_key)
          WHERE (m.tenant_id,m.subject,m.job_key,m.stage)=(%s,%s,%s,'GM')
          AND NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end e WHERE (e.tenant_id,e.subject,e.request_key)=(r.tenant_id,r.subject,r.request_key))""",(t,s,gm_job)).fetchone()
        if row is None or row[0]!=gm_job or row[1] is not True:raise RuntimeError("actual original GM map absent")
        k=row[0]
        original=c.execute("""SELECT m.stage,q.state FROM snapshot_v1.customer_strategy_run_job m
          JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(m.tenant_id,m.subject,m.job_key)
          WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s) ORDER BY m.stage""",(t,s,k)).fetchall()
        if original!=[(role,"ACCEPTED") for role in ("A01","A02","A13","A14","GM")]:raise RuntimeError("actual five parent jobs not accepted")
        plan="sp1-"+k+"-A06";child="copy1-"+plan
        if c.execute("SELECT job_key FROM snapshot_v1.customer_strategy_specialist_job WHERE (tenant_id,subject,request_key,role)=(%s,%s,%s,'A06')",(t,s,k)).fetchone()!=(plan,):
            raise RuntimeError("same-run A06 plan missing")
        def exact(j,role,kind):
            results=c.execute("""SELECT a.digest,a.actor_id,v.actor_id,e.actor_id,v.receipt_id,q.predecessor,q.deadline,q.created_at,q.generation
             FROM snapshot_v1.queue_job q
             JOIN snapshot_v1.artifact_receipt a ON (a.tenant_id,a.job_subject,a.job_key,a.generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
             JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation,v.target_id,v.target_sha256,v.target_producer)=(a.tenant_id,a.job_subject,a.job_key,a.generation,a.receipt_id,a.digest,a.actor_id)
             JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
             JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(a.tenant_id,a.actor_id)
             JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(v.tenant_id,v.actor_id)
             JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(e.tenant_id,e.actor_id)
             WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s) AND q.state='ACCEPTED' AND q.deadline>clock_timestamp()
             AND a.kind=%s AND a.actor_role=%s AND a.provenance='AGENT_ARTIFACT' AND (a.digest,a.actor_id)=(q.draft_sha256,q.producer)
             AND v.kind='A15_exact_artifact_verdict' AND v.provenance='INDEPENDENT_VERDICT' AND v.actor_role='A15' AND v.verdict='PASS' AND v.actor_id=q.reviewer
             AND e.kind='exact_test_evidence' AND e.provenance='VERIFIED_TEST_EVIDENCE' AND e.actor_role='EVIDENCE' AND (e.target_id,e.target_sha256,e.target_producer)=(a.receipt_id,a.digest,a.actor_id)
             AND a.actor_id<>v.actor_id AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id
             AND pm.active AND pm.member_role='artifact_producer_'||a.actor_role AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence'""",(t,s,j,kind,role)).fetchall()
            if len(results)!=1:raise RuntimeError("actual exact accepted parent receipt absent")
            return results[0]
        gm=exact(k,"GM","GM_strategy");pr=exact(plan,"A06","A06_copy_reference_plan");co=exact(child,"A06","A06_fact_checked_copy")
        if co[5]!=plan or co[6]!=pr[6] or co[7]>=pr[7] or (pr[0],pr[4])==(co[0],co[4]) or pr[0]==co[0] or pr[1]!=co[1]:
            raise RuntimeError("copy child lineage mismatch")
        for j,rec in ((k,gm),(plan,pr)):
            proof=c.execute("""SELECT count(*) FROM snapshot_v1.role_attempt x
             JOIN snapshot_v1.production_dispatch d ON (d.tenant_id,d.subject,d.job_id,d.request_sha256)=(x.tenant_id,x.subject,x.job_id,x.request_sha256)
             JOIN snapshot_v1.production_usage_receipt u ON (u.tenant_id,u.subject,u.job_id,u.request_sha256,u.payload_sha256,u.configuration_sha256)=(d.tenant_id,d.subject,d.job_id,d.request_sha256,d.payload_sha256,d.configuration_sha256)
             WHERE (x.tenant_id,x.subject,x.job_id)=(%s,%s,%s) AND x.state='REVIEW_PENDING' AND x.output_sha256=%s
             AND x.lease_generation=%s AND x.worker_actor=%s AND x.raw_reply_sha256=u.reply_sha256 AND x.presend_at IS NOT NULL AND x.finished_at IS NOT NULL""",(t,s,j,rec[0],rec[8],rec[1])).fetchone()
            if proof!=(1,):raise RuntimeError("actual parent execution and usage proof absent")
        if c.execute("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE (tenant_id,subject,job_id)=(%s,%s,%s))",(t,s,child,t,s,child)).fetchone()!=(0,0):
            raise RuntimeError("materialized copy child must not be provider attempt")
        return {"tenant":t,"subject":s,"request":k,"jobs":{"A06":plan},"copy_job":child,"reviewer":co[2],"evidence_actor":co[3],
                "actual_parent_digests":(gm[0],pr[0],co[0]),"database":"smarton_w07_service"}

_MIXED_ROLES=("snapshot_owner","customer_strategy_specialist_owner","customer_strategy_specialist_planner","artifact_writer","artifact_evidence_writer","artifact_reviewer","queue_reviewer")
def run_on_accepted_parent(admin,db,authority):
    # Called by existing same-catalog SEO handoff; no synthetic parent seed.
    import w07_service_harness as pg
    if (os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("SMARTON_GM_ACTUAL_SETUP_ONLY")!="yes" or
        os.getenv("SMARTON_MEDIA_ACTUAL_PARENT_ONLY")!="yes" or
        (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)!=("127.0.0.1",55432,"smarton_ci","smarton_w07_service")):
        raise RuntimeError("explicit mixed fixture gate required")
    key=authority.key
    proof=actual_parent_context(admin,key.tenant,key.subject,key.job_id)
    with db("artifact_reviewer") as c:
        if c.execute("SELECT session_user,current_database()").fetchone()!=("artifact_reviewer","smarton_w07_service"):raise RuntimeError("wrong review fixture")
    # Only disposable PG fixture passwords; not provider credentials. Fixed
    # loopback root helper receives them via stdin, never argv/env or logs.
    payload={"tenant":key.tenant,"subject":key.subject,"gm_job":key.job_id,
        "admin":pg.ADMIN_PASSWORD,"roles":{role:pg.ROLES[role] for role in _MIXED_ROLES}}
    command=[sys.executable,"-IB",str(Path(__file__).resolve()),"--mixed-root-fixture"]
    if os.geteuid()!=0:command=["sudo","-n","/usr/bin/env","GITHUB_ACTIONS=true","SMARTON_MEDIA_EXECUTION_DISPOSABLE_ONLY=yes","SMARTON_MEDIA_ACTUAL_PARENT_ONLY=yes","PGPORT=55432"]+command
    else:command=["/usr/bin/env","GITHUB_ACTIONS=true","SMARTON_MEDIA_EXECUTION_DISPOSABLE_ONLY=yes","SMARTON_MEDIA_ACTUAL_PARENT_ONLY=yes","PGPORT=55432"]+command
    proc=subprocess.run(command,input=json.dumps(payload).encode("utf-8"),capture_output=True,timeout=180)
    # Child output never contains provider/DB secret or raw assets. Forward
    # only known labels and redacted terminal, not arbitrary child stderr.
    result=None
    for line in proc.stdout.decode("utf-8",errors="replace").splitlines():
        if line.startswith("PASS EXEC "):print(line,flush=True)
        elif line.startswith("MEDIA_PARENT_BLOCKED "):print(line,flush=True)
        elif line.startswith('{"MEDIA_EXECUTION_RESULT":'):
            data=json.loads(line)
            if data.get("actual_parent_same_catalog") is True and data.get("external")==0 and data.get("paid")==0:
                result=data;print(line,flush=True)
    if proc.returncode!=0 or result is None:raise RuntimeError("actual media root fixture blocked")
    return result

def mixed_root_fixture():
    if os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("SMARTON_MEDIA_ACTUAL_PARENT_ONLY")!="yes":raise RuntimeError("root fixture gate required")
    import psycopg
    raw=sys.stdin.buffer.read(32769)
    if not 0<len(raw)<=32768:raise RuntimeError("fixture packet bounds")
    payload=json.loads(raw)
    if type(payload) is not dict or set(payload)!={"tenant","subject","gm_job","admin","roles"} or type(payload["roles"]) is not dict or set(payload["roles"])!=set(_MIXED_ROLES):
        raise RuntimeError("fixture packet shape")
    roles=payload["roles"];passwords=[payload["admin"],*roles.values()]
    if not all(type(x) is str and 0<len(x)<=512 for x in passwords):raise RuntimeError("fixture role credentials invalid")
    def connect(role):return psycopg.connect(host="127.0.0.1",port=55432,dbname="smarton_w07_service",user=role,password=roles[role],autocommit=False,options="-c jit=off")
    def admin():return psycopg.connect(host="127.0.0.1",port=55432,dbname="smarton_w07_service",user="smarton_ci",password=payload["admin"],autocommit=False,options="-c jit=off")
    ctx=actual_parent_context(admin,payload["tenant"],payload["subject"],payload["gm_job"])
    ctx.update(admin=admin,connect=connect,role_passwords=roles)
    return run_media(ctx,actual_parent=True)

if __name__=="__main__":
    if len(sys.argv)==2 and sys.argv[1]=="--mixed-root-fixture":
        try:mixed_root_fixture()
        except Exception as exc:
            # Fixed diagnostic only. No secret or raw SQL in traceback output.
            frames=traceback.extract_tb(exc.__traceback__)[-3:]
            print("MEDIA_PARENT_BLOCKED "+type(exc).__name__+" "+str(getattr(exc,"sqlstate",None))+" "+",".join(Path(f.filename).name+":"+str(f.lineno) for f in frames),flush=True)
            raise SystemExit(78)
    else:main()
