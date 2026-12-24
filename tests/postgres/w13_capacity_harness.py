"""Bounded synthetic capacity measurement over real local HTTP + PostgreSQL."""
import json,os,sys,time,secrets,resource
from http.client import HTTPConnection
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
from socketserver import ThreadingMixIn
from threading import Barrier,Thread,Lock
from urllib.parse import quote
from wsgiref.simple_server import WSGIServer,WSGIRequestHandler,make_server
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"capacity"))
import w07_service_harness as pg
from capacity_metrics import ConnectionMeter,summarize
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.queue.postgres import PostgresQueue
from internal.db.migration_authority import migrate,_PLAN


class Quiet(WSGIRequestHandler):
    def log_message(self,*_args):pass

class ThreadedWSGI(ThreadingMixIn,WSGIServer):
    daemon_threads=True
    multithread=True


def require(name,condition):
    if not condition:raise AssertionError(name)


def main():
    pg.ROLES.update({r:"capacity_fixture_"+r for r in (
        "queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
        "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review",
        "budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime",
        "artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review",
        "recovery_operator","recovery_auditor","role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ensure_roles_and_database()
    def conn(role):return pg.connect(role,pg.ROLES[role])
    with conn("snapshot_owner") as db:
        versions=migrate(db,expected_database=pg.DB)["applied"]
    require("canonical_018",versions==[v for v,_,_ in _PLAN] and versions[-1]=="018_tenant_onboarding")
    pg.seed()
    tenants=("Lale","Çam")
    totals={"Lale":12,"Çam":37}
    for tenant in tenants:
        with conn("snapshot_seed") as db:
            pg.bind(db,tenant)
            db.execute("INSERT INTO snapshot_v1.queue_grant VALUES (%s,'Okur',true,statement_timestamp()+interval '1 hour')",(tenant,))
    # Actual signed fixture identities; never a production IdP or network exchange.
    store=PostgresAuthorizationChallenges(lambda:conn("oidc_challenge_runtime"),expected_database=pg.DB)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    claims={};provider="capacity_fixture";binding=secrets.token_urlsafe(32)
    for _ in range(4):
        c=store.begin(provider,binding,ttl=600)
        require("fixture_issue",c is not None)
        claim=store.claim(provider,binding,state=c.state,expected_nonce=c.nonce,pkce_verifier=c.pkce_verifier)
        require("fixture_claim",claim is not None)
        claims[c.nonce]=claim
    issuer="https://capacity.example.invalid";audience="smarton-capacity-fixture"
    verifier=OIDCIdentityVerifier(issuer=issuer,audience=audience,keys={"fixture":key.public_key()},
        bindings={tenant:SubjectBinding(tenant,"Okur") for tenant in tenants},mfa_acr={"fixture:mfa"},
        redeem_nonce=lambda nonce:nonce in claims and claims[nonce].redeem_nonce(nonce))
    active_meter=[None]
    def factory(role):
        def open_db():
            return conn(role) if active_meter[0] is None else active_meter[0].connect(role,lambda:conn(role))
        return open_db
    factories=ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__})
    runtime=CustomerRuntime(factories,expected_database=pg.DB,allowed_origin="https://capacity.example.invalid",
                            identity_provider_ready=lambda:True,snapshot_clock=lambda:1000,oidc_verifier=verifier)
    sessions=[]
    for index,nonce in enumerate(claims):
        tenant=tenants[index%2];now=int(time.time())
        token=jwt.encode(dict(iss=issuer,aud=audience,sub=tenant,nonce=nonce,iat=now-1,auth_time=now-2,
            exp=now+180,acr="fixture:mfa",amr=["pwd","mfa"]),key,algorithm="RS256",headers={"kid":"fixture"})
        session=runtime.issue_oidc_session(token,expected_nonce=nonce)
        require("signed_fixture_session",type(session) is str)
        sessions.append((tenant,session))
    require("distinct_fixture_sessions",len({token for _,token in sessions})==4)
    queue=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"))
    evidence=[];http_inflight=[0,0];http_lock=Lock()
    def counted_app(env,start_response):
        with http_lock:
            http_inflight[0]+=1;http_inflight[1]=max(http_inflight)
        try:return runtime(env,start_response)
        finally:
            with http_lock:http_inflight[0]-=1
    with make_server("127.0.0.1",0,counted_app,server_class=ThreadedWSGI,handler_class=Quiet) as server:
        server.multithread=True
        server_thread=Thread(target=server.serve_forever,daemon=True);server_thread.start()
        def http(method,path,token,body=None):
            headers={"Authorization":"Bearer "+token}
            if body is not None:headers["Content-Type"]="application/json"
            begin=time.perf_counter()
            client=HTTPConnection("127.0.0.1",server.server_port,timeout=20)
            try:
                client.request(method,path,headers=headers,body=body)
                response=client.getresponse();payload=json.loads(response.read())
                require("http_no_store",response.getheader("Cache-Control")=="no-store")
                return response.status,payload,(time.perf_counter()-begin)*1000
            finally:client.close()
        def phase(n):
            meter=ConnectionMeter();active_meter[0]=meter
            with http_lock:
                require("previous_http_complete",http_inflight[0]==0)
                http_inflight[1]=0
            root=f"capacity_{n}_";barrier=Barrier(n);guard=Lock()
            http_rows=[];expected_jobs=set()
            def user(index):
                tenant,token=sessions[index]
                local=[]
                barrier.wait(timeout=10)
                for round_id in range(3):
                    path="/v1/snapshots/"+quote("özet")+"/versions/1"
                    status,payload,ms=http("GET",path,token)
                    require("own_tenant_exact",status==200 and payload=={"name":"özet","version":1,"total":totals[tenant]})
                    local.append(("read",status,ms))
                    if tenant=="Lale":
                        status,payload,ms=http("GET","/v1/snapshots/"+quote("yalnız")+"/versions/1",token)
                        require("cross_tenant_hidden",status==404 and payload=={})
                        local.append(("cross_tenant",status,ms))
                    # Same key per tenant/round races concurrently in 4-user stage.
                    barrier.wait(timeout=20)
                    shared=root+"shared_"+str(round_id)
                    unique=root+"user_"+str(index)+"_"+str(round_id)
                    for name,job in (("shared",shared),("unique",unique),("replay",unique)):
                        status,payload,ms=http("POST","/v1/jobs",token,json.dumps(
                            {"kind":"strategy_draft","request_key":job}).encode())
                        require("admission_status",status in (202,409))
                        require("admission_body",payload==({"status":"QUEUED"} if status==202 else {}))
                        if name=="unique":require("unique_committed",status==202)
                        if name=="replay":require("replay_conflict",status==409)
                        local.append((name,status,ms))
                        with guard:expected_jobs.add((tenant,job))
                with guard:http_rows.extend(local)
            http_start=time.perf_counter()
            with ThreadPoolExecutor(n) as pool:
                tasks=[pool.submit(user,i) for i in range(n)]
                for task in tasks:task.result(timeout=120)
            http_elapsed=time.perf_counter()-http_start
            require("connection_release_after_http",meter.evidence()["open_at_end"]==0)
            with http_lock:
                active,peak_http=http_inflight
            require("actual_concurrent_http_observed",active==0 and 2<=peak_http<=n)
            # At this phase barrier no workers have run; all admissions are
            # monotonic, hence exact queue peak for this workload.
            with pg.admin_connect(pg.DB) as db:
                actual=db.execute("""SELECT tenant_id::text,request_key::text,state
                    FROM snapshot_v1.queue_job WHERE left(request_key,%s)=%s""",(len(root),root)).fetchall()
                require("exact_admitted_rows",{(t,k) for t,k,s in actual}==expected_jobs and all(s=="PLANNED" for t,k,s in actual))
            planned=len(actual)
            status_counts={code:sum(s==code for _,s,_ in http_rows) for code in (200,202,404,409)}
            require("exact_commits",status_counts[202]==planned)
            require("exact_duplicate_conflicts",status_counts[409]==(n*3+max(0,n-2)*3))
            require("exact_request_count",len(http_rows)==n*12+(n//2)*3)
            claimed=[];worker_ms=[];work_barrier=Barrier(n)
            worker_active=0;worker_peak=0
            worker_counts={i:{"dispatch_calls":0,"claimed":0,"finished":0,"reviewed":0} for i in range(n)}
            def timed_worker(label,fn):
                nonlocal worker_active,worker_peak
                # Count real queue adapter calls from immediately before entry
                # until return, not slots, waits or artificially delayed jobs.
                with guard:
                    worker_active+=1;worker_peak=max(worker_peak,worker_active)
                start=time.perf_counter()
                try:return fn()
                finally:
                    elapsed=(time.perf_counter()-start)*1000
                    with guard:
                        worker_ms.append((label,elapsed))
                        worker_active-=1
            def worker(i):
                tenant=tenants[i%2];name="capacity_worker_"+str(i)
                # Synchronize initial dispatch attempt, outside active timing.
                # No fake sleep or delay inside measured work.
                work_barrier.wait(timeout=10)
                for _ in range(32):
                    with guard:worker_counts[i]["dispatch_calls"]+=1
                    batch=timed_worker("dispatch",lambda:queue.dispatch(tenant,"Okur",name,limit=1,seconds=60))
                    if not batch:break
                    for item in batch:
                        require("key_scope",item.key.startswith(root) and (tenant,item.key) in expected_jobs)
                        require("lease_generation",item.lease.generation==1)
                        with guard:worker_counts[i]["claimed"]+=1
                        digest=sha256((tenant+":"+item.key).encode()).hexdigest()
                        require("draft_finish",timed_worker("finish",lambda:
                            queue.finish(tenant,"Okur",item.key,name,item.lease.generation,digest)))
                        with guard:worker_counts[i]["finished"]+=1
                        # Separate reviewer identity and role; synthetic hash,
                        # not evidence of generated marketing quality.
                        require("independent_accept",timed_worker("review",lambda:
                            queue.accept(tenant,"Okur",item.key,"capacity_reviewer_"+str(i),digest)))
                        with guard:
                            worker_counts[i]["reviewed"]+=1;claimed.append((tenant,item.key))
                else:raise AssertionError("bounded_worker_loop")
            work_start=time.perf_counter()
            with ThreadPoolExecutor(n) as pool:
                tasks=[pool.submit(worker,i) for i in range(n)]
                for task in tasks:task.result(timeout=120)
            work_elapsed=time.perf_counter()-work_start
            require("disjoint_claims",len(claimed)==len(set(claimed))==planned and set(claimed)==expected_jobs)
            require("actual_worker_operations_overlap",worker_active==0 and 2<=worker_peak<=n)
            require("per_worker_counts",all(
                c["dispatch_calls"]==c["claimed"]+1 and c["claimed"]==c["finished"]==c["reviewed"]
                for c in worker_counts.values()))
            require("worker_totals",sum(c["claimed"] for c in worker_counts.values())==planned
                    and sum(c["dispatch_calls"] for c in worker_counts.values())==planned+n)

            with pg.admin_connect(pg.DB) as db:
                rows=db.execute("""SELECT j.tenant_id::text,j.request_key::text,j.state,j.generation,
                        array_agg(e.state ORDER BY e.revision),
                        extract(epoch FROM (min(e.observed_at) FILTER (WHERE e.state='RUNNING')-j.created_at))*1000
                        FROM snapshot_v1.queue_job j JOIN snapshot_v1.queue_event e
                          USING(tenant_id,subject,request_key)
                        WHERE left(j.request_key,%s)=%s
                        GROUP BY j.tenant_id,j.request_key,j.subject,j.state,j.generation,j.created_at""",(len(root),root)).fetchall()
                require("complete_queue_events",len(rows)==planned and all(
                    state=="ACCEPTED" and gen==1 and ev==["PLANNED","RUNNING","REVIEW_PENDING","ACCEPTED"]
                    for _,_,state,gen,ev,_ in rows))
                queue_lag=[float(lag) for *_,lag in rows]
            connections=meter.evidence();require("all_connections_closed",connections["open_at_end"]==0)
            # DB observer independently verifies no lingering runtime role backend.
            end=time.monotonic()+3
            while True:
                with pg.admin_connect(pg.DB) as db:
                    remaining=db.execute("SELECT count(*) FROM pg_stat_activity WHERE datname=%s AND usename=ANY(%s)",
                        (pg.DB,list(ConnectionFactories.__dataclass_fields__))).fetchone()[0]
                if remaining==0 or time.monotonic()>=end:break
                time.sleep(.05)
            require("db_backend_release",remaining==0)
            active_meter[0]=None
            return {"concurrent_users":n,"concurrent_worker_slots":n,"rounds_per_user":3,
                "http":{"requests":len(http_rows),"peak_actual_inflight":peak_http,"status_counts":status_counts,
                        "elapsed_seconds":round(http_elapsed,4),"requests_per_second":round(len(http_rows)/http_elapsed,3),
                        "by_operation":{label:summarize([ms for op,_,ms in http_rows if op==label])
                                        for label in sorted({op for op,_,_ in http_rows})}},
                "queue":{"exact_peak_planned":planned,"accepted":planned,
                         "remaining_scoped_nonterminal":sum(state!="ACCEPTED" for _,_,state,_,_,_ in rows),
                         "peak_actual_worker_operations":worker_peak,
                         "per_worker_counts":{str(i):c for i,c in sorted(worker_counts.items())},
                         "duplicate_claims":0,"elapsed_seconds":round(work_elapsed,4),
                         "accepted_jobs_per_second":round(planned/work_elapsed,3),"admission_to_dispatch":summarize(queue_lag),
                         "by_operation":{label:summarize([ms for op,ms in worker_ms if op==label])
                                         for label in sorted({op for op,_ in worker_ms})}},
                "db_connections":connections,"observed_db_backends_end":remaining,
                "unexpected_errors":0,"cross_tenant_disclosures":0}
        try:
            evidence.append(phase(2));evidence.append(phase(4))
        finally:
            server.shutdown();server_thread.join(10)
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"fixture":"canonical_002_018_synthetic",
        "process_peak_rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "provider_calls":0,"actual_spend":0,"checks":"PASS","phases":evidence},sort_keys=True))
if __name__=="__main__":main()
