"""Actual localhost WSGI + PostgreSQL composition, synthetic IdP only."""
import http.client,json,os,sys
from pathlib import Path
from threading import Thread
from urllib.parse import quote
from wsgiref.simple_server import make_server,WSGIRequestHandler
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.auth.session import VerifiedIdentity
from internal.db.migration_authority import migrate


class Quiet(WSGIRequestHandler):
    def log_message(self,*_args):pass


def main():
    pg.ROLES.update(queue_runtime="synthetic_queue_runtime",queue_reviewer="synthetic_queue_reviewer",
                    session_resolver="synthetic_session_resolver",session_issuer="synthetic_session_issuer",
                    session_revoker="synthetic_session_revoker")
    pg.ensure_roles_and_database()
    def conn(role):return pg.connect(role,pg.ROLES[role])
    with conn("snapshot_owner") as owner:migrate(owner,expected_database=pg.DB)
    pg.seed()
    for tenant in ("Lale","Çam"):
        with conn("snapshot_seed") as db:
            pg.bind(db,tenant)
            db.execute("INSERT INTO snapshot_v1.queue_grant VALUES (%s,'Okur',true,statement_timestamp()+interval '1 hour')",(tenant,))
    def factory(role):return lambda:conn(role)
    factories=ConnectionFactories(**{role:factory(role) for role in ConnectionFactories.__dataclass_fields__})
    ready=[False];origin="https://panel.example.invalid"
    runtime=CustomerRuntime(factories,expected_database=pg.DB,allowed_origin=origin,
                            identity_provider_ready=lambda:ready[0],snapshot_clock=lambda:1000)
    checks=[]
    def expect(name,value,expected):
        if value!=expected:raise AssertionError(name)
        checks.append(name)
    with make_server("127.0.0.1",0,runtime,handler_class=Quiet) as server:
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        def request(method,path,token=None,body=None,headers=None):
            headers=dict(headers or {})
            if token:headers["Authorization"]="Bearer "+token
            if body is not None:headers["Content-Type"]="application/json"
            client=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=8)
            try:
                client.request(method,path,body=body,headers=headers)
                res=client.getresponse()
                if res.getheader("Cache-Control")!="no-store" or "frame-ancestors 'none'" not in res.getheader("Content-Security-Policy",""):
                    raise AssertionError("security_headers")
                payload=res.read()
                if res.getheader("Content-Type","").startswith("application/json"):payload=json.loads(payload)
                return res.status,payload
            finally:client.close()
        try:
            expect("health",request("GET","/health"),(200,{"status":"OK"}))
            expect("unconfigured_idp_readiness",request("GET","/ready"),(503,{}))
            lale=VerifiedIdentity("Lale","Okur",True);cam=VerifiedIdentity("Çam","Okur",True)
            expect("unconfigured_idp_no_issue",runtime.issue_verified_session(lale),None)
            ready[0]=True # Synthetic IdP fixture only; no real provider exists.
            expect("configured_fixture_ready",request("GET","/ready"),(200,{"status":"READY"}))
            # Actual readiness must reject any accidental direct relation privilege,
            # sibling routine execute, or insecure security-definer settings.
            for label,grant,revoke in (
                ("membership_column","GRANT SELECT(subject) ON snapshot_v1.membership TO session_resolver",
                 "REVOKE SELECT(subject) ON snapshot_v1.membership FROM session_resolver"),
                ("queue_grant_table","GRANT SELECT ON snapshot_v1.queue_grant TO session_issuer",
                 "REVOKE SELECT ON snapshot_v1.queue_grant FROM session_issuer"),
                ("foreign_key_reference","GRANT REFERENCES(subject) ON snapshot_v1.membership TO session_revoker",
                 "REVOKE REFERENCES(subject) ON snapshot_v1.membership FROM session_revoker"),
                ("trigger","GRANT TRIGGER ON snapshot_v1.queue_job TO session_resolver",
                 "REVOKE TRIGGER ON snapshot_v1.queue_job FROM session_resolver"),
                ("extra_execute","GRANT EXECUTE ON FUNCTION snapshot_v1.revoke_customer_session(bytea,text,text) TO session_resolver",
                 "REVOKE EXECUTE ON FUNCTION snapshot_v1.revoke_customer_session(bytea,text,text) FROM session_resolver"),
                ("function_path","ALTER FUNCTION snapshot_v1.resolve_customer_session(bytea) SET search_path=public,pg_catalog",
                 "ALTER FUNCTION snapshot_v1.resolve_customer_session(bytea) SET search_path=pg_catalog,pg_temp"),
            ):
                with conn("snapshot_owner") as db:db.execute(grant)
                try:expect(label+"_readiness_denied",request("GET","/ready"),(503,{}))
                finally:
                    with conn("snapshot_owner") as db:db.execute(revoke)
                expect(label+"_readiness_restored",request("GET","/ready"),(200,{"status":"READY"}))
            token=runtime.issue_verified_session(lale);other=runtime.issue_verified_session(cam)
            expect("valid_synthetic_sessions",type(token) is str and type(other) is str and token!=other,True)
            path="/v1/snapshots/"+quote("özet")+"/versions/1"
            expect("verified_tenant_lale",request("GET",path,token),(200,{"name":"özet","version":1,"total":12}))
            expect("verified_tenant_cam",request("GET",path,other),(200,{"name":"özet","version":1,"total":37}))
            expect("cross_tenant_read_denied",request("GET","/v1/snapshots/"+quote("yalnız")+"/versions/1",token),(404,{}))
            expect("no_session",request("GET",path),(401,{}))
            expect("spoofed_identity",request("GET",path,token,headers={"X-Tenant":"Cam"}),(400,{}))
            job=b'{"kind":"strategy_draft","request_key":"runtime"}'
            expect("durable_queue_commit",request("POST","/v1/jobs",token,body=job),(202,{"status":"QUEUED"}))
            expect("durable_queue_duplicate",request("POST","/v1/jobs",token,body=job),(409,{}))
            expect("same_key_other_tenant",request("POST","/v1/jobs",other,body=job),(202,{"status":"QUEUED"}))
            with conn("queue_runtime") as db:
                pg.bind(db,"Lale")
                expect("tenant_queue_persisted",db.execute("SELECT state,revision FROM snapshot_v1.queue_job WHERE request_key='runtime'").fetchall(),[("PLANNED",0)])
                expect("tenant_event_persisted",db.execute("SELECT state,revision FROM snapshot_v1.queue_event WHERE request_key='runtime'").fetchall(),[("PLANNED",0)])
            with conn("snapshot_revoke") as db:
                pg.bind(db,"Lale")
                db.execute("UPDATE snapshot_v1.queue_grant SET active=false WHERE subject='Okur'")
            expect("queue_grant_revoked",request("POST","/v1/jobs",token,body=b'{"kind":"strategy_draft","request_key":"after"}'),(403,{}))
            expect("queue_grant_does_not_revoke_read",request("GET",path,token)[0],200)
            with conn("snapshot_revoke") as db:
                pg.bind(db,"Lale")
                db.execute("UPDATE snapshot_v1.read_grant SET active=false WHERE subject='Okur'")
            expect("snapshot_grant_revoked",request("GET",path,token),(403,{}))
            expect("revoke_verified_session",runtime.revoke_verified_session(cam,other),True)
            expect("revoked_session_denied",request("GET",path,other),(401,{}))
            for route,fragment in (("/customer/",b"customer-root"),("/customer/main.mjs",b"smartonVerifiedSessionProvider"),
                                  ("/customer/panel.mjs",b"mountCustomerPanel"),("/customer/locale.mjs",b"chooseLocale"),
                                  ("/customer/api.mjs",b"createCustomerClient"),("/customer/panel.css",b".shell")):
                status,content=request("GET",route)
                expect("static_"+route,status==200 and fragment in content,True)
            expect("arbitrary_file_denied",request("GET","/customer/../../AGENTS.md")[0],404)
            expect("no_public_login_endpoint",request("POST","/v1/sessions",body=b'{}')[0],404)
            expect("cross_origin_denied",request("GET","/customer/",headers={"Origin":"https://evil.invalid"})[0],403)
            ready[0]=False
            expect("idp_outage_readiness",request("GET","/ready"),(503,{}))
        finally:
            server.shutdown();thread.join(10)
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"failed":[],"checks":checks}))
if __name__=="__main__":main()
