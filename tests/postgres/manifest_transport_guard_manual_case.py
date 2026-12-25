"""Fixture-only unmanaged compatibility: preserve the actual canonical manual A14 path,
run its existing synthetic callback through literal loopback TLS, with shared deny installed.
"""
import os,json,socket,ssl,threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler,HTTPServer
import w07_service_harness as pg
import customer_run_case as customer
import role_provider_055 as rp
from internal.skills import deepseek_strategy_transport as ds

def safety():
    assert rp.FRESH and customer.ON and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_TRANSPORT_GUARD_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1','smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert ds.HOST=='api.deepseek.com' and {x[4][0] for x in socket.getaddrinfo(ds.HOST,443,type=socket.SOCK_STREAM)}=={'127.0.0.1'}

def install(admin,expect):
    safety()
    mig=Path(__file__).resolve().parents[2]/'internal/db'
    with admin() as c:
        missing=lambda tab:c.execute("SELECT to_regclass(%s) IS NULL",('snapshot_v1.'+tab,)).fetchone()[0]
        roles=tuple(n for n in ('customer_strategy_manifest_gate','customer_strategy_manifest_a02_gate','customer_strategy_manifest_a13_owner','customer_strategy_manifest_a13_gate','customer_strategy_manifest_a14_gate') if c.execute("SELECT NOT EXISTS(SELECT FROM pg_roles WHERE rolname=%s)",(n,)).fetchone()[0])
        if roles:customer._logins(c,roles)
        def snapshot():
            return c.execute("SELECT (SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,subject,job_id) FROM snapshot_v1.production_dispatch x),(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,subject,job_id) FROM snapshot_v1.deepseek_dispatch_binding x),(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,subject,job_id) FROM snapshot_v1.deepseek_presend x)").fetchone()
        prior=snapshot()
        # Manual A13 has already genuinely completed and supplied its accepted legacy lineage.
        # Adding these metadata-only overlays now does not manufacture or upgrade its receipt.
        for table,name in (('customer_strategy_manifest','customer_strategy_manifest_v1'),('ga4_live_credential','ga4_answer_stream_v1'),('ga4_live_setup_proof','ga4_setup_proof_v1'),('customer_strategy_manifest_a01_prepared','customer_strategy_manifest_a01_derivation'),('customer_strategy_manifest_a02_plan','customer_strategy_manifest_a02_derivation'),('customer_strategy_manifest_a13_plan','customer_strategy_manifest_a13_derivation'),('customer_strategy_manifest_a14_plan','customer_strategy_manifest_a14_hold_bridge')):
            if missing(table):c.execute((mig/(name+'.proposal.sql')).read_text(),prepare=False);c.commit()
        expect('manual_guard_no_manifest_or_stage_plan',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a01_prepared),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a02_plan),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a13_plan),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a14_plan)").fetchone(),(0,0,0,0,0))
        up=(mig/'customer_strategy_manifest_transport_deny.proposal.sql').read_text()
        down=(mig/'customer_strategy_manifest_transport_deny_down.proposal.sql').read_text()
        c.execute(up,prepare=False);c.commit()
        expect('manual_guard_catalog_verified',c.execute("SELECT snapshot_v1.manifest_transport_catalog()").fetchone()[0],True)
        c.execute(down,prepare=False);c.commit()
        expect('manual_guard_empty_rollback_removed_objects',c.execute("SELECT to_regprocedure('snapshot_v1.manifest_transport_identity(text,text,text)') IS NULL,NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgname='zz_manifest_transport_deny')").fetchone(),(True,True))
        c.execute(up,prepare=False);c.commit()
        expect('manual_guard_reapplied_preserved_existing_manual_records',snapshot(),prior)

def manual_tick(actual,synthetic_send,admin,expect,tenant,subject,jobid):
    safety()
    seen={'handshakes':0,'bodies':0}
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(os.environ['GM_PROVIDER_CERT'],os.environ['GM_PROVIDER_KEY'])
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_POST(self):
            assert self.headers.get('Authorization')=='Bearer '+rp.KEY
            body=self.rfile.read(int(self.headers['Content-Length']));seen['bodies']+=1
            old=json.loads(synthetic_send(body,'sk-synthetic-never-sent-a01',10))
            raw=json.dumps({'id':old['id'],'model':ds.MODEL,'choices':[{'index':0,'finish_reason':'stop','message':{'role':'assistant','content':old['output'][0]['content'][0]['text']}}],'usage':{'prompt_tokens':10,'completion_tokens':5,'total_tokens':15}}).encode()
            self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    class Server(HTTPServer):
        def get_request(self):
            raw,address=self.socket.accept();raw.settimeout(10);secure=context.wrap_socket(raw,server_side=True);seen['handshakes']+=1;return secure,address
        def handle_error(self,*_):pass
    server=Server(('127.0.0.1',443),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    saved,ds._send=ds._send,rp.REAL_SEND
    try:
        with admin() as c:expect('manual_guard_catalog_still_exact',c.execute("SELECT snapshot_v1.manifest_transport_catalog()").fetchone()[0],True)
        result=actual.tick()
        expect('manual_A14_actual_loopback_TLS_single_body',seen,{'handshakes':1,'bodies':1})
    finally:ds._send=saved;server.shutdown();server.server_close()
    with admin() as c:
        expect('manual_A14_canonical_dispatch_binding_presend',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s AND job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_dispatch_binding WHERE tenant_id=%s AND subject=%s AND job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE tenant_id=%s AND subject=%s AND job_id=%s)",(tenant,subject,jobid)*3).fetchone(),(1,1,1))
        expect('manual_A14_no_managed_manifest',c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_manifest").fetchone()[0],0)
    print(json.dumps(dict(manifest_transport_manual_pg16=True,role='A14',tls_handshakes=1,local_synthetic_bodies=1,external_provider_calls=0,managed_authorization=False)),flush=True)
    return result
