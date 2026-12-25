"""Disposable only: actual A01/A13 canonical consumed record under mapping corruption,
then shared denial at both SQL mutation seams and literal-local TLS before bytes.
No real provider credential, no provider body, no grant minted by this fixture.
"""
import os,json,socket,ssl,threading,time
from pathlib import Path
from http.server import BaseHTTPRequestHandler,HTTPServer
import psycopg
import w07_service_harness as pg
import customer_run_case as customer
import role_provider_055 as rp
from internal.skills import deepseek_strategy_transport as ds

def run(stage,factory,admin,key,repo,request,payload_sha):
    assert stage in ('A01','A13') and rp.FRESH and customer.ON and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_TRANSPORT_GUARD_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1','smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert ds.HOST=='api.deepseek.com' and {x[4][0] for x in socket.getaddrinfo(ds.HOST,443,type=socket.SOCK_STREAM)}=={'127.0.0.1'}
    checks=[]
    def check(name,value,expected=True):
        assert value==expected,(name,value,expected)
        checks.append(name)
    def count():
        with admin() as c:return c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_dispatch_binding WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(key.job_id,)*3).fetchone()
    def call_dispatch(presend):
        with factory('role_attempt_runtime')() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(key.tenant,key.worker_actor))
            try:r=c.execute("SELECT * FROM snapshot_v1.deepseek_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",(key.tenant,key.subject,key.job_id,key.worker_actor,key.lease_generation,request.request_sha256,payload_sha,presend)).fetchall();c.commit();return r
            except psycopg.errors.InsufficientPrivilege as exc:c.rollback();return exc.diag.message_primary
    mig=Path(__file__).resolve().parents[2]/'internal/db'
    # Install the other exact reviewed stage overlays solely to rehearse the combined topology.
    # They have no plans or approvals in this case. Never mint new source or result consent.
    with admin() as c:
        missing=lambda table:c.execute("SELECT to_regclass(%s) IS NULL",('snapshot_v1.'+table,)).fetchone()[0]
        names=('customer_strategy_manifest_a02_gate','customer_strategy_manifest_a13_owner','customer_strategy_manifest_a13_gate','customer_strategy_manifest_a14_gate')
        roles=tuple(n for n in names if c.execute("SELECT NOT EXISTS(SELECT FROM pg_roles WHERE rolname=%s)",(n,)).fetchone()[0])
        if roles:customer._logins(c,roles)
        for table,name in (('ga4_live_credential','ga4_answer_stream_v1'),('ga4_live_setup_proof','ga4_setup_proof_v1'),('customer_strategy_manifest_a01_prepared','customer_strategy_manifest_a01_derivation'),('customer_strategy_manifest_a02_plan','customer_strategy_manifest_a02_derivation'),('customer_strategy_manifest_a13_plan','customer_strategy_manifest_a13_derivation'),('customer_strategy_manifest_a14_plan','customer_strategy_manifest_a14_hold_bridge')):
            if missing(table):c.execute((mig/(name+'.proposal.sql')).read_text(),prepare=False);c.commit()
    check('no_dispatch_before_guard_test',count(),(0,0,0))
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute("CREATE TEMP TABLE kept_transport_mapping AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(key.tenant,key.subject,key.job_id))
        c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(key.tenant,key.subject,key.job_id));c.commit()
        check('actual_mapping_missing',c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_run_job WHERE job_key=%s",(key.job_id,)).fetchone()[0],0)
        # Deliberately reproduce the privileged-corruption gap in old mapping-only stops:
        # actual canonical consume only, no credential resolution/TLS/body; then guard stale record.
        permit=repo.consume_dispatch(request,payload_sha)
        check('old_mapping_only_consume_stale_record',isinstance(permit,ds.DeepSeekDispatchPermit))
        check('actual_stale_dispatch_and_binding_no_presend',count(),(1,1,0))
        up=(mig/'customer_strategy_manifest_transport_deny.proposal.sql').read_text()
        down=(mig/'customer_strategy_manifest_transport_deny_down.proposal.sql').read_text()
        c.execute(up,prepare=False);c.commit()
        check('exact_catalog_pins',c.execute("SELECT snapshot_v1.manifest_transport_catalog()").fetchone()[0])
        check('no_direct_identity_or_guard_acl',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_transport_identity(text,text,text)','EXECUTE'),NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_transport_deny()','EXECUTE'),NOT has_table_privilege('role_attempt_runtime','snapshot_v1.customer_strategy_manifest_a01_prepared','SELECT')").fetchone(),(True,True,True))
        # Use a strictly temporary fixture-only private metadata probe. No direct table access
        # or provider authorization; remove before canonical calls.
        c.execute("""CREATE FUNCTION snapshot_v1.manifest_transport_fixture_probe(t text,s text,j text) RETURNS text
          LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ BEGIN
          IF session_user<>'role_attempt_runtime' THEN RETURN NULL;END IF;
          RETURN snapshot_v1.manifest_transport_identity(t,s,j);END;$$;
          ALTER FUNCTION snapshot_v1.manifest_transport_fixture_probe(text,text,text) OWNER TO snapshot_owner;
          REVOKE ALL ON FUNCTION snapshot_v1.manifest_transport_fixture_probe(text,text,text) FROM PUBLIC;
          GRANT EXECUTE ON FUNCTION snapshot_v1.manifest_transport_fixture_probe(text,text,text) TO role_attempt_runtime""",prepare=False);c.commit()
        def probe(job):
            with factory('role_attempt_runtime')() as q:
                q.execute("SELECT set_config('smarton.tenant',%s,true)",(key.tenant,))
                return q.execute("SELECT snapshot_v1.manifest_transport_fixture_probe(%s,%s,%s)",(key.tenant,key.subject,job)).fetchone()[0]
        check('immutable_identity_without_mapping',probe(key.job_id),'A01_PREPARED' if stage=='A01' else 'A13_PLAN')
        other=customer._run['jobs']['A02']
        check('mapped_preplan_fallback',probe(other),'MAPPED')
        c.execute("CREATE TEMP TABLE kept_preplan_mapping AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE job_key=%s",(other,))
        c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE job_key=%s",(other,));c.commit()
        check('deterministic_manifest_preplan_without_mapping',probe(other),'MANIFEST_STAGE_KEY')
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM kept_preplan_mapping");c.commit()
        c.execute("DROP FUNCTION snapshot_v1.manifest_transport_fixture_probe(text,text,text)");c.commit()
        check('direct_consume_missing_mapping_denied',call_dispatch(False),'manifest transport send remains disabled')
        check('stale_consumed_reverify_missing_mapping_denied',call_dispatch(True),'manifest transport send remains disabled')
        check('stale_record_unchanged_no_presend',count(),(1,1,0))
        # Literal loopback TLS, using the actual transport's post-handshake callback and canonical reverify.
        seen={'handshakes':0,'bodies':0,'checks':0}
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(os.environ['GM_PROVIDER_CERT'],os.environ['GM_PROVIDER_KEY'])
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']));seen['bodies']+=1
                self.send_response(500);self.send_header('Content-Length','0');self.end_headers()
        class Server(HTTPServer):
            def get_request(self):
                raw,address=self.socket.accept();raw.settimeout(10);secure=context.wrap_socket(raw,server_side=True);seen['handshakes']+=1;return secure,address
            def handle_error(self,*_):pass
        server=Server(('127.0.0.1',443),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        saved,ds._send=ds._send,rp.REAL_SEND
        try:
            def reverify(req,digest):
                seen['checks']+=1
                until=time.monotonic()+3
                while not seen['handshakes'] and time.monotonic()<until:time.sleep(.01)
                check('literal_TLS_connected_before_authority_recheck',(seen['handshakes'],seen['bodies']),(1,0))
                check('actual_TLS_reverify_denied',call_dispatch(True),'manifest transport send remains disabled')
                return None
            def usage(*_):raise AssertionError('usage impossible')
            transport=ds.DeepSeekStrategyTransport(lambda *_:permit,reverify,lambda *_:'sk-fixture-only-never-sent',usage,lambda body,model,config:ds.TokenCountEvidence(ds._sha(body),config,permit.tokenizer_sha256,100),True,time.time)
            check('literal_TLS_NOT_SENT',transport(request).outcome,'NOT_SENT')
            check('literal_TLS_one_recheck_zero_body',seen,{'handshakes':1,'bodies':0,'checks':1})
        finally:ds._send=saved;server.shutdown();server.server_close()
        check('no_presend_after_TLS',count(),(1,1,0))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM kept_transport_mapping");c.commit()
        check('restored_old_stage_stop_intact',call_dispatch(False),'manifest '+stage+' send remains disabled')
        try:c.execute(down,prepare=False)
        except psycopg.errors.RaiseException as exc:check('populated_rollback_refused',exc.diag.message_primary,'manifest transport authority evidence exists');c.rollback()
        else:raise AssertionError('populated rollback allowed')
        # Synthetic cleanup only, never a production cleanup path. Original stage case reports zero dispatch.
        c.execute('DELETE FROM snapshot_v1.deepseek_dispatch_binding WHERE job_id=%s',(key.job_id,))
        c.execute('DELETE FROM snapshot_v1.production_dispatch WHERE job_id=%s',(key.job_id,));c.commit()
        check('fixture_cleanup_no_dispatch_or_presend',count(),(0,0,0))
    print(json.dumps(dict(manifest_transport_guard_pg16=True,stage=stage,passed=len(checks),checks=checks,stale_canonical_consumed_rows=1,tls_handshakes=1,tls_bodies=0,external_provider_calls=0,presend_rows=0,dispatch_rows=0,managed_authorization=False)),flush=True)
