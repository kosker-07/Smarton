"""Actual DB-issued isolated fixture permit + actual TLS loopback.
No canonical dispatch, provider usage receipt, or customer-draft acceptance."""
from dataclasses import asdict
from hashlib import sha256
import http.server,json,ssl,subprocess,threading
from pathlib import Path
from tempfile import TemporaryDirectory
from psycopg.types.json import Jsonb
from internal.skills.deepseek_manifest_fixture_transport import (FixtureScope,FixtureLoopbackPermit,ManifestA01FixtureTransport,FIXTURE_BEARER,FIXTURE_HOST,FIXTURE_PORT)
from internal.skills.deepseek_strategy_transport import TokenCountEvidence,_payload,_sha,MODEL
from internal.skills.role_execution import Usage
from internal.skills.role_artifact_output import normalize_role_artifact
import customer_run_case as customer

def run(factory,admin,tenant,subject,root,key,request,execution,commit,policy,scenario,base_checks):
    checks=[]
    def check(name,actual,wanted):
        assert actual==wanted,(name,actual,wanted)
        checks.append(name)
    transport_role='customer_strategy_a01_fixture_transport';review_role='customer_strategy_a01_fixture_reviewer'
    def call(role,statement,args):
        with factory(role)() as c:
            row=c.execute(statement,args).fetchone()[0];c.commit();return row
    def issue(presend=False,t=tenant,s=subject,k=root,j=key.job_id,rh=request.request_sha256,ph=execution['provider']['payload_sha256']):
        return call(transport_role,'SELECT snapshot_v1.issue_fixture_a01_permit(%s,%s,%s,%s,%s,%s,%s)',(t,s,k,j,rh,ph,presend))
    def accept(digest):
        return call(review_role,'SELECT snapshot_v1.accept_fixture_a01_result(%s,%s,%s,%s,%s)',(tenant,subject,root,key.job_id,digest))
    def revoke():
        return call('customer_strategy_limit_admin','SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(subject,root))
    def restore_revocation():
        with admin() as c:c.execute('DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)',(tenant,subject,root));c.commit()
    with admin() as c:
        customer._logins(c,(transport_role,review_role))
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_a01_fixture.proposal.sql').read_text(),prepare=False);c.commit()
        reviewer=c.execute("SELECT subject FROM snapshot_v1.membership WHERE tenant_id=%s AND member_role='artifact_reviewer_A15' AND active",(tenant,)).fetchone()[0]
    check('fixture_default_off_without_permission',issue(),None)
    with TemporaryDirectory() as td:
        cert=Path(td)/'cert.pem';private=Path(td)/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(private),'-out',str(cert),'-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        pem=cert.read_text();pin=sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        scope=FixtureScope('smarton_w07_service',tenant,subject,root,key.job_id,commit,pin)
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(tenant,subject))
            c.execute("INSERT INTO snapshot_v1.customer_strategy_a01_fixture_permission(tenant_id,subject,request_key,job_id,reviewer_actor,plan_sha,tls_peer_sha,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))",(tenant,subject,root,key.job_id,reviewer,commit,pin,request.deadline));c.commit()
        check('fixture_wrong_run_denied',issue(k='a'*48),None)
        check('fixture_wrong_tenant_denied',issue(t='Çam'),None)
        check('fixture_wrong_payload_denied',issue(ph='0'*64),None)
        check('fixture_presend_without_consume_denied',issue(True),None)
        with factory(transport_role)() as c:
            check('fixture_transport_has_no_normal_provider_or_key_resolver',c.execute("SELECT NOT has_function_privilege(current_user,'snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','EXECUTE'),NOT has_function_privilege(current_user,'snapshot_v1.resolve_deepseek_key_cipher(text,text,text,text,bigint,text,text)','EXECUTE'),NOT has_table_privilege(current_user,'snapshot_v1.deepseek_vault','SELECT'),NOT has_function_privilege(current_user,'snapshot_v1.accept_fixture_a01_result(text,text,text,text,text)','EXECUTE')").fetchone(),(True,True,True,True))
        with factory(review_role)() as c:
            check('independent_fixture_reviewer_cannot_issue_permit',c.execute("SELECT NOT has_function_privilege(current_user,'snapshot_v1.issue_fixture_a01_permit(text,text,text,text,text,text,boolean)','EXECUTE'),NOT has_function_privilege(current_user,'snapshot_v1.record_fixture_a01_result(text,text,text,text,jsonb)','EXECUTE')").fetchone(),(True,True))
        with admin() as c:
            c.execute("UPDATE snapshot_v1.deepseek_execution_configuration SET active=false WHERE tenant_id=%s",(tenant,));c.commit()
        check('fixture_current_configuration_revoked_denied',issue(),None)
        with admin() as c:
            c.execute("UPDATE snapshot_v1.deepseek_execution_configuration SET active=true WHERE tenant_id=%s",(tenant,));c.commit()
            receipt=c.execute("SELECT receipt_id FROM snapshot_v1.a01_public_approval WHERE tenant_id=%s AND subject=%s ORDER BY receipt_id LIMIT 1",(tenant,subject)).fetchone()[0]
            c.execute("INSERT INTO snapshot_v1.a01_public_revocation(tenant_id,subject,receipt_id) VALUES(%s,%s,%s)",(tenant,subject,receipt));c.commit()
        check('fixture_current_source_revoked_denied',issue(),None)
        def restore_source():
            with admin() as c:c.execute("DELETE FROM snapshot_v1.a01_public_revocation WHERE tenant_id=%s AND subject=%s AND receipt_id=%s",(tenant,subject,receipt));c.commit()
        restore_source()
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            c.execute('UPDATE snapshot_v1.deepseek_vault SET generation=generation+1 WHERE tenant_id=%s',(tenant,));c.commit()
        check('fixture_current_key_rotation_denied',issue(),None)
        with admin() as c:
            c.execute('SET session_replication_role=replica');c.execute('UPDATE snapshot_v1.deepseek_vault SET generation=generation-1 WHERE tenant_id=%s',(tenant,));c.commit()
            c.execute("INSERT INTO snapshot_v1.customer_strategy_run_policy SELECT tenant_id,version+1,max_minutes,set_by,set_at,valid_until FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s",(tenant,));c.commit()
        check('fixture_current_policy_replaced_denied',issue(),None)
        with admin() as c:c.execute("DELETE FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s AND version=2",(tenant,));c.commit()
        check('fixture_owner_manifest_revocation_registered',revoke(),True)
        check('fixture_revoked_manifest_consume_denied',issue(),None);restore_revocation()
        with admin() as c:check('no_diagnostic_receipts_after_denials',c.execute('SELECT count(*) FROM snapshot_v1.customer_strategy_a01_fixture_event').fetchone()[0],0)
        received=[]
        refs=request.evidence
        reply={'result_schema_version':2,'status':'DRAFT','evidence_ids':[x.artifact_id for x in refs],
            'proposed_actions':[{'action':'draft_competitor_profile','artifact_hash':None}],'artifact_hashes':[],'confidence':0.75,'blockers':[],'next_task_proposals':[],
            'artifact':{'kind':'A01_competitor_profile','items':[
              {'classification':'public_content','title':{'tr':'Kurgusal içerik','en':'Fictional content'},'interpretation':{'tr':'Kamusal kurgusal örnek.','en':'Fictional public example.'},'evidence_ids':[refs[0].artifact_id]},
              {'classification':'observed_ad','title':{'tr':'Kurgusal reklam','en':'Fictional ad'},'interpretation':{'tr':'Kurgusal gözlem.','en':'Fictional observation.'},'evidence_ids':[refs[1].artifact_id]}],
              'limitations':[{'tr':'Sadece kurgusal test.','en':'Fictional test only.'}]}}
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                body=self.rfile.read(int(self.headers['Content-Length']))
                received.append((self.path,self.headers.get('Authorization'),body,self.connection.version()))
                raw=json.dumps({'id':'fictional-a01-db-permit','model':MODEL,'choices':[{'index':0,'finish_reason':'stop','message':{'role':'assistant','content':json.dumps(reply)}}],'usage':{'prompt_tokens':10,'completion_tokens':5,'total_tokens':15}}).encode()
                self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)+(50 if scenario=='short-after-presend' else 0)));self.send_header('Connection','close');self.end_headers();self.wfile.write(raw)
        server=http.server.ThreadingHTTPServer((FIXTURE_HOST,FIXTURE_PORT),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(cert,private)
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        def typed(p):
            if p is None:return None
            return FixtureLoopbackPermit(FixtureScope(**p['scope']),p['request_sha256'],p['payload_sha256'],p['configuration_sha256'],p['deadline'],p['approved_input_tokens'],p['owner_cap_microusd'],tuple(p['evidence_sha256']),p['tokenizer_sha256'],p['pricing_sha256'],p['mode'])
        def consume(req,digest):
            p=typed(issue(rh=req.request_sha256,ph=digest))
            check('actual_db_fixture_consume',p is not None and p.scope==scope,True)
            if scenario=='revoke-before-presend':check('owner_revokes_after_fixture_consume',revoke(),True)
            return p
        def presend(req,digest):
            p=typed(issue(True,rh=req.request_sha256,ph=digest))
            check('actual_db_fixture_presend_expected',p is not None,scenario!='revoke-before-presend')
            return p
        usage_error=[]
        def usage(e):
            try:
                ok=call(transport_role,'SELECT snapshot_v1.record_fixture_a01_result(%s,%s,%s,%s,%s)',(tenant,subject,root,key.job_id,Jsonb(asdict(e))))
                check('actual_db_fixture_result_receipt',ok,True)
                return Usage(e.input_tokens,e.output_tokens,e.upper_bound_microusd)
            except Exception as exc:
                usage_error.append((type(exc).__name__,getattr(exc,'sqlstate',None),getattr(getattr(exc,'diag',None),'message_primary',None)))
                raise
        def count(body,model,config):return TokenCountEvidence(_sha(body),config,next(iter(tokenizers)),100)
        with admin() as c:tokenizers={c.execute('SELECT tokenizer_sha256 FROM snapshot_v1.deepseek_execution_configuration WHERE tenant_id=%s',(tenant,)).fetchone()[0]}
        try:
            result=ManifestA01FixtureTransport(scope,pem,consume,presend,usage,count,enabled=True)(request)
        finally:server.shutdown();thread.join(5);server.server_close()
        if scenario=='positive':
            if result.outcome!='COMPLETE':
                with admin() as c:print(json.dumps({'fixture_diagnostic':True,'checks':checks,'received_count':len(received),'event_kinds':[x[0] for x in c.execute('SELECT kind FROM snapshot_v1.customer_strategy_a01_fixture_event ORDER BY kind')],'usage_error':usage_error}),flush=True)
            check('actual_fixture_tls_completed',result.outcome,'COMPLETE')
            check('actual_fixture_tls_exact_one_http_request',len(received),1)
            check('actual_fixture_tls_path_synthetic_bearer_exact_payload',received[0][:3],('/chat/completions','Bearer '+FIXTURE_BEARER,_payload(request)))
            check('actual_fixture_tls_protocol',received[0][3] in ('TLSv1.2','TLSv1.3'),True)
            normalized=normalize_role_artifact(result.raw_reply,policy,route=request.route,usage=result.usage)
            check('actual_normalized_fictional_A01_draft_only',(normalized['artifact']['kind'],normalized['execution_authorized'],normalized['artifact_state']),('A01_competitor_profile',False,'DRAFT_REVIEW_REQUIRED'))
            check('fixture_consume_replay_denied',issue(),None)
            check('fixture_presend_replay_denied',issue(True),None)
            with admin() as c:result_digest=c.execute("SELECT digest FROM snapshot_v1.customer_strategy_a01_fixture_event WHERE kind='RESULT'").fetchone()[0]
            check('fixture_reviewer_wrong_digest_denied',accept('0'*64),False)
            with admin() as c:c.execute("INSERT INTO snapshot_v1.a01_public_revocation(tenant_id,subject,receipt_id) VALUES(%s,%s,%s)",(tenant,subject,receipt));c.commit()
            check('fixture_accept_source_revoked_denied',accept(result_digest),False);restore_source()
            check('fixture_owner_revokes_after_result',revoke(),True)
            check('fixture_accept_manifest_revoked_denied',accept(result_digest),False);restore_revocation()
            check('actual_independent_fixture_reviewer_accepts_receipt',accept(result_digest),True)
            check('fixture_accept_replay_denied',accept(result_digest),False)
            expected_events=['ACCEPTED','CONSUMED','PRESEND','RESULT']
        elif scenario=='short-after-presend':
            check('actual_short_response_after_tls_write_unknown',result.outcome,'UNKNOWN')
            check('actual_unknown_one_http_request',len(received),1)
            check('owner_revokes_after_unknown',revoke(),True)
            def mark_unknown():
                return call(transport_role,'SELECT snapshot_v1.mark_fixture_a01_unknown(%s,%s,%s,%s,%s,%s)',(tenant,subject,root,key.job_id,request.request_sha256,execution['provider']['payload_sha256']))
            check('actual_terminal_unknown_persisted_even_revoked',mark_unknown(),True)
            check('terminal_unknown_mark_replay_denied',mark_unknown(),False)
            check('unknown_consume_retry_denied',issue(),None)
            check('unknown_presend_retry_denied',issue(True),None)
            check('unknown_accept_denied',accept('0'*64),False)
            restore_revocation()
            with admin() as c:
                check('terminal_unknown_even_while_rights_current',c.execute("SELECT lease_until>clock_timestamp()+interval '1 second',NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked WHERE tenant_id=%s AND subject=%s AND request_key=%s) FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,root,tenant,subject,key.job_id)).fetchone(),(True,True))
            check('unknown_cannot_reconsume_after_right_restored',issue(),None)
            check('unknown_cannot_reverify_after_right_restored',issue(True),None)
            with admin() as c:prior=c.execute("SELECT data FROM snapshot_v1.customer_strategy_a01_fixture_event WHERE kind='PRESEND'").fetchone()[0]
            # Exact original permit metadata, plausible usage and fake response hashes; terminal UNKNOWN, not a mismatched config, must refuse it.
            fake={'request_sha256':prior['request_sha256'],'payload_sha256':prior['payload_sha256'],'response_id_sha256':'0'*64,'response_sha256':'1'*64,'reply_sha256':'2'*64,'model':MODEL,'input_tokens':10,'output_tokens':5,'upper_bound_microusd':9,'configuration_sha256':prior['configuration_sha256'],'rate_version':'deepseek-peak-2026-12-24','tokenizer_sha256':prior['tokenizer_sha256'],'pricing_sha256':prior['pricing_sha256']}
            check('unknown_cannot_record_result_after_right_restored',call(transport_role,'SELECT snapshot_v1.record_fixture_a01_result(%s,%s,%s,%s,%s)',(tenant,subject,root,key.job_id,Jsonb(fake))),False)
            check('unknown_cannot_accept_after_right_restored',accept('0'*64),False)
            with admin() as c:check('terminal_unknown_exact_unresolved_status',c.execute("SELECT data->>'status',data->>'reason' FROM snapshot_v1.customer_strategy_a01_fixture_event WHERE kind='UNKNOWN'").fetchone(),('UNKNOWN_EXTERNAL','POSSIBLY_SENT_NO_VERIFIED_RESULT'))
            expected_events=['CONSUMED','PRESEND','UNKNOWN']
        else:
            check('actual_revoked_fixture_transport_not_sent',result.outcome,'NOT_SENT')
            check('actual_revocation_before_tls_write_zero_http',len(received),0)
            check('revoked_fixture_consume_replay_denied',issue(),None)
            check('revoked_fixture_presend_retry_denied',issue(True),None)
            check('revoked_fixture_accept_denied',accept('0'*64),False)
            expected_events=['CONSUMED']
        with admin() as c:
            check('fixture_exact_append_only_events',[x[0] for x in c.execute("SELECT kind FROM snapshot_v1.customer_strategy_a01_fixture_event ORDER BY kind").fetchall()],expected_events)
            check('normal_dispatch_usage_presend_and_draft_still_absent',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.deepseek_dispatch_binding),(SELECT count(*) FROM snapshot_v1.deepseek_presend),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),(SELECT count(*) FROM snapshot_v1.artifact_receipt)").fetchone(),(0,0,0,0,0))
        print(json.dumps({'manifest_fixture_db_pg16':True,'base_a01_proof_checks':base_checks,'scenario':scenario,'passed':len(checks),'checks':checks,'local_fixture_http_requests':len(received),'external_provider_calls':0,'canonical_dispatch_rows':0,'canonical_customer_draft_accepted':False,'diagnostic_only':True}),flush=True)
