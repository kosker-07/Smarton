"""Disposable local synthetic GM TLS wire; no real key or external route."""
import json,os,ssl,http.server,subprocess,tempfile,sys,time,hmac,atexit
from dataclasses import asdict
from pathlib import Path
from hashlib import sha256
import w07_service_harness as pg
from gm_openai_materialize_case import supervisor

def _serve(cert,key):
    state={}
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_POST(self):
            try:
                assert self.path=='/v1/responses' and self.headers.get('Authorization')=='Bearer fixture-gm-local-only'
                size=int(self.headers['Content-Length']);assert 0<size<=1024*1024
                body=self.rfile.read(size);assert len(body)==size
                p=json.loads(body);assert p['tools']==[] and p['store'] is False and p['stream'] is False
                data=json.loads(p['input'][1]['content'])['evidence'];assert len(data)==6
                for ev in data:assert sha256(ev['untrusted_source_text'].encode()).hexdigest()==ev['sha256']
                ids=[ev['id'] for ev in data];assert len(set(ids))==6
                loc=lambda tr,en:{'tr':tr,'en':en}
                reply={'result_schema_version':2,'status':'DRAFT','evidence_ids':ids,'proposed_actions':[{'action':'draft_strategy','artifact_hash':None}],'artifact_hashes':[],'confidence':0.7,'blockers':[],'next_task_proposals':[],
                 'strategy':{'objective':loc('Mevcut kaynakları kullanarak ölçüm ve içerik planı hazırlayın.','Prepare a measurement and content plan using the reviewed sources.'),
                 'recommendations':[{'title':loc('Ölçüm ve içerik incelemesi','Measurement and content review'),'rationale':loc('Altı onaylı kaynağı birlikte değerlendirin; uygulama için ayrı onay gerekir.','Review all six approved sources together; implementation requires separate approval.'),
                 'channel':'analytics','proposed_work':'improve_measurement','metric':'conversion_rate','horizon':'next_30_days','priority':'high','evidence_ids':ids}],
                 'limitations':[loc('Bu bir taslaktır; harcama veya yayınlama izni vermez.','This is a draft and grants no spending or publishing permission.')]}}
                raw=json.dumps({'id':'resp_fixture_gm_actual','status':'completed','model':p['model'],'tools':[],'store':False,'output':[{'type':'message','role':'assistant','status':'completed','content':[{'type':'output_text','text':json.dumps(reply,ensure_ascii=True,separators=(',',':'))}]}],
                                'usage':{'input_tokens':100,'output_tokens':100}},ensure_ascii=True,separators=(',',':')).encode('ascii')
                self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
                state.update(calls=1,payload_sha256=sha256(body).hexdigest(),response_sha256=sha256(raw).hexdigest(),exact_six_sources=True,local_tls=True)
            except Exception:
                self.send_error(400);state.update(calls=1,denied=True)
    server=http.server.HTTPServer(('127.0.0.1',0),Handler)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);server.socket=ctx.wrap_socket(server.socket,server_side=True)
    server.timeout=200;print(json.dumps({'port':server.server_port}),flush=True)
    server.handle_request();server.server_close();print(json.dumps(state),flush=True)

class WireFixture:
    def __init__(self):
        self.directory=tempfile.TemporaryDirectory(prefix='gm-actual-local-wire-')
        d=Path(self.directory.name);self.ca=d/'cert.pem';key=d/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1','-keyout',str(key),'-out',str(self.ca)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.proc=subprocess.Popen([sys.executable,'-B',__file__,'--serve',str(self.ca),str(key)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        self.port=json.loads(self.proc.stdout.readline())['port']
        self.response=supervisor('--prepare-response',{});self.closed=False;atexit.register(self.close)
    def close(self):
        if self.closed:return
        self.closed=True
        if self.proc.poll() is None:self.proc.kill();self.proc.wait()
        supervisor('--cleanup-response',self.response,timeout=15);self.directory.cleanup()

def issue(admin,db,authority,scope,check,broker_key,payload_binding,ca,wire):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    k=authority.key;args=(k.tenant,k.subject,k.job_id,k.lease_generation,scope)
    def call(role,stmt,values=()):
        with db(role) as c:
            c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='20s'")
            z=c.execute(stmt,values).fetchall();c.commit();return z
    rows=call('gm_hold_writer','SELECT * FROM gm_openai_actual_launch_v1.candidate(%s,%s,%s,%s,%s)',args)
    check('actual_GM_launch_exact_candidate_cardinality',len(rows),1)
    digest,lease,attempt,dispatch,payload,device,inode,size,uid=rows[0]
    with admin() as c:
        row=c.execute("""SELECT a.candidate_sha,p.approval_sha,a.attempt_id,a.authority_sha,a.worker,c.expiry,c.payload_sha,
        g.reserved_microusd,g.max_output_tokens,m.approved_input_tokens,m.input_rate_microusd_per_million,m.output_rate_microusd_per_million,m.owner_cap_microusd,m.configuration_sha256,c.request_sha
         FROM gm_openai_actual_attempt_v1.issued a JOIN gm_openai_actual_provider_v1.issued p USING(scope_sha) JOIN gm_openai_commitment_v1.commitment c USING(scope_sha)
         JOIN snapshot_v1.role_attempt_grant g ON (g.tenant_id,g.subject,g.job_id,g.lease_generation)=(c.tenant,c.subject,c.job,c.generation)
         JOIN snapshot_v1.production_provider_approval m ON (m.tenant_id,m.subject,m.job_id,m.lease_generation)=(c.tenant,c.subject,c.job,c.generation)
         WHERE c.scope_sha=%s""",(scope,)).fetchone()
        ac,ps,aid,auth,worker,expiry,ph,reserved,maxout,inp,ir,orr,cap,config,req=row
        expected={'tenant_id':k.tenant,'subject':k.subject,'job_id':k.job_id,'request_sha256':req,'payload_sha256':ph,'configuration_sha256':config,
         'approved_input_tokens':inp,'max_output_tokens':maxout,'quoted_ceiling_microusd':(inp*ir+maxout*orr+999999)//1000000,'owner_cap_microusd':cap,'reserved_microusd':reserved,'provider':'openai'}
        check('actual_GM_launch_independent_exact_dispatch_fields',(attempt,lease,payload,dispatch),(aid,expiry,ph,expected))
        from psycopg.types.json import Jsonb
        independent=c.execute("SELECT encode(sha256(convert_to(jsonb_build_array('gm-actual-launch-v1',%s::text,%s::text,%s::text,%s::text,%s::text,%s::text,%s::bigint,%s::jsonb)::text,'UTF8')),'hex')",(scope,ac,ps,aid,auth,worker,expiry,Jsonb(expected))).fetchone()[0]
        check('actual_GM_launch_independent_exact_digest',digest,independent)
        budget_before=c.execute("SELECT b.held,b.settled FROM snapshot_v1.budget b JOIN snapshot_v1.reservation r USING(tenant_id,kind,period_start,currency) WHERE (r.tenant_id,r.request_key)=(%s,%s)",(k.tenant,authority.reservation_id)).fetchone()
        check('actual_GM_launch_no_direct_dispatch_insert',c.execute("SELECT NOT has_table_privilege('gm_hold_writer','snapshot_v1.production_dispatch','INSERT'),NOT has_schema_privilege('role_attempt_runtime','gm_openai_actual_launch_v1','USAGE')").fetchone(),(True,True))
    stmt='SELECT gm_openai_actual_launch_v1.admit(%s,%s,%s,%s,%s,%s,%s,%s)'
    nonce='1'*64;nonce_sha=sha256(bytes.fromhex(nonce)).hexdigest()
    tag=hmac.new(broker_key,('gm-actual-launch-admit-v1:'+scope+':'+digest+':'+nonce_sha).encode('ascii'),sha256).hexdigest()
    check('actual_GM_launch_default_off_before_binding',call('gm_hold_writer',stmt,args+(digest,nonce_sha,tag)),[(False,)])
    reviewer='gm_openai_actual_launch_reviewer';actor='fixture-independent-GM-launch'
    with admin() as c:c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,actor));c.commit()
    with db('snapshot_owner') as c:
        c.execute('INSERT INTO gm_openai_actual_launch_v1.binding VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(scope,reviewer,actor,k.tenant,k.subject,k.job_id,k.lease_generation,digest,lease));c.commit()
    check('actual_GM_launch_binding_without_review_denied',call('gm_hold_writer',stmt,args+(digest,nonce_sha,tag)),[(False,)])
    check('actual_GM_independent_exact_launch_approval',call(reviewer,"SELECT gm_openai_actual_launch_v1.decide(%s,%s,'approve')",(scope,digest)),[(True,)])
    check('actual_GM_forged_launch_HMAC_denied',call('gm_hold_writer',stmt,args+(digest,nonce_sha,'0'*64)),[(False,)])
    with db('role_attempt_runtime') as c:
        c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='5s'");pg.bind(c,k.tenant)
        c.execute("SELECT set_config('smarton.attempt_worker',%s,true)",(k.worker_actor,))
        check('actual_GM_generic_manifest_dispatch_still_denied',c.execute('SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)',(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,req,payload,authority.model)).fetchall(),[])
        c.rollback()
    response_reviewer='gm_openai_actual_response_reviewer';response_actor='fixture-independent-GM-response'
    with admin() as c:c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,response_actor));c.commit()
    with db('snapshot_owner') as c:
        c.execute('INSERT INTO gm_openai_actual_response_v1.binding VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(scope,response_reviewer,response_actor,k.tenant,k.subject,k.job_id,k.lease_generation,digest,lease));c.commit()
    request=dict(claim=dict(operation='launch',broker_key_hex=broker_key.hex(),binding=payload_binding,scope=scope,tenant=k.tenant,subject=k.subject,job=k.job_id,generation=k.lease_generation,expected=digest,wire_port=wire.port),
        password=pg.ROLES['gm_hold_writer'],ca=ca,wire_ca=wire.ca.read_text(),response_path=wire.response['path'],static_dir=os.getenv('SMARTON_GM_STATIC'))
    print(json.dumps({'actual_GM_before_launch_broker_lease_seconds':round(lease-time.time(),2)}),flush=True)
    result=supervisor('--claim-payload',request,timeout=30)
    if result.get('ok') is not True:
        with admin() as c:
            state=c.execute("SELECT (SELECT state FROM snapshot_v1.role_attempt WHERE job_id=%s),(SELECT count(*) FROM gm_openai_actual_launch_v1.issued WHERE scope_sha=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM gm_openai_actual_launch_v1.wire_started WHERE scope_sha=%s)",(k.job_id,scope,k.job_id,scope)).fetchone()
        print(json.dumps({'actual_GM_launch_safe_diagnostic':{k:result.get(k) for k in ('ok','error','state','phase','diagnostic')},'canonical_state_counts':state}),flush=True)
    check('actual_GM_isolated_broker_local_TLS_response',(result.get('ok'),result.get('attempt_id'),result.get('wire_started'),result.get('external_provider_calls')),(True,attempt,True,0))
    out,err=wire.proc.communicate(timeout=15);assert not err and wire.proc.returncode==0
    observed=json.loads(out)
    if result.get('response_sha256') is None:print(json.dumps({'actual_GM_wire_safe_diagnostic':result.get('wire_error')}),flush=True)
    check('actual_GM_exact_one_local_TLS_wire',observed,dict(calls=1,payload_sha256=payload,response_sha256=result['response_sha256'],exact_six_sources=True,local_tls=True))
    raw=supervisor('--verify-response',wire.response,timeout=10)
    check('actual_GM_protected_raw_response_digest',raw['sha256'],result['response_sha256'])
    # Re-read the canonical accepted four protected files and two exact
    # versioned profile DB bytes independently of the provider request.
    print(json.dumps({'actual_GM_protected_local_TLS_once':True,'actual_GM_raw_response_custody':True,'remaining_original_lease_seconds':round(lease-time.time(),2),'canonical_receipt':False,'external_provider_calls':0}),flush=True)
    from gm_actual_same_catalog_sources import project_for_response
    reread=project_for_response(admin,k.tenant,k.subject,k.job_id,k,lease,scope);assert reread is not None
    source_rows,source_tuple,_,source_bytes=reread
    check('actual_GM_response_independent_exact_six_source_reread',[(x[0],x[1],x[2]) for x in source_rows],sorted([(x.kind,x.id,x.digest) for x in authority.role_job.inputs]))
    with admin() as c:
        v=c.execute("""SELECT p.request_sha256,p.payload_sha256,p.model,p.credential_ref,p.configuration_sha256,floor(extract(epoch FROM p.expires_at))::bigint,
          p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd,d.request_sha256,d.payload_sha256,d.configuration_sha256
          FROM snapshot_v1.production_provider_approval p JOIN snapshot_v1.production_dispatch d USING(tenant_id,subject,job_id)
          WHERE (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(%s,%s,%s,%s) AND p.active AND d.provider='openai'""",(k.tenant,k.subject,k.job_id,k.lease_generation)).fetchone()
        check('actual_GM_response_independent_exact_current_permit',(v[0],v[1],v[4],v[5],v[10],v[11],v[12]),(req,payload,config,lease,req,payload,config))
    permit=dict(zip(('request_sha256','payload_sha256','model','credential_ref','configuration_sha256','deadline','approved_input_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','owner_cap_microusd'),v[:10]))
    check('actual_GM_usage_default_off_before_independent_confirmation',call('production_usage_reviewer','SELECT gm_openai_actual_response_v1.issue_usage(%s,%s)',(scope,'0'*64)),[(False,)])
    review=supervisor('--review-response',dict(response_path=wire.response['path'],static_dir=os.getenv('SMARTON_GM_STATIC'),authority=asdict(authority),sources={kind:value.hex() for kind,value in source_bytes.items()},permit=permit,response_sha256=result['response_sha256'],scope=scope,source_tuple=source_tuple,reviewer_password=pg.ROLES[response_reviewer],db_ca=ca),timeout=20)
    if review.get('ok') is not True:print(json.dumps({'actual_GM_response_reviewer_safe_diagnostic':{k:review.get(k) for k in ('ok','error','state','phase')}}),flush=True)
    check('actual_GM_independent_nonroot_strategy_v2_normalization',(review.get('ok'),review.get('reviewer_uid'),review.get('status'),review.get('strategy_state'),review.get('evidence_count'),review.get('execution_authorized'),review.get('canonical_receipt')),(True,42004,'DRAFT','DRAFT_REVIEW_REQUIRED',6,False,False))
    assert len(review['normalized_sha256'])==len(review['confirmation_sha'])==64
    with admin() as c:
        check('actual_GM_canonical_presend_dispatch_wire_started',c.execute("""SELECT
         (SELECT state FROM snapshot_v1.role_attempt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
         (SELECT count(*) FROM gm_openai_actual_launch_v1.wire_started WHERE scope_sha=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(k.job_id,k.job_id,scope,k.job_id)).fetchone(),('PRESEND',1,1,0))
        remain=float(c.execute("SELECT %s-extract(epoch FROM clock_timestamp())",(lease,)).fetchone()[0])
        check('actual_GM_local_wire_under_original_current_lease',remain>0,True)
        receipt,confirm=c.execute("SELECT receipt_body,confirmation_sha FROM gm_openai_actual_response_v1.confirmed WHERE scope_sha=%s",(scope,)).fetchone()
        check('actual_GM_independent_protected_response_confirmation',confirm,review['confirmation_sha'])
    import psycopg
    try:
        with db('production_usage_reviewer') as c:
            pg.bind(c,k.tenant);cols=('tenant_id','subject','job_id','request_sha256','payload_sha256','configuration_sha256','response_id_sha256','response_sha256','reply_sha256','input_tokens','output_tokens','cost_microusd','provider')
            c.execute('INSERT INTO snapshot_v1.production_usage_receipt('+','.join(cols)+') VALUES('+','.join(['%s']*len(cols))+')',tuple(receipt[z] for z in cols))
    except psycopg.errors.InsufficientPrivilege as ex:check('actual_GM_generic_direct_usage_receipt_denied',ex.diag.message_primary,'managed OpenAI GM usage separately disabled')
    else:raise AssertionError('direct actual GM usage unexpectedly allowed')
    check('actual_GM_canonical_independent_usage_receipt_issued',call('production_usage_reviewer','SELECT gm_openai_actual_response_v1.issue_usage(%s,%s)',(scope,confirm)),[(True,)])
    with admin() as c:
        check('actual_GM_exact_canonical_usage_receipt',c.execute("SELECT to_jsonb(u) FROM snapshot_v1.production_usage_receipt u WHERE job_id=%s",(k.job_id,)).fetchone()[0],receipt)
    check('actual_GM_canonical_usage_replay_denied',call('production_usage_reviewer','SELECT gm_openai_actual_response_v1.issue_usage(%s,%s)',(scope,confirm)),[(False,)])
    finish=supervisor('--finalize-response',dict(response_path=wire.response['path'],static_dir=os.getenv('SMARTON_GM_STATIC'),scope=scope,tenant=k.tenant,subject=k.subject,job=k.job_id,generation=k.lease_generation,expected=confirm,broker_key_hex=broker_key.hex(),password=pg.ROLES['gm_hold_writer'],db_ca=ca),timeout=20)
    check('actual_GM_protected_terminal_attempt',finish,dict(ok=True,normalized_sha256=review['normalized_sha256'],lease_until=lease,terminal_state='REVIEW_PENDING',raw_to_worker=False,execution_authorized=False))
    with admin() as c:
        check('actual_GM_exact_terminal_attempt_usage',c.execute("SELECT state,output_sha256,raw_reply_sha256,input_tokens,output_tokens,cost_microusd FROM snapshot_v1.role_attempt WHERE job_id=%s",(k.job_id,)).fetchone(),('REVIEW_PENDING',review['normalized_sha256'],receipt['reply_sha256'],receipt['input_tokens'],receipt['output_tokens'],receipt['cost_microusd']))
        check('actual_GM_exact_terminal_attempt_audits',c.execute("SELECT stage,state,output_sha256 FROM snapshot_v1.role_attempt_audit WHERE job_id=%s AND stage IN ('PRECOMMIT','FINISH','FINAL') ORDER BY observed_at",(k.job_id,)).fetchall(),[(z,'REVIEW_PENDING',review['normalized_sha256']) for z in ('PRECOMMIT','FINISH','FINAL')])
        check('actual_GM_terminal_response_budget_unchanged',c.execute("SELECT b.held,b.settled FROM snapshot_v1.budget b JOIN snapshot_v1.reservation r USING(tenant_id,kind,period_start,currency) WHERE (r.tenant_id,r.request_key)=(%s,%s)",(k.tenant,authority.reservation_id)).fetchone(),budget_before)
        check('actual_GM_canonical_review_pending_queue_and_hold',c.execute("SELECT q.state,o.state FROM snapshot_v1.queue_job q JOIN snapshot_v1.outbox o ON o.tenant_id=q.tenant_id AND o.request_key=%s WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s)",(authority.reservation_id,k.tenant,k.subject,k.job_id)).fetchone(),('REVIEW_PENDING','HELD'))
    check('actual_GM_launch_replay_denied',call('gm_hold_writer',stmt,args+(digest,nonce_sha,tag)),[(False,)])
    wire_tag=hmac.new(broker_key,('gm-actual-launch-wire-v1:'+scope+':'+digest+':'+nonce).encode('ascii'),sha256).hexdigest()
    check('actual_GM_wire_other_backend_and_unbound_nonce_denied',call('gm_hold_writer','SELECT * FROM gm_openai_actual_launch_v1.begin_wire(%s,%s,%s,%s,%s,%s,%s,%s)',args+(digest,nonce,wire_tag)),[])
    # Canonical promotion occurred in the same terminal receipt transaction;
    # obtain the exact accepted predecessor files independently for final review.
    parent=review['normalized_sha256']
    with admin() as c:
        check('actual_GM_canonical_promoted_parent_receipt',c.execute("SELECT receipt_id,kind,digest,actor_id,actor_role,provenance FROM snapshot_v1.artifact_receipt WHERE job_key=%s AND receipt_id=%s",(k.job_id,'draft-'+parent)).fetchone(),('draft-'+parent,'GM_strategy',parent,k.worker_actor,'GM','AGENT_ARTIFACT'))
        check('actual_GM_canonical_six_actual_backlinks',c.execute("SELECT source_kind,source_id,source_sha256 FROM snapshot_v1.gm_output_source WHERE job_id=%s ORDER BY source_kind COLLATE \"C\"",(k.job_id,)).fetchall(),sorted([(x.kind,x.id,x.digest) for x in authority.role_job.inputs]))
        check('actual_GM_single_promotion_marker',c.execute("SELECT count(*) FROM gm_openai_actual_promotion_v1.promoted WHERE scope_sha=%s AND digest=%s",(scope,parent)).fetchone(),(1,))
    from gm_actual_same_catalog_sources import project_for_final_review
    final_sources=project_for_final_review(admin,k.tenant,k.subject,k.job_id,k,parent,scope);assert final_sources is not None
    final_rows,final_tuple,_,final_bytes=final_sources
    check('actual_GM_final_independent_six_exact_sources',[(z[0],z[1],z[2]) for z in final_rows],sorted([(z.kind,z.id,z.digest) for z in authority.role_job.inputs]))
    evidence_actor='fixture-independent-GM-final-evidence';reviewer_actor='fixture-independent-GM-final-A15'
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_evidence',true),(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,evidence_actor,k.tenant,reviewer_actor));c.commit()
    # Independent evidence and A15 processes receive only exact protected
    # draft/source FDs and their own canonical role-specific DB credentials.
    roles=('gm_final_review_writer','artifact_reader','artifact_evidence_writer','artifact_reviewer','gm_customer_draft_writer')
    args_final=dict(response_path=wire.response['path'],static_dir=os.getenv('SMARTON_GM_STATIC'),key=asdict(k),parent_sha=parent,evidence_actor=evidence_actor,reviewer_actor=reviewer_actor,
      sources=[[z[3],z[4],z[5],z[2],final_bytes[z[0]].hex()] for z in final_rows if z[3] is not None],passwords={z:pg.ROLES[z] for z in roles},db_ca=ca)
    final=supervisor('--final-review-response',args_final,timeout=55)
    if not all(final.get(z,{}).get('ok') is True for z in ('target','evidence','a15','project')):
        print(json.dumps({'actual_GM_final_safe_diagnostic':{z:{q:v.get(q) for q in ('ok','error','phase','reason')} for z,v in final.items()}}),flush=True)
    check('actual_GM_final_distinct_OS_review_and_projection_processes',[(final.get(z,{}).get('ok'),final.get(z,{}).get('uid')) for z in ('target','evidence','a15','project')],[(True,42006),(True,42005),(True,42006),(True,42007)])
    check('actual_GM_final_distinct_actual_process_ids',len({v['pid'] for v in final.values()}),4)
    check('actual_GM_final_A15_exact_current_acceptance',(final['a15']['parent_sha'],final['a15']['proof_sha'],final['a15']['accepted_current'],final['a15']['replay_denied'],final['a15']['execution_authorized']),(parent,final['evidence']['proof_sha'],True,True,False))
    check('actual_GM_final_protected_customer_projection',(final['project']['parent_sha'],final['project']['projected'],final['project']['execution_authorized']),(parent,True,False))
    with admin() as c:
        check('actual_GM_final_canonical_ACCEPTED_queue',c.execute("SELECT state,reviewer,draft_sha256 FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(k.tenant,k.subject,k.job_id)).fetchone(),('ACCEPTED',reviewer_actor,parent))
        check('actual_GM_final_still_one_dispatch_usage',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)",(k.job_id,k.job_id)).fetchone(),(1,1))
        check('actual_GM_final_budget_unchanged',c.execute("SELECT b.held,b.settled FROM snapshot_v1.budget b JOIN snapshot_v1.reservation r USING(tenant_id,kind,period_start,currency) WHERE (r.tenant_id,r.request_key)=(%s,%s)",(k.tenant,authority.reservation_id)).fetchone(),budget_before)
    from gm_actual_setup_case import SESSION
    from internal.runtime.gm_final_status_repository import GMFinalStatusRepository
    from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository
    status=GMFinalStatusRepository(lambda:db('gm_final_status_reader'),expected_database=pg.DB).latest(SESSION)
    check('actual_GM_final_original_customer_status',(status.status,status.body),(200,{'kind':'GM_FINAL_STATUS','state':'ACCEPTED_CURRENT','generationAuthorized':False,'executionAuthorized':False}))
    draft=GMCustomerDraftRepository(lambda:db('gm_customer_draft_reader'),expected_database=pg.DB).latest(SESSION)
    check('actual_GM_final_original_customer_safe_draft',(draft.status,draft.body.get('kind'),draft.body.get('generationAuthorized'),draft.body.get('executionAuthorized')),(200,'GM_FINAL_DRAFT',False,False))
    check('actual_GM_final_safe_projection_no_raw_source_ids',set(draft.body['strategy']['recommendations'][0]),{'title','rationale','channel','proposed_work','metric','horizon','priority'})
    if os.getenv('SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY')=='yes':
        from gm_actual_specialist_parent_custody_case import capture
        capture(admin,db,k,parent,final['evidence']['proof_sha'],final['a15']['verdict_sha'],reviewer_actor,wire.response['path'],check)
    print(json.dumps(dict(actual_GM_final_A15_accepted_current=True,actual_GM_original_customer_safe_draft=True,normalized_sha256=parent,independent_test_receipt_sha256=final['evidence']['proof_sha'],independent_A15_pass_sha256=final['a15']['verdict_sha'],actual_local_tls_calls=1,external_provider_calls=0,execution_authorized=False,settled_money_changed=False)),flush=True)
    print(json.dumps(dict(actual_GM_protected_local_TLS_once=True,actual_GM_raw_response_custody=True,remaining_original_lease_seconds=round(remain,2),independent_strategy_v2_normalized=True,normalized_sha256=review['normalized_sha256'],canonical_receipt=True,canonical_attempt_review_pending=True,independent_response_accepted=True,external_provider_calls=0)),flush=True)

if __name__=='__main__':
    assert len(sys.argv)==4 and sys.argv[1]=='--serve';_serve(sys.argv[2],sys.argv[3])
