"""Disposable same-catalog retained protected GM/A13 source custody.

This is a fixture adapter, not source approval. It neither inserts a receipt nor
changes a queue, role, budget, provider or source decision. Only the existing
specialist source binding/current gate may authorize reading the retained FDs.
"""
import atexit,os,stat,tempfile,subprocess,sys
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
if __name__!='__main__':
    from internal.runtime.gm_final_review import GMFinalReview
    from gm_actual_same_catalog_sources import _read_accepted,KINDS
    import w07_service_harness as pg

_CAPTURE=None
_LIMIT=262144

def _guard():
    assert os.getenv('GITHUB_ACTIONS')=='true'
    assert os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes'
    assert os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    assert os.geteuid()!=0

def _read(fd,digest,owner=None):
    if owner is None:owner=os.geteuid()
    before=os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or (before.st_uid,stat.S_IMODE(before.st_mode),before.st_nlink)!=(owner,0o600,1) or not 0<before.st_size<=_LIMIT:raise ValueError('protected source file')
    raw=os.pread(fd,_LIMIT+1,0);after=os.fstat(fd)
    ident=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    if ident(before)!=ident(after) or len(raw)!=before.st_size or sha256(raw).hexdigest()!=digest:raise ValueError('protected source digest')
    return raw,ident(before)

def _descriptor(kind,receipt,digest,role,actor,reviewer=None,target=None):
    return dict(kind=kind,id=receipt,digest=digest,provenance='INDEPENDENT_VERDICT' if reviewer else 'AGENT_ARTIFACT',
       producer_role=role,producer_actor=actor,reviewer_actor=reviewer,target_sha=target,
       verdict='PASS' if reviewer else None,source_ref=None,receipt_id=receipt)

def _current(db,key,parent,reviewer):
    return GMFinalReview(lambda:db('gm_final_review_writer'),expected_database=pg.DB).accepted_current(key,parent,reviewer)

def diagnostic(admin,db,label):
    """Read-only exact old writer acceptance diagnostics; no source bytes printed."""
    _guard()
    if _CAPTURE is None:raise ValueError('capture absent')
    _,key,parent,_,_,reviewer,_=_CAPTURE
    t,s,j,g=key.tenant,key.subject,key.job_id,key.lease_generation
    result={'checkpoint':label,'adapter_current':_current(db,key,parent,reviewer)}
    sigs=list(GMFinalReview._SIGS)
    try:
        with db('gm_final_review_writer') as c:
            c.execute("SET LOCAL search_path=pg_catalog,pg_temp;SET LOCAL lock_timeout='3s';SET LOCAL statement_timeout='8s';SET LOCAL jit=off")
            ident=c.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
              rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
              NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) FROM pg_roles r WHERE rolname=current_user""").fetchone()
            result['identity']=ident==(pg.DB,'gm_final_review_writer','gm_final_review_writer',True,True,True)
            result['allowed_rpc_exact']=c.execute("""SELECT count(*)=3 FROM pg_proc p WHERE p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x)) AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE')""",(sigs,)).fetchone()[0]
            result['unexpected_rpc']=[r[0] for r in c.execute("""SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND NOT(p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x))) AND has_function_privilege(current_user,p.oid,'EXECUTE') ORDER BY 1""",(sigs,)).fetchall()]
            result['unexpected_table']=[r[0] for r in c.execute("""SELECT n.nspname||'.'||c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')) ORDER BY 1""").fetchall()]
            if result['identity'] and result['allowed_rpc_exact'] and not result['unexpected_rpc'] and not result['unexpected_table']:
                result['exact_current_local_jit_off']=c.execute('SELECT snapshot_v1.gm_final_accepted_current(%s,%s,%s,%s,%s,%s)',(t,s,j,g,parent,reviewer)).fetchone()[0]
                result['source_row_count']=c.execute('SELECT count(*) FROM snapshot_v1.read_gm_final_sources(%s,%s,%s,%s,%s,%s)',(t,s,j,g,parent,reviewer)).fetchone()[0]
            c.rollback()
    except Exception as exc:
        result['query_error']=type(exc).__name__+':'+str(getattr(exc,'sqlstate','none'))
    try:
        with admin() as c:
            result['queue_accepted_current']=c.execute("""SELECT state='ACCEPTED' AND generation=%s AND draft_sha256=%s AND reviewer=%s FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)""",(g,parent,reviewer,t,s,j)).fetchone()[0]
            result['bundle_active_fresh']=c.execute("""SELECT active AND model_input_authorized AND expires_at>clock_timestamp(),floor(extract(epoch FROM expires_at-clock_timestamp()))::bigint FROM snapshot_v1.gm_evidence_bundle WHERE (tenant_id,subject,job_id)=(%s,%s,%s)""",(t,s,j)).fetchone()
            result['queue_grant_fresh']=c.execute("""SELECT active AND expires_at>clock_timestamp(),floor(extract(epoch FROM expires_at-clock_timestamp()))::bigint FROM snapshot_v1.queue_grant WHERE (tenant_id,subject)=(%s,%s)""",(t,s)).fetchone()
            c.rollback()
    except Exception as exc:
        result['metadata_error']=type(exc).__name__+':'+str(getattr(exc,'sqlstate','none'))
    print('ACTUAL_GM_PARENT_CURRENT_DIAGNOSTIC '+__import__('json').dumps(result,sort_keys=True),flush=True)
    return result['adapter_current']

def _canonical(admin,key,parent,proof,verdict,reviewer):
    t,s,j,g=key.tenant,key.subject,key.job_id,key.lease_generation
    with admin() as c:
        rows=c.execute("""SELECT receipt_id,kind,digest,actor_id,actor_role,provenance,target_id,target_sha256,target_producer,evidence_id,verdict
          FROM snapshot_v1.artifact_receipt WHERE (tenant_id,job_subject,job_key,generation)=(%s,%s,%s,%s)
          AND receipt_id IN (%s,%s,%s)""",(t,s,j,g,'draft-'+parent,'gm-final-proof-'+parent[:24],'gm-final-verdict-'+parent[:24])).fetchall()
        ids={x[0]:x[1:] for x in rows};p='gm-final-proof-'+parent[:24];v='gm-final-verdict-'+parent[:24]
        if set(ids)!={'draft-'+parent,p,v}:raise ValueError('GM source receipts')
        r=ids['draft-'+parent];e=ids[p];a=ids[v]
        if r[:5]!=('GM_strategy',parent,key.worker_actor,'GM','AGENT_ARTIFACT') or e[:2]!=('exact_test_evidence',proof) or e[3:8]!=('EVIDENCE','VERIFIED_TEST_EVIDENCE','draft-'+parent,parent,key.worker_actor) or a!=('A15_exact_artifact_verdict',verdict,reviewer,'A15','INDEPENDENT_VERDICT','draft-'+parent,parent,key.worker_actor,p,'PASS') or len({e[2],reviewer,key.worker_actor,s})!=4:raise ValueError('GM exact proof and verdict')
        accepted=c.execute("""SELECT a.stage,q.request_key,q.generation,q.draft_sha256,q.producer,q.reviewer
          FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job q
          ON (a.tenant_id,a.subject,a.job_key)=(q.tenant_id,q.subject,q.request_key)
          WHERE (a.tenant_id,a.subject,a.request_key)=(%s,%s,%s) AND q.state='ACCEPTED'
          AND a.stage IN ('A01','A02','A13','A14') ORDER BY a.stage""",(t,s,j)).fetchall()
        if [x[0] for x in accepted]!=list(KINDS):raise ValueError('four canonical predecessors')
        _,aj,ag,ad,aa,ar=accepted[2]
        if c.execute("""SELECT kind,actor_id,actor_role,provenance FROM snapshot_v1.artifact_receipt
          WHERE (tenant_id,job_subject,job_key,generation,receipt_id,digest)=(%s,%s,%s,%s,%s,%s)""",(t,s,aj,ag,'draft-'+ad,ad)).fetchall()!=[('A13_attribution_evidence',aa,'A13','AGENT_ARTIFACT')] or aa==ar:raise ValueError('A13 exact receipt')
        if c.execute("""SELECT source_id,source_sha256 FROM snapshot_v1.gm_output_source
          WHERE (tenant_id,subject,job_id,generation,source_kind)=(%s,%s,%s,%s,'A13_attribution_evidence')""",(t,s,j,g)).fetchall()!=[('draft-'+ad,ad)]:raise ValueError('GM A13 backlink')
    return accepted,_descriptor('GM_strategy','draft-'+parent,parent,'GM',key.worker_actor),_descriptor('A15_exact_artifact_verdict',v,verdict,'A15',key.worker_actor,reviewer,parent),_descriptor('A13_budget_evidence','draft-'+ad,ad,'A13',aa)

def close():
    global _CAPTURE
    if _CAPTURE is not None:
        _CAPTURE[0].cleanup();_CAPTURE=None

def capture(admin,db,key,parent,proof,verdict,reviewer,response_path,check):
    """Called once after canonical GM acceptance, before the original wire cleanup."""
    global _CAPTURE
    _guard();assert _CAPTURE is None
    if not _current(db,key,parent,reviewer):raise ValueError('GM not accepted current')
    accepted,gm,v,a13=_canonical(admin,key,parent,proof,verdict,reviewer)
    predecessors=_read_accepted(admin,key.tenant,key.subject,key.job_id,accepted)
    if predecessors is None:raise ValueError('A13 protected original custody')
    _,_,source_bytes=predecessors
    # This is the exact canonical pass_digest preimage, not a generated JSON receipt.
    verdict_bytes=('gm-final-independent-pass-v1:'+parent+':'+proof+':'+reviewer).encode('ascii')
    values=((gm,None),(v,verdict_bytes),(a13,source_bytes['A13_attribution_evidence']))
    folder=tempfile.TemporaryDirectory(prefix='smarton-specialist-parent-custody-',dir='/tmp')
    files={}
    try:
        for descriptor,data in values:
            digest=descriptor['digest'];p=Path(folder.name)/digest
            if data is None:
                # Root-only original normalized file never enters stdout/IPC text.
                done=subprocess.run(['sudo','-n','env','GITHUB_ACTIONS=true','SMARTON_GM_ACTUAL_SETUP_ONLY=yes',sys.executable,'-B',__file__,'--retain-normalized',response_path,folder.name,digest],capture_output=True,timeout=15)
                if done.returncode or done.stdout or done.stderr:raise ValueError('GM protected copy failed with status '+str(done.returncode))
            else:
                if sha256(data).hexdigest()!=digest:raise ValueError('parent source byte mismatch')
                fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
                try:
                    if os.write(fd,data)!=len(data):raise ValueError('parent custody write')
                    os.fsync(fd)
                finally:os.close(fd)
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            try:_,identity=_read(fd,digest)
            finally:os.close(fd)
            files[descriptor['kind']]=(descriptor,p,identity)
        if not _current(db,key,parent,reviewer):raise ValueError('GM current changed')
        _CAPTURE=(folder,key,parent,proof,verdict,reviewer,files);atexit.register(close)
    except BaseException:
        folder.cleanup();raise
    check('actual_GM_specialist_parent_custody_exact_three_receipts',len(files),3)
    check('actual_GM_specialist_parent_custody_distinct_protected_files',len({x[2][:2] for x in files.values()}),3)

def _select(role):
    _guard()
    if _CAPTURE is None or role not in ('A03','A11'):raise ValueError('parent custody absent or role denied')
    files=_CAPTURE[-1]
    if role=='A03':
        d,p,i=files['GM_strategy'];return [(dict(d,kind='GM_strategy_brief'),p,i)]
    return [files[k] for k in ('A13_budget_evidence','GM_strategy','A15_exact_artifact_verdict')]

def candidates(role):
    """Metadata only; the current binding must independently approve these exact rows."""
    return [dict(d) for d,_,_ in _select(role)]

@contextmanager
def approved_fds(admin,db,key,role):
    """Yield receipt-id -> read-only FD only under exact scoped current approval.

    The subsequent independent specialist broker must rehash the FDs and use its
    existing ApprovedEvidence/RoleJob boundary; this is not a transport permit.
    A03 gets only GM; its separate A06 and child verdict remain mandatory.
    """
    selected=_select(role);_,root,parent,proof,verdict,reviewer,_=_CAPTURE
    if (key.tenant,key.subject)!=(root.tenant,root.subject) or key.job_id==root.job_id or key.worker_actor in (root.worker_actor,root.subject,reviewer):raise ValueError('specialist parent scope')
    if not _current(db,root,parent,reviewer):
        diagnostic(admin,db,'dependent_source_fd_before_open_denied')
        raise ValueError('GM not accepted current')
    _canonical(admin,root,parent,proof,verdict,reviewer)
    t,s,j,w=key.tenant,key.subject,key.job_id,key.worker_actor
    with admin() as c:
        binding=c.execute("""SELECT b.inputs,b.reviewer_actor FROM snapshot_v1.specialist_source_binding b
          JOIN snapshot_v1.customer_strategy_specialist_job x ON (x.tenant_id,x.subject,x.job_key,x.role)=(b.tenant_id,b.subject,b.job_id,b.role)
          JOIN snapshot_v1.customer_strategy_run_job g ON (g.tenant_id,g.subject,g.request_key,g.stage)=(x.tenant_id,x.subject,x.request_key,'GM')
          WHERE (b.tenant_id,b.subject,b.job_id,b.role,b.worker_actor,g.job_key)=(%s,%s,%s,%s,%s,%s)""",(t,s,j,role,w,root.job_id)).fetchone()
        if binding is None or binding[1] in (w,s,root.worker_actor,reviewer) or any(binding[0].count(d)!=1 for d,_,_ in selected):raise ValueError('specialist independent exact source approval')
    opened={}
    with db('specialist_response_reviewer') as c:
        if c.execute('SELECT session_user,current_database()').fetchone()!=('specialist_response_reviewer',pg.DB):raise ValueError('independent reviewer login')
        c.execute("SET LOCAL lock_timeout='3s';SET LOCAL statement_timeout='5s';SET LOCAL jit=off")
        from internal.runtime.specialist_output_promotion import _SOURCE_FD_RPC,_SOURCE_FD_PIN
        exact=c.execute("""SELECT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure(%s)
          AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v'
          AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s AND has_function_privilege(current_user,p.oid,'EXECUTE')
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN (p.proowner,(SELECT oid FROM pg_roles WHERE rolname=current_user)) OR (a.grantee=(SELECT oid FROM pg_roles WHERE rolname=current_user) AND a.is_grantable)))""",(_SOURCE_FD_RPC,_SOURCE_FD_PIN)).fetchone()
        if exact!=(True,):raise ValueError('specialist source FD predicate pin')
        if c.execute('SELECT snapshot_v1.specialist_parent_source_fd_current(%s,%s,%s,%s,%s,%s)',(t,s,j,w,key.lease_generation,role)).fetchall()!=[(True,)]:raise ValueError('specialist source not current')
        try:
            for d,p,i in selected:
                fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK);opened[d['id']]=fd
                if _read(fd,d['digest'])[1]!=i:raise ValueError('retained parent identity')
            yield opened
        finally:
            for fd in opened.values():os.close(fd)
            c.rollback()

def _retain_normalized(response_path,destination,digest):
    # Only sudo-launched fixture helper, exact original root custody. Destination
    # is an existing 0700 directory owned by the invoking fixture user.
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')!='yes' or os.geteuid()!=0 or not os.environ.get('SUDO_UID','').isdigit():raise ValueError('root retention helper')
    owner=int(os.environ['SUDO_UID']);group=int(os.environ['SUDO_GID'])
    if owner<=0 or len(digest)!=64 or any(x not in '0123456789abcdef' for x in digest):raise ValueError('copy scope')
    r=Path(response_path);d=Path(destination)
    if r.parent!=Path('/tmp') or not r.name.startswith('smarton-gm-response-') or d.parent!=Path('/tmp') or not d.name.startswith('smarton-specialist-parent-custody-'):raise ValueError('copy directory')
    src=os.open(r,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);dst=os.open(d,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for fd,uid in ((src,0),(dst,owner)):
            st=os.fstat(fd)
            if (st.st_uid,stat.S_IMODE(st.st_mode))!=(uid,0o700):raise ValueError('copy directory identity')
        fd=os.open('normalized',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=src)
        try:raw,_=_read(fd,digest,0)
        finally:os.close(fd)
        fd=os.open(digest,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=dst)
        try:
            if os.write(fd,raw)!=len(raw):raise ValueError('copy bytes')
            os.fsync(fd);os.fchown(fd,owner,group)
        finally:os.close(fd)
    finally:os.close(dst);os.close(src)

if __name__=='__main__':
    assert len(sys.argv)==5 and sys.argv[1]=='--retain-normalized'
    try:_retain_normalized(*sys.argv[2:])
    except Exception:sys.exit(1)
