"""Disposable actual ACCEPTED outputs in exact shared private fixture custody.
No production storage, no new grant, no provider or worker access. Later GM
review must independently verify and admit these exact accepted files.
"""
import atexit,os,stat,tempfile
from hashlib import sha256
from pathlib import Path
from internal.runtime.worker_authority import PrivateDraftStore
import w07_service_harness as pg
_ROLE_KIND={'A01':'A01_competitor_profile','A02':'A02_market_matrix','A13':'A13_attribution_evidence','A14':'A14_performance_report'}
_FOLDER=None
_STORE=None
_CAPTURE={}
def _safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
def close():
    global _STORE,_FOLDER
    if _STORE is not None:_STORE.close();_STORE=None
    if _FOLDER is not None:_FOLDER.cleanup();_FOLDER=None
def capture(admin,key,role,digest,raw,check):
    global _STORE,_FOLDER
    _safety()
    assert role in _ROLE_KIND and role not in _CAPTURE and type(raw) is bytes and sha256(raw).hexdigest()==digest
    with admin() as c:
        row=c.execute("""SELECT q.state,q.draft_sha256,q.generation,q.producer,m.request_key,
          (SELECT count(*) FROM snapshot_v1.production_usage_receipt u WHERE (u.tenant_id,u.subject,u.job_id)=(q.tenant_id,q.subject,q.request_key)),
          (SELECT count(*) FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.subject,x.job_key,x.receipt_id,x.digest,x.actor_role,x.provenance,x.kind)=(q.tenant_id,q.subject,q.request_key,%s,%s,%s,'AGENT_ARTIFACT',%s))
          FROM snapshot_v1.queue_job q JOIN snapshot_v1.customer_strategy_run_job m ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key)
          WHERE (q.tenant_id,q.subject,q.request_key,m.stage)=(%s,%s,%s,%s)""",('draft-'+digest,digest,role,_ROLE_KIND[role],key.tenant,key.subject,key.job_id,role)).fetchone()
    check('actual_GM_custody_'+role+'_accepted_exact_receipt_and_job',row[:4]+row[5:],('ACCEPTED',digest,key.lease_generation,key.worker_actor,1,1))
    if _STORE is None:
        _FOLDER=tempfile.TemporaryDirectory(prefix='smarton-approved-fixture-custody-')
        _STORE=PrivateDraftStore(_FOLDER.name);atexit.register(close)
    assert not _CAPTURE or all(value[2]==row[4] for value in _CAPTURE.values())
    check('actual_GM_custody_'+role+'_actual_private_file',_STORE.put(key,digest,raw),True)
    name=_STORE._name(key,digest);st=(Path(_FOLDER.name)/name).stat()
    check('actual_GM_custody_'+role+'_private_identity',(stat.S_IMODE(st.st_mode),st.st_uid,st.st_nlink),(0o600,os.geteuid(),1))
    _CAPTURE[role]=(key,digest,row[4],st.st_dev,st.st_ino)
def verify(admin,check,roles=('A01','A02','A13')):
    _safety();assert _STORE is not None
    check('actual_GM_custody_exact_roles',set(_CAPTURE),set(roles))
    check('actual_GM_custody_distinct_files',len({(v[3],v[4]) for v in _CAPTURE.values()}),len(roles))
    check('actual_GM_custody_exact_directory_entries',len(list(Path(_FOLDER.name).iterdir())),len(roles))
    for role,(k,digest,root,dev,ino) in _CAPTURE.items():
        check('actual_GM_custody_'+role+'_retained_exact_bytes',_STORE.contains(k,digest),True)
        s=(Path(_FOLDER.name)/_STORE._name(k,digest)).stat()
        check('actual_GM_custody_'+role+'_retained_identity',(s.st_dev,s.st_ino),(dev,ino))
        with admin() as c:check('actual_GM_custody_'+role+'_retained_accepted',c.execute("SELECT q.state,q.draft_sha256 FROM snapshot_v1.queue_job q JOIN snapshot_v1.customer_strategy_run_job m ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key) WHERE q.tenant_id=%s AND q.subject=%s AND m.request_key=%s AND m.stage=%s",(k.tenant,k.subject,root,role)).fetchone(),('ACCEPTED',digest))
    return _STORE,dict(_CAPTURE)
