"""Restricted one-phase GM independent review launcher. No provider or spend."""
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import json,os,re,stat,time,fcntl
from internal.skills.role_execution import ExecutionKey,_key_ok
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob,ArtifactReference
from internal.runtime.gm_final_review import GMFinalReview,verify_gm_content,pass_digest
from internal.runtime.gm_review_role_boundary import verify_connection,parse_dsn,dsn_name
ROOT=Path('/run/secrets');INPUT=Path('/run/review-input');OUT=Path('/run/review-result')
AUTH='smarton-gm-independent-review-authorization';CA='smarton-db-ca.pem'
MANIFEST=Path('/app/deploy/smarton/role-release-069.review.json')
# Release operator must pin a separately approved exact final manifest.
FINAL_RELEASE_SHA256=None
HEX=re.compile(r'[a-f0-9]{64}',re.ASCII);ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
DB=re.compile(r'[A-Za-z0-9_]{1,63}',re.ASCII)
SOURCE='gm_final_source_reader';WRITER='gm_final_review_writer'
PHASES={
 'GM_FINAL_EVIDENCE':(SOURCE,'artifact_evidence_writer'),
 'GM_FINAL_PASS':(SOURCE,'artifact_reviewer','artifact_reader'),
 'GM_FINAL_ACCEPT':(WRITER,'artifact_reviewer','artifact_reader'),
 'GM_FINAL_CURRENT':(WRITER,),
}
WRITE_SIG='snapshot_v1.record_artifact_receipt(text,text,text,bigint,text,text,text,text,text,text,text,text,text,text,text,text)'
READ_SIG='snapshot_v1.read_artifact_receipt(text,text,text,bigint,text,text,text,text)'
PROJECT_SIG='snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,text,bigint,bytea)'
def spec(f,zero=False):return {'functions':list(f),'tablePrivilegeException':False,'zeroParameterLogging':zero}
STRICT={SOURCE:spec(GMFinalReview._SIGS[:1]),WRITER:spec(GMFinalReview._SIGS),
        'artifact_evidence_writer':spec((WRITE_SIG,)),'artifact_reviewer':spec((WRITE_SIG,)),'artifact_reader':spec((READ_SIG,))}
class Hold(Exception):pass
def need(ok):
    if not ok:raise Hold('review unavailable')
def h(raw):return sha256(raw).hexdigest()
def pairs(v):
    d=dict(v);need(len(d)==len(v));return d
def parse(raw):return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:need(False))
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def rootdir(p):
    s=p.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not (s.st_mode&0o027))
def read_fixed(p,cap):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not (s.st_mode&0o027) and 0<s.st_size<=cap)
        with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(cap+1)
        need(len(raw)==s.st_size);return raw
    finally:os.close(fd)
def no_ambient():need(not any(k.startswith(('PG','OPENAI_','SMARTON_PROVIDER','SMARTON_VAULT')) or k in ('OPENAI_TOKEN','SMARTON_WORKER_ENABLE') for k in os.environ))
@dataclass(frozen=True,repr=False)
class Plan:
    process:str;key:ExecutionKey;evidence_actor:str;reviewer:str;database:str;digest:str;manifest_sha:str;expires:int
@dataclass(frozen=True,repr=False)
class Result:
    status:str;handoff:dict|None=None
def current(p):
    now=time.time();return type(p.expires)is int and now<p.expires<=now+300
def read_plan(raw,pin):
    v=parse(raw)
    need(type(v)is dict and set(v)=={'process','tenant','subject','producer','evidenceActor','reviewer','database','job','generation','draftSHA256','sourceManifestSHA256','expiresAt'})
    need(type(v['process'])is str and v['process'] in PHASES and type(v['database'])is str and DB.fullmatch(v['database']))
    key=ExecutionKey(v['tenant'],v['subject'],v['job'],v['producer'],v['generation'])
    need(_key_ok(key) and key.lease_generation in (1,2))
    ids=(key.subject,key.worker_actor,v['evidenceActor'],v['reviewer'])
    need(all(type(x)is str and ID.fullmatch(x) for x in ids) and len(set(ids))==4)
    need(type(v['draftSHA256'])is str and HEX.fullmatch(v['draftSHA256']) and v['sourceManifestSHA256']==pin)
    p=Plan(v['process'],key,v['evidenceActor'],v['reviewer'],v['database'],v['draftSHA256'],pin,v['expiresAt']);need(current(p));return p
def manifest_doc(raw,pin):
    need(type(pin)is str and HEX.fullmatch(pin) and h(raw)==pin);v=parse(raw)
    need(type(v)is dict and v.get('format')==1 and v.get('canonicalParent')=='024_a13_ga4_source_lineage')
    need(v.get('roles',{}).get(SOURCE)==STRICT[SOURCE] and v.get('roles',{}).get(WRITER)==STRICT[WRITER] and v.get('roles',{}).get('gm_customer_draft_writer')==spec((PROJECT_SIG,),True))
    return v
def final_doc(v):
    need(v.get('state')=='INDEPENDENTLY_REVIEWED_FINAL' and v.get('pendingGates')==[] and type(v.get('approvedReleaseCommit'))is str and re.fullmatch('[a-f0-9]{40}',v['approvedReleaseCommit']))
    need(all(type(v.get(k))is str and HEX.fullmatch(v[k]) for k in ('expectedCatalogSHA256','expectedEffectiveACLSHA256')))
def projection_descriptor(p):
    # Only ACCEPT phase returns this non-secret handoff after current DB
    # acceptance; trusted supervisor writes the 069 root-owned descriptor.
    need(p.process=='GM_FINAL_ACCEPT' and current(p))
    k=p.key
    return {'process':'GM_CUSTOMER_DRAFT_PROJECTOR','tenant':k.tenant,'subject':k.subject,'producer':k.worker_actor,'reviewer':p.reviewer,'database':p.database,'job':k.job_id,'generation':k.lease_generation,'draftSHA256':p.digest,'sourceManifestSHA256':p.manifest_sha,'expiresAt':p.expires}
def run_once(*,root,artifact_dir,manifest_raw,manifest_pin,result_dir=None):
    no_ambient();manifest_doc(manifest_raw,manifest_pin);rootdir(root);rootdir(artifact_dir)
    raw_plan=read_fixed(root/AUTH,16384);p=read_plan(raw_plan,manifest_pin);roles=PHASES[p.process]
    need({x.name for x in root.iterdir()}=={AUTH,CA,*map(dsn_name,roles)})
    read_fixed(root/CA,65536)
    cfg={r:parse_dsn(read_fixed(root/dsn_name(r),4096),r,p.database) for r in roles}
    need(len({(v['host'],v.get('port','5432')) for v in cfg.values()})==1 and len({v['password'] for v in cfg.values()})==len(roles))
    def guard():need(current(p) and read_fixed(root/AUTH,16384)==raw_plan)
    import psycopg
    def factory(r):
        def connect():
            need(r in cfg);guard();db=psycopg.connect(**cfg[r],autocommit=False)
            try:
                need(verify_connection(db,r,p.database,STRICT));guard();return db
            except Exception:db.close();raise
        return connect
    # Every connection establishes current role/TLS/ACL; no other role can connect.
    for r in roles:
        with closing(factory(r)()):pass
    key=p.key;digest=p.digest
    api=GMFinalReview(factory(WRITER),expected_database=p.database)
    if p.process=='GM_FINAL_CURRENT':
        need(not list(artifact_dir.iterdir()));guard()
        ok=api.accepted_current(key,digest,p.reviewer);guard()
        return Result('CURRENT' if ok else 'HOLD')
    need({x.name for x in artifact_dir.iterdir()}=={'artifact.json','sources'})
    raw=read_fixed(artifact_dir/'artifact.json',65536);need(h(raw)==digest)
    folder=artifact_dir/'sources';rootdir(folder)
    source_role=WRITER if p.process=='GM_FINAL_ACCEPT' else SOURCE
    actor=p.evidence_actor if p.process=='GM_FINAL_EVIDENCE' else p.reviewer
    with closing(factory(source_role)()) as db:
        with db.transaction():
            db.execute('SET LOCAL search_path=pg_catalog,pg_temp');db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='8s'")
            rows=db.execute('SELECT * FROM snapshot_v1.read_gm_final_sources(%s,%s,%s,%s,%s,%s)',(key.tenant,key.subject,key.job_id,key.lease_generation,digest,actor)).fetchall()
    allowed={}
    for row in rows:
        need(len(row)==8)
        kind,input_id,sha,job,generation,producer,content,base=row
        if job is not None:
            source_key=ExecutionKey(key.tenant,key.subject,job,producer,generation)
            need(_key_ok(source_key) and type(sha)is str and HEX.fullmatch(sha) and (source_key,sha) not in allowed)
            allowed[(source_key,sha)]=sha+'.json'
    need(len(allowed)==4 and {x.name for x in folder.iterdir()}==set(allowed.values()))
    used=set()
    def resolve(k,d):
        guard();name=allowed.get((k,d));need(name is not None);used.add((k,d))
        data=read_fixed(folder/name,16384);need(h(data)==d);return data
    check=verify_gm_content(key,raw,digest,rows,resolve,p.evidence_actor);need(used==set(allowed))
    proof_id='gm-final-proof-'+digest[:24];verdict_id='gm-final-verdict-'+digest[:24]
    verdict_sha=pass_digest(check,p.reviewer)
    arts=ArtifactAuthority(*(factory(r) for r in ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader')),expected_database=p.database)
    j=ArtifactJob(key.subject,key.job_id,key.lease_generation)
    ev=ArtifactActor(key.tenant,p.evidence_actor,'EVIDENCE',True);rv=ArtifactActor(key.tenant,p.reviewer,'A15',True)
    # The database validates exact target lineage; EVIDENCE has no reader or reviewer credentials.
    target=ArtifactReference('draft-'+digest,key.tenant,'immutable_artifact_version',digest,'IMMUTABLE_ARTIFACT','GM',True,None,None,key.worker_actor,None)
    guard();need(read_fixed(artifact_dir/'artifact.json',65536)==raw)
    if p.process=='GM_FINAL_EVIDENCE':
        need(p.expires-time.time()>10);result=arts.record_verified_test(ev,j,proof_id,check.proof_sha,target,verified_test=True)
        guard();return Result('EVIDENCE' if result in ('registered','replay') else 'HOLD')
    if p.process=='GM_FINAL_ACCEPT':
        need(result_dir is not None)
        handoff=projection_descriptor(p)
        intent={'descriptor':handoff,'proofSHA256':check.proof_sha,'verdictSHA256':verdict_sha}
        guard()
        # Canonical A15 reads intentionally deny ACCEPTED. A replay may
        # therefore use only an exact durable intent previously written
        # after producer-bound target/proof/verdict verification, never
        # current status alone. Keep current-source/receipt proof above.
        if api.accepted_current(key,digest,p.reviewer):
            need(read_accept_intent(result_dir)==intent)
            guard();need(api.accepted_current(key,digest,p.reviewer))
            return Result('ACCEPTED_CURRENT',handoff)
    actual=arts.read(rv,j,target.id,review_target=True);proof=arts.read(rv,j,proof_id)
    need(actual==target and proof is not None and (proof.digest,proof.target_sha256,proof.kind,proof.provenance)==(check.proof_sha,digest,'exact_test_evidence','VERIFIED_TEST_EVIDENCE'))
    if p.process=='GM_FINAL_PASS':
        guard();need(p.expires-time.time()>10);result=arts.record_independent_review(rv,j,verdict_id,verdict_sha,target,proof,'PASS',independently_verified=True)
        guard();return Result('PASS' if result in ('registered','replay') else 'HOLD')
    verdict=arts.read(rv,j,verdict_id)
    need(verdict is not None and (verdict.digest,verdict.target_sha256,verdict.reviewer_id,verdict.verdict)==(verdict_sha,digest,p.reviewer,'PASS'))
    # Persist producer-bound authorization BEFORE the one DB state change.
    # The private intent alone is not acceptance: the DB must confirm the
    # same independently accepted current receipt. A crash between commit
    # and handoff can recover exactly, without reopening A15 read privileges.
    guard();need(p.expires-time.time()>12);persist_accept_intent(result_dir,intent)
    guard();need(p.expires-time.time()>12);api.accept(key,digest,p.reviewer)
    guard();need(api.accepted_current(key,digest,p.reviewer))
    return Result('ACCEPTED_CURRENT',handoff)
def _private_spool(out):
    s=out.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not (s.st_mode&0o077))
    need({x.name for x in out.iterdir()}<={'handoff.json','handoff.lock','.handoff.pending','accept.intent','.intent.pending'})
def _owned(path):
    q=path.lstat();need(stat.S_ISREG(q.st_mode) and q.st_uid==os.geteuid() and not q.st_mode&0o077);return q
def _exists(path):
    try:path.lstat();return True
    except FileNotFoundError:return False
def _read_private(path):
    _owned(path);fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        q=os.fstat(fd);need(stat.S_ISREG(q.st_mode) and q.st_uid==os.geteuid() and not q.st_mode&0o077 and 0<q.st_size<=16384)
        with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(16385)
        need(len(raw)==q.st_size);return raw
    finally:os.close(fd)
def read_accept_intent(out):
    _private_spool(out);need(_exists(out/'accept.intent'))
    raw=_read_private(out/'accept.intent');intent=parse(raw);need(raw==canonical(intent));return intent
def _persist(out,name,tmpname,value):
    # Process-owned private spool only. Never write to projector secret mount.
    _private_spool(out)
    need((name,tmpname) in (('handoff.json','.handoff.pending'),('accept.intent','.intent.pending')))
    raw=canonical(value);need(len(raw)<=16384)
    lock=os.open(out/'handoff.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        ls=os.fstat(lock);need(stat.S_ISREG(ls.st_mode) and ls.st_uid==os.geteuid() and not ls.st_mode&0o077)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        target=out/name;tmp=out/tmpname
        if _exists(target):
            need(_read_private(target)==raw)
            if _exists(tmp):_owned(tmp);tmp.unlink()
            return
        if _exists(tmp):_owned(tmp);tmp.unlink()
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(tmp,target)
        d=os.open(out,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)
    finally:os.close(lock)
def persist_accept_intent(out,intent):
    need(type(intent)is dict and set(intent)=={'descriptor','proofSHA256','verdictSHA256'} and all(type(intent[k])is str and HEX.fullmatch(intent[k]) for k in ('proofSHA256','verdictSHA256')))
    _persist(out,'accept.intent','.intent.pending',intent)
def persist_handoff(out,descriptor):
    _persist(out,'handoff.json','.handoff.pending',descriptor)
def main():
    try:
        pin=FINAL_RELEASE_SHA256;need(type(pin)is str and HEX.fullmatch(pin));raw=MANIFEST.read_bytes();final_doc(manifest_doc(raw,pin))
        result=run_once(root=ROOT,artifact_dir=INPUT,manifest_raw=raw,manifest_pin=pin,result_dir=OUT)
        need(result.status!='HOLD')
        if result.handoff is not None:persist_handoff(OUT,result.handoff)
        print('GM independent review: '+result.status,flush=True);return 0
    except Exception:
        print('GM independent review: HOLD',flush=True);return 78
if __name__=='__main__':raise SystemExit(main())
