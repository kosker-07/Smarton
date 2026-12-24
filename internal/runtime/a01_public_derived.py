"""Independent A01 public-content check + exact derived A02 evidence adapter.
No source fetch, model dispatch, publication, or generic review flag.
"""
from hashlib import sha256
from contextlib import contextmanager,closing
from dataclasses import dataclass
import json,re
from internal.runtime.a01_public_evidence import PublicSnapshot,WEB,ADS
from internal.skills.role_execution import ExecutionKey,ApprovedEvidence,_key_ok
from internal.skills.role_envelope import ArtifactInput
from internal.skills.gm_strategy_output import _localized

_KIND='A01_public_competitor_profile'
_HASH=re.compile(r'[a-f0-9]{64}',re.ASCII)
_ID=re.compile(r'a01-public-[a-f0-9]{64}',re.ASCII)
_RID=re.compile(r'a01-[a-f0-9]{32}',re.ASCII)
_SAFE=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
_CLASS={'public_offer_visible':'public_offer','public_pricing_visible':'public_offer','public_business_positioning':'public_positioning',
        'public_educational_content':'public_content','public_ad_observed':'observed_ad','public_ad_image_observed':'observed_ad','public_ad_video_observed':'observed_ad'}
_SIGS={'a01_derived_projector':('snapshot_v1.a01_project_public(text,text,text,bigint,text,bytea)',),
       'a01_derived_reader':('snapshot_v1.a01_read_derived(text,text,text,text,text,bigint,text,bigint,text,text)',),
       'a01_review_source_reader':('snapshot_v1.a01_review_public_sources(text,text,text,bigint,text,text)',)}

def _h(v):return sha256(v).hexdigest()
def _unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):raise ValueError('duplicate')
    return result
def _safe_text(value,maxlen):return _localized(value,maxlen)

@dataclass(frozen=True,slots=True)
class IndependentPublicCheck:
    artifact_sha256:str
    receipt_ids:tuple
    source_shas:tuple
    proof_sha256:str

def verify_public_content(raw,expected_sha,source_records):
    """Deterministic evidence test; does not independently assert free-text truth.

    A separate A15 reviewer must explicitly assess the exact artifact and
    verifiable source context before recording PASS. The derived summary
    never includes the model's narrative or any inferred classification.
    """
    if type(raw) is not bytes or not 0<len(raw)<=65536 or type(expected_sha) is not str or _h(raw)!=expected_sha:
        raise ValueError('exact parent mismatch')
    if type(source_records) is not dict or len(source_records)!=2:raise ValueError('two source records required')
    records={}
    for rid,content in source_records.items():
        if type(rid) is not str or not _RID.fullmatch(rid) or type(content) is not bytes:raise ValueError('source bounds')
        d=json.loads(content,object_pairs_hook=_unique)
        source=PublicSnapshot(d['kind'],d['sourceUrl'],d['capturedAtUtcEpoch'],d['observation'],d['channel'])
        if source.normalized()!=content:raise ValueError('source mismatch')
        records[rid]=source
    if {r.kind for r in records.values()}!={WEB,ADS}:raise ValueError('distinct source roles')
    d=json.loads(raw,object_pairs_hook=_unique)
    if (d.get('role'),d.get('skill'),d.get('status'),d.get('result_schema_version'),d.get('artifact_state'),d.get('execution_authorized'))!=('A01','marketing-competitor-profiling','DRAFT',2,'DRAFT_REVIEW_REQUIRED',False):
        raise ValueError('public draft unavailable')
    artifact=d.get('artifact')
    if type(artifact) is not dict or artifact.get('kind')!='A01_competitor_profile' or type(artifact.get('items')) is not list or not 1<=len(artifact['items'])<=8:
        raise ValueError('public draft unavailable')
    seen=set()
    for item in artifact['items']:
        refs=item.get('evidence_ids');classification=item.get('classification')
        if type(refs) is not list or not 1<=len(refs)<=2 or any(type(r) is not str or r not in records for r in refs) or len(set(refs))!=len(refs):raise ValueError('source reference invalid')
        matching=[r for r in refs if _CLASS.get(records[r].observation)==classification]
        if not matching:raise ValueError('observation relabeled or inferred')
        _safe_text(item.get('title'),120);_safe_text(item.get('interpretation'),480)
        seen.update(matching)
    if seen!=set(records):raise ValueError('incomplete observation coverage')
    limitations=artifact.get('limitations')
    if type(limitations) is not list or not 1<=len(limitations)<=4:raise ValueError('missing review limitations')
    for value in limitations:_safe_text(value,240)
    ids=tuple(sorted(records));shas=tuple(_h(source_records[r]) for r in ids)
    proof=_h(('a01-public-content-v1:'+expected_sha+':'+':'.join(shas)).encode())
    return IndependentPublicCheck(expected_sha,ids,shas,proof)

def exact_review_pass_digest(check,reviewer):
    if type(check) is not IndependentPublicCheck or type(reviewer) is not str or not _SAFE.fullmatch(reviewer):raise ValueError('review identity')
    return _h(('a01-public-review-pass-v1:'+check.artifact_sha256+':'+check.proof_sha256+':'+reviewer).encode())

@contextmanager
def _transaction(connect,role,database):
    with closing(connect()) as db:
        if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError('connection')
        with db.transaction():
            db.execute('SET LOCAL search_path=pg_catalog,pg_temp');db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
            row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
             rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
             NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
             FROM pg_roles r WHERE rolname=current_user""").fetchone()
            if row!=(database,role,role,True,True,True):raise ValueError('identity')
            sig=_SIGS[role][0]
            acl=db.execute("""SELECT p.prosecdef,pg_get_userbyid(p.proowner)='snapshot_owner',p.provolatile='v',
             cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
             has_function_privilege(current_user,p.oid,'EXECUTE'),
             NOT EXISTS(SELECT 1 FROM pg_proc other JOIN pg_namespace n ON n.oid=other.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND other.oid<>p.oid AND has_function_privilege(current_user,other.oid,'EXECUTE')),
             NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
             FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()
            if acl!=(True,)*7:raise ValueError('ACL')
            yield db

class A01PublicProjector:
    def __init__(self,connect,*,expected_database):self._connect=connect;self._db=expected_database
    def project(self,key,raw,check):
        try:
            if not _key_ok(key) or type(check) is not IndependentPublicCheck or type(raw) is not bytes or _h(raw)!=check.artifact_sha256:return None
            with _transaction(self._connect,'a01_derived_projector',self._db) as db:
                if db.execute("SELECT current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')").fetchone()!=('0','0'):return None
                rows=db.execute('SELECT * FROM snapshot_v1.a01_project_public(%s,%s,%s,%s,%s,%s)',(key.tenant,key.subject,key.job_id,key.lease_generation,'draft-'+check.artifact_sha256,raw)).fetchall()
                if len(rows)!=1 or len(rows[0])!=2:return None
                ident,digest=rows[0]
                return (ident,digest) if ident=='a01-public-'+digest and _HASH.fullmatch(digest) and digest!=check.artifact_sha256 else None
        except Exception:return None

class A02PublicEvidenceReader:
    def __init__(self,connect,*,expected_database,provider='openai'):
        if provider not in ('openai','deepseek'):raise ValueError('evidence provider')
        self._provider=provider
        self._connect=connect;self._db=expected_database
    def read(self,key,*,derived_id,digest,scope_id,scope_generation,job_sha):
        try:
            if not _key_ok(key) or any(type(v) is not str for v in (derived_id,digest,scope_id,job_sha)) or not _ID.fullmatch(derived_id) or derived_id!='a01-public-'+digest or not _HASH.fullmatch(digest) or not _HASH.fullmatch(job_sha) or not _SAFE.fullmatch(scope_id) or type(scope_generation) is not int or scope_generation<1:return None
            with _transaction(self._connect,'a01_derived_reader',self._db) as db:
                rows=db.execute('SELECT * FROM snapshot_v1.a01_read_derived(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(key.tenant,key.subject,derived_id,key.job_id,key.worker_actor,key.lease_generation,scope_id,scope_generation,job_sha,digest)).fetchall()
                if len(rows)!=1 or len(rows[0])!=4:return None
                kind,h,raw,producer=rows[0]
                if kind!=_KIND or h!=digest or type(raw) is not bytes or _h(raw)!=digest or type(producer) is not str or not _SAFE.fullmatch(producer) or producer==key.worker_actor:return None
                doc=json.loads(raw,object_pairs_hook=_unique)
                if doc.get('kind')!=_KIND or doc.get('executionAuthorized') is not False or doc.get('classification')!='public_observations_only' or doc.get('audience')!='adult_general_only' or len(doc.get('sourceObservations',[]))!=2:return None
                ref=ArtifactInput(derived_id,key.tenant,_KIND,digest,'AGENT_ARTIFACT','A01',True,producer_id=producer)
                return ref,ApprovedEvidence(key.tenant,derived_id,digest,raw,True,self._provider,scope_id)
        except Exception:return None

class A01ReviewSourceReader:
    """Dedicated evidence/A15 source reader; acceptance and provider authority absent."""
    def __init__(self,connect,*,expected_database):self._connect=connect;self._db=expected_database
    def read(self,key,*,parent_digest,review_actor):
        try:
            if not _key_ok(key) or type(parent_digest) is not str or not _HASH.fullmatch(parent_digest) or type(review_actor) is not str or not _SAFE.fullmatch(review_actor) or review_actor==key.worker_actor:return None
            with _transaction(self._connect,'a01_review_source_reader',self._db) as db:
                rows=db.execute('SELECT * FROM snapshot_v1.a01_review_public_sources(%s,%s,%s,%s,%s,%s)',(key.tenant,key.subject,key.job_id,key.lease_generation,'draft-'+parent_digest,review_actor)).fetchall()
                if len(rows)!=2:return None
                values={}
                for rid,digest,raw in rows:
                    if type(rid) is not str or not _RID.fullmatch(rid) or rid in values or type(raw) is not bytes or _h(raw)!=digest:return None
                    values[rid]=raw
                return values
        except Exception:return None
