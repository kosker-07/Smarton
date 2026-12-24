"""Exact three independent A02 source inputs; no caching or provider I/O."""
from contextlib import closing
from hashlib import sha256
import json,re
from internal.skills.role_execution import ExecutionKey,ApprovedEvidence,_key_ok
from internal.skills.role_attempts import _digest
from internal.skills.role_envelope import RoleJob,ArtifactInput,envelope_document,verify_envelope,validate_job
from internal.runtime.a02_typed_evidence import A02EvidenceReader,AGGREGATE,MARKET,reconstruct
from internal.runtime.a01_public_derived import A02PublicEvidenceReader
DERIVED='A01_public_competitor_profile'
_SKILL='marketing-customer-research'
_SKILL_SHA='afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0'
_ENVELOPE_SHA='d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c'
_SCOPE=re.compile('[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
_RECEIPT=re.compile(r'a02-[a-f0-9]{32}',re.ASCII)
_SIG_READY='snapshot_v1.a02_plan_ready(text,text,text,text,bigint,text,bigint,text)'
_SIG_READ='snapshot_v1.a02_read_planned(text,text,text,text,bigint,text,bigint,text)'
_SIG_PROOF='snapshot_v1.a02_sources_current(text,text,text,text,bigint,text,bigint,text)'
_PINS={_SIG_READY:'f4e471d56e038bcda843ad3354c27086c6d881e1e39f6adf797673226ec25858',_SIG_READ:'4f25fdad70217de295559d61f414eea2b875685b81e196fce5b4fc95aa376750'}
# The second body is the same proof with the provider of the approved hold (role_deepseek_v1).
_PROOFS=('821a3c9e2b5db2a0ec977fb79d7fe83a24b1c45bfd241b974d8038d200865a52','a09c1a0070876a770be19d1b75340996bf677b86b34fb5fbe213629bc694b6e6')
def _unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):raise ValueError('duplicate')
    return result
def _derived(raw,digest):
    d=json.loads(raw,object_pairs_hook=_unique)
    if (type(d) is not dict or d.get('kind')!=DERIVED or d.get('executionAuthorized') is not False or
        d.get('classification')!='public_observations_only' or d.get('audience')!='adult_general_only'
        or type(d.get('sourceObservations')) is not list or len(d['sourceObservations'])!=2
        or d.get('parentArtifactSha256')==digest):
        raise ValueError('invalid distinct public source')

class A02SourcePlan:
    def __init__(self,*,key,job,scope_id,scope_generation,planned_connections,typed_connections,derived_connections,expected_database,provider='openai'):
        if (not _key_ok(key) or type(job) is not RoleJob or job.tenant!=key.tenant or job.actor_id!=key.worker_actor
            or type(job.inputs) is not tuple or len(job.inputs)!=3 or any(type(x) is not ArtifactInput for x in job.inputs)
            or {r.kind for r in job.inputs}!={AGGREGATE,MARKET,DERIVED}
            or type(scope_id) is not str or not _SCOPE.fullmatch(scope_id) or type(scope_generation) is not int or scope_generation<1 or provider not in ('openai','deepseek')):
            raise ValueError('A02 exact three-source plan')
        envelope=verify_envelope(envelope_document('A02',_SKILL,'w10-v1',_SKILL_SHA),_ENVELOPE_SHA,'A02',_SKILL,'w10-v1',_SKILL_SHA)
        validate_job(envelope,job,frozenset(r.id for r in job.inputs),frozenset(r.digest for r in job.inputs),frozenset(h.id for h in job.handoffs))
        for r in job.inputs:
            if r.kind==DERIVED:
                if r.id!='a01-public-'+r.digest or r.producer_id==key.worker_actor:raise ValueError('distinct competitor artifact required')
            elif not _RECEIPT.fullmatch(r.id):raise ValueError('typed A02 receipt required')
        self.provider=provider;self.key=key;self.job=job;self.scope_id=scope_id;self.scope_generation=scope_generation;self.job_sha=_digest(job)
        self._planned=planned_connections;self._database=expected_database
        self._typed=A02EvidenceReader(typed_connections,expected_database=expected_database,provider=provider)
        self._derived=A02PublicEvidenceReader(derived_connections,expected_database=expected_database,provider=provider)
    def _args(self):return (self.key.tenant,self.key.subject,self.key.job_id,self.key.worker_actor,self.key.lease_generation,self.scope_id,self.scope_generation,self.job_sha)
    def _execute(self,query):
        with closing(self._planned()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':return []
            with db.transaction():
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp');db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                identity=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                 rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                 NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) FROM pg_roles r WHERE rolname=current_user""").fetchone()
                if identity!=(self._database,'a02_plan_reader','a02_plan_reader',True,True,True):return []
                names=(_SIG_READY,_SIG_READ)
                acl=db.execute("""SELECT
                 NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
                  AND NOT(p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x))) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                 NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
                  AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(list(names),)).fetchone()
                if acl!=(True,True):return []
                for sig in (*names,_SIG_PROOF):
                    row=db.execute("""SELECT p.prosecdef,pg_get_userbyid(p.proowner)='snapshot_owner',p.provolatile='v',
                     cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                     has_function_privilege(current_user,p.oid,'EXECUTE'),encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
                     FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()
                    privileged=sig in names
                    if row is None or row[:5]!=(privileged,True,True,True,privileged) or row[5] not in ((_PINS[sig],) if privileged else _PROOFS):return []
                return db.execute(query,self._args()).fetchall()
    def ready(self):
        try:return self._execute('SELECT snapshot_v1.a02_plan_ready(%s,%s,%s,%s,%s,%s,%s,%s)')==[(True,)]
        except Exception:return False
    def planned_set(self,key):
        try:
            if key!=self.key:return None
            rows=self._execute('SELECT * FROM snapshot_v1.a02_read_planned(%s,%s,%s,%s,%s,%s,%s,%s)')
            if len(rows)!=3 or any(len(r)!=5 for r in rows):return None
            refs={r.id:r for r in self.job.inputs};out={}
            for receipt,kind,digest,raw,producer in rows:
                ref=refs.get(receipt)
                if ref is None or receipt in out or (kind,digest,producer)!=(ref.kind,ref.digest,ref.producer_id) or type(raw) is not bytes or not 1<=len(raw)<=8192 or sha256(raw).hexdigest()!=digest:return None
                if kind==DERIVED:_derived(raw,digest)
                else:reconstruct(raw,kind)
                out[receipt]=ApprovedEvidence(key.tenant,receipt,digest,raw,True,self.provider,self.scope_id)
            return out if set(out)==set(refs) else None
        except Exception:return None
    def planned(self,key,receipt_id):
        result=self.planned_set(key)
        return None if result is None else result.get(receipt_id)
    def current(self,key,receipt_id):
        try:
            if key!=self.key:return None
            ref=next(r for r in self.job.inputs if r.id==receipt_id)
            kwargs=dict(scope_id=self.scope_id,scope_generation=self.scope_generation,job_sha=self.job_sha)
            pair=(self._derived.read(key,derived_id=ref.id,digest=ref.digest,**kwargs) if ref.kind==DERIVED else
                self._typed.read(key,receipt_id=ref.id,kind=ref.kind,expected_sha=ref.digest,**kwargs))
            return pair[1] if pair is not None and pair[0]==ref else None
        except Exception:return None
    def all_current(self,key):
        return key==self.key and all(self.current(key,r.id) is not None for r in self.job.inputs)
