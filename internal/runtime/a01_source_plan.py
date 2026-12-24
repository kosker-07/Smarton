"""A01 source-only planned input and currently authorized running evidence."""
from contextlib import closing
from hashlib import sha256
from internal.skills.role_execution import ExecutionKey,ApprovedEvidence,_key_ok
from internal.skills.role_attempts import _digest
from internal.skills.role_envelope import RoleJob,ArtifactInput
from internal.runtime.a01_public_evidence import PublicEvidenceReader,WEB,ADS

class A01SourcePlan:
    def __init__(self,*,key,job,scope_id,scope_generation,planned_connections,running_connections,expected_database,provider='openai'):
        if (not _key_ok(key) or type(job) is not RoleJob or job.tenant!=key.tenant or job.actor_id!=key.worker_actor
            or len(job.inputs)!=2 or {r.kind for r in job.inputs}!={WEB,ADS}
            or any(type(r) is not ArtifactInput or r.tenant!=key.tenant or r.provenance!='PUBLIC_EVIDENCE' or r.producer_role is not None or r.verified is not True for r in job.inputs)
            or len({r.id for r in job.inputs})!=2 or len({r.digest for r in job.inputs})!=2
            or type(scope_id) is not str or type(scope_generation) is not int or scope_generation<1 or provider not in ('openai','deepseek')):raise ValueError('A01 exact source plan')
        self.provider=provider;self.key=key;self.job=job;self.scope_id=scope_id;self.scope_generation=scope_generation;self.job_sha=_digest(job)
        self._connections=planned_connections;self._db=expected_database
        self._running=PublicEvidenceReader(running_connections,expected_database=expected_database,provider=provider)
    def _args(self):return (self.key.tenant,self.key.subject,self.key.job_id,self.key.worker_actor,self.key.lease_generation,self.scope_id,self.scope_generation,self.job_sha)
    def _execute(self,query,args):
        with closing(self._connections()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':return []
            with db.transaction():
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                identity=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                 rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                 NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                 FROM pg_roles r WHERE rolname=current_user""").fetchone()
                if identity!=(self._db,'a01_plan_reader','a01_plan_reader',True,True,True):return []
                signatures=['snapshot_v1.a01_plan_ready(text,text,text,text,bigint,text,bigint,text)',
                  'snapshot_v1.a01_read_planned_public(text,text,text,text,bigint,text,bigint,text,text,text,text)']
                acl=db.execute("""SELECT
                (SELECT count(*)=2 FROM pg_proc p WHERE p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x))
                 AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v'
                 AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                 AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
                  AND NOT(p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x))) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
                    AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(signatures,signatures)).fetchone()
                if acl!=(True,True,True):return []
                return db.execute(query,args).fetchall()
    def ready(self):
        try:return self._execute('SELECT snapshot_v1.a01_plan_ready(%s,%s,%s,%s,%s,%s,%s,%s)',self._args())==[(True,)]
        except Exception:return False
    def planned(self,key,receipt_id):
        try:
            if key!=self.key:return None
            ref=next(r for r in self.job.inputs if r.id==receipt_id)
            rows=self._execute('SELECT * FROM snapshot_v1.a01_read_planned_public(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*self._args(),ref.id,ref.kind,ref.digest))
            if len(rows)!=1 or len(rows[0])!=3:return None
            kind,digest,content=rows[0]
            if (kind,digest)!=(ref.kind,ref.digest) or type(content) is not bytes or not 0<len(content)<=1024 or sha256(content).hexdigest()!=digest:return None
            return ApprovedEvidence(key.tenant,ref.id,digest,content,True,self.provider,self.scope_id)
        except Exception:return None
    def current(self,key,receipt_id):
        try:
            if key!=self.key:return None
            ref=next(r for r in self.job.inputs if r.id==receipt_id)
            pair=self._running.read(key,receipt_id=ref.id,kind=ref.kind,expected_sha=ref.digest,scope_id=self.scope_id,scope_generation=self.scope_generation,job_sha=self.job_sha)
            return pair[1] if pair is not None and pair[0]==ref else None
        except Exception:return None
    def both_current(self,key):
        return key==self.key and all(self.current(key,r.id) is not None for r in self.job.inputs)
