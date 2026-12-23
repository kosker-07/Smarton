"""Proposed exact pre-authorized lease claim; no provider I/O."""
from internal.skills.role_execution import ExecutionKey
from internal.queue.postgres import Lease
from internal.skills.role_attempts import RoleAttemptRepository

_SIG="snapshot_v1.claim_preapproved_a14(text,text,text,text,text,text,text)"

class A14Claim:
    def __init__(self,connect,*,scope,job_key,scope_grant_id,credential_ref,configuration_sha256,expected_database):
        self._connect=connect;self._scope=scope;self._job=job_key;self._grant=scope_grant_id
        self._ref=credential_ref;self._config=configuration_sha256;self._db=expected_database
    def _repo(self):
        # Same dedicated attempt role and identity fences, no queue-runtime
        # role credential involved. Key generation here is only transaction
        # GUC scope; actual SQL derives/validates next generation.
        key=ExecutionKey(self._scope.tenant,self._scope.subject,self._job,self._scope.actor,1)
        return RoleAttemptRepository(self._connect,key,lambda _:None,expected_database=self._db,production_mode=True)
    def ready(self):
        try:
            return self._repo()._run("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),p.prosecdef,
                    pg_get_userbyid(p.proowner)='snapshot_owner',p.provolatile='v' AND cardinality(p.proconfig)=1
                    AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                    FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(_SIG,))==[(True,True,True,True)]
        except Exception:return False
    def vault_ready(self):
        k=ExecutionKey(self._scope.tenant,self._scope.subject,self._job,self._scope.actor,1)
        try:
            return self._repo()._run("SELECT snapshot_v1.customer_vault_a14_ready(%s,%s,%s,%s,%s,%s)",
               (k.tenant,k.subject,k.job_id,k.worker_actor,self._ref,self._config))==[(True,)]
        except Exception:return False
    def claim(self):
        k=ExecutionKey(self._scope.tenant,self._scope.subject,self._job,self._scope.actor,1)
        # Do not catch an uncertain commit as IDLE; QueueWorker must HOLD.
        rows=self._repo()._run("SELECT "+_SIG.split("(")[0]+"(%s,%s,%s,%s,%s,%s,%s)",
            (k.tenant,k.subject,k.job_id,k.worker_actor,self._grant,self._ref,self._config))
        if rows==[(None,)]:return None
        if len(rows)!=1 or len(rows[0])!=1 or type(rows[0][0]) is not int or rows[0][0] not in (1,2):
            raise ValueError("claim response unavailable")
        return Lease(rows[0][0])
