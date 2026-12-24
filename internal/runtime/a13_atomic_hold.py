"""Explicit source-bound budget hold, no provider call or automatic retry."""
from contextlib import closing
from internal.budget.postgres import Decision,StorageError
from dataclasses import dataclass
from internal.skills.role_execution import ExecutionKey

ROLE='a13_hold_writer'
SIGNATURE='snapshot_v1.reserve_a13_operating(text,text,text,text,bigint,text,bigint,text)'
def _exact(db,database,role,signature):
    """This login, this one function and nothing else, or no call."""
    db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
    db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
    db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
    row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
      nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.budget_subject',true),''),
      rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
      FROM pg_roles r WHERE rolname=current_user""").fetchone()
    if row!=(database,role,role,True,None,None,True,True):raise ValueError()
    acl=db.execute("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
       AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
       NOT EXISTS(SELECT 1 FROM pg_proc x JOIN pg_namespace n ON n.oid=x.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND x.oid<>p.oid AND has_function_privilege(current_user,x.oid,'EXECUTE')),
       NOT EXISTS(SELECT 1 FROM pg_class x JOIN pg_namespace n ON n.oid=x.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND x.relkind IN ('r','p','v','m','f') AND
       (has_any_column_privilege(current_user,x.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,x.oid,'DELETE,TRUNCATE,TRIGGER')))
       FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(signature,)).fetchone()
    if acl!=(True,True,True,True):raise ValueError()
@dataclass(frozen=True,slots=True)
class A13HoldRequest:
    """The exact job; its sources are read in the database, not believed from here."""
    key:ExecutionKey
    scope_id:str
    scope_generation:int
    job_sha256:str
    def _args(self):
        k=self.key
        return (k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,self.scope_id,self.scope_generation,self.job_sha256)
class A13AtomicHold:
    def __init__(self,connections,*,expected_database):
        if not callable(connections) or type(expected_database)is not str or not expected_database:raise ValueError('A13 hold configuration')
        self.connections=connections;self.database=expected_database
    def reserve(self,plan,*,enabled):
        if type(plan)is not A13HoldRequest or type(plan.key)is not ExecutionKey or enabled is not True:return Decision('stopped')
        try:
            with closing(self.connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
                with db.transaction():
                    _exact(db,self.database,ROLE,SIGNATURE)
                    rows=db.execute('SELECT * FROM snapshot_v1.reserve_a13_operating(%s,%s,%s,%s,%s,%s,%s,%s)',plan._args()).fetchall()
                    if len(rows)!=1 or rows[0] not in (('reserved','HELD'),('replay','HELD'),('stopped',None),('conflict',None),('limit',None),('missing_budget',None),('invalid',None)):raise ValueError()
                    return Decision(*rows[0])
        except Exception:raise StorageError('A13 atomic hold transaction unconfirmed; reconcile exact key') from None

@dataclass(frozen=True,slots=True)
class HoldKey:
    """What a release is about, and all that it is checked against."""
    tenant:str
    subject:str
    job_id:str
    lease_generation:int
    def _args(self):return (self.tenant,self.subject,self.job_id,self.lease_generation)
RELEASER='a13_hold_releaser'
RELEASE_SIGNATURE='snapshot_v1.release_a13_unused(text,text,text,bigint)'
class A13UnusedHold:
    """Gives back a hold that no worker claimed. After a claim, or after a send, it never does."""
    def __init__(self,connections,*,expected_database):
        if not callable(connections) or type(expected_database)is not str or not expected_database:raise ValueError('A13 release configuration')
        self.connections=connections;self.database=expected_database
    def release(self,key,*,enabled):
        if type(key)is not HoldKey or enabled is not True:return 'stopped'
        try:
            with closing(self.connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
                with db.transaction():
                    _exact(db,self.database,RELEASER,RELEASE_SIGNATURE)
                    rows=db.execute('SELECT snapshot_v1.release_a13_unused(%s,%s,%s,%s)',key._args()).fetchall()
                    if len(rows)!=1 or rows[0][0] not in ('released','replay','claimed','missing','stopped'):raise ValueError()
                    return rows[0][0]
        except Exception:raise StorageError('A13 release unconfirmed; repeat the exact key') from None

ROLE_RELEASER='role_hold_releaser'
ROLE_RELEASE_SIGNATURE='snapshot_v1.release_role_unused(text,text,text,text,bigint)'
class RoleUnusedHold:
    """The same for A01, A02, A14 and GM, once the lease of the unclaimed hold is over."""
    def __init__(self,connections,*,expected_database):
        if not callable(connections) or type(expected_database)is not str or not expected_database:raise ValueError('role release configuration')
        self.connections=connections;self.database=expected_database
    def release(self,role,key,*,enabled):
        if role not in ('A01','A02','A14','GM') or type(key)is not HoldKey or enabled is not True:return 'stopped'
        try:
            with closing(self.connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
                with db.transaction():
                    _exact(db,self.database,ROLE_RELEASER,ROLE_RELEASE_SIGNATURE)
                    rows=db.execute('SELECT snapshot_v1.release_role_unused(%s,%s,%s,%s,%s)',(role,*key._args())).fetchall()
                    if len(rows)!=1 or rows[0][0] not in ('released','replay','claimed','missing','stopped'):raise ValueError()
                    return rows[0][0]
        except Exception:raise StorageError('role release unconfirmed; repeat the exact key') from None
