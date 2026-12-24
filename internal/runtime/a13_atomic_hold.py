"""Explicit source-bound budget hold, no provider call or automatic retry."""
from contextlib import closing
from internal.budget.postgres import Decision,StorageError
from dataclasses import dataclass
from internal.skills.role_execution import ExecutionKey

ROLE='a13_hold_writer'
SIGNATURE='snapshot_v1.reserve_a13_operating(text,text,text,text,bigint,text,bigint,text,bigint)'
def _within(db,rest):
    """No statement of this transaction waits longer than 5 s, or than rest milliseconds."""
    db.execute("SELECT pg_catalog.set_config('lock_timeout',%s,true),pg_catalog.set_config('statement_timeout',%s,true)",(str(min(3000,rest)),str(min(5000,rest))))
def _exact(db,database,role,signature,rest=5000):
    """This login, this one function and nothing else, or no call."""
    db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
    db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
    _within(db,rest)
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
    lease_until:int # exactly the approved one; the database refuses any other
    def _args(self):
        k=self.key
        return (k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,self.scope_id,self.scope_generation,self.job_sha256,self.lease_until)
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
                    rows=db.execute('SELECT * FROM snapshot_v1.reserve_a13_operating(%s,%s,%s,%s,%s,%s,%s,%s,%s)',plan._args()).fetchall()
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
# closed: never held, and the database will refuse this hold from now on. settled: a worker used it and the money is settled.
# claimed: kept, and it needs its own evidence. missing: no hold yet, and none is ruled out.
_ANSWERS=('released','replay','settled','closed','claimed','missing','stopped')
class _Unused:
    """Gives back a hold that no worker claimed. After a claim, or after a send, it never does."""
    def __init__(self,connections,*,expected_database):
        if not callable(connections) or type(expected_database)is not str or not expected_database:raise ValueError('release configuration')
        self.connections=connections;self.database=expected_database
    def release_many(self,holds,*,enabled,left=lambda:60.0):
        """One connection, one transaction for each exact hold; one answer for each. 'unconfirmed' may be repeated.

        left() is what remains of the caller's time: nothing begins without it, and a statement may
        not wait longer than it. 'late' was never begun. Only one round of this login runs at a
        time in the whole database; another one gets 'busy' and has asked about nothing."""
        said=['stopped' if enabled is not True or type(key)is not HoldKey or not self._role(role) else 'unconfirmed' for role,key in holds]
        if 'unconfirmed' not in said:return said
        other=lambda word:[word if x=='unconfirmed' else x for x in said]
        if left()<=0:return other('late')
        try:
            with closing(self.connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
                alone=db.execute('SELECT pg_catalog.pg_try_advisory_lock(pg_catalog.hashtextextended(%s,721205))',(self.LOGIN,)).fetchone()==(True,);db.commit()
                if not alone:return other('busy')
                for i,(role,key) in enumerate(holds):
                    if said[i]!='unconfirmed':continue
                    rest=int(left()*1000)
                    if rest<=0:said[i]='late';continue
                    try:
                        with db.transaction():
                            _exact(db,self.database,self.LOGIN,self.SIGNATURE,rest)
                            args=(*((role,) if self.ROLES else ()),*key._args())
                            rest=int(left()*1000)
                            if rest<=0:said[i]='late';continue
                            _within(db,rest)
                            rows=db.execute('SELECT '+self.SIGNATURE.split('(')[0]+'('+','.join(['%s']*len(args))+')',args).fetchall()
                            if len(rows)!=1 or rows[0][0] not in _ANSWERS:raise ValueError()
                        said[i]=rows[0][0] # only after the commit
                    except Exception:
                        if db.closed:break
        except Exception:pass
        return said
class A13UnusedHold(_Unused):
    LOGIN='a13_hold_releaser';SIGNATURE='snapshot_v1.release_a13_unused(text,text,text,bigint)';ROLES=()
    def _role(self,role):return role is None
class RoleUnusedHold(_Unused):
    """A01, A02, A14 and GM: only once the lease of the unclaimed hold is over."""
    LOGIN='role_hold_releaser';SIGNATURE='snapshot_v1.release_role_unused(text,text,text,text,bigint)';ROLES=('A01','A02','A14','GM')
    def _role(self,role):return role in self.ROLES
