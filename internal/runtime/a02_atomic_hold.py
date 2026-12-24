"""Explicit source-bound budget hold, no provider call or automatic retry."""
from contextlib import closing
from internal.budget.postgres import Decision,StorageError
from internal.runtime.a02_source_plan import A02SourcePlan

ROLE='a02_hold_writer'
PINS=['7db594c807a6ea03d0ac79d41ab3942daf621f8b35435c4d4cbb4a683d14aa8a','25f03f47e2702565ba40f2048d1d8c288a364724b5f21c8ee5e223686b336142']
SIGNATURE='snapshot_v1.reserve_a02_operating(text,text,text,text,bigint,text,bigint,text)'
class A02AtomicHold:
    def __init__(self,connections,*,expected_database):
        if not callable(connections) or type(expected_database)is not str or not expected_database:raise ValueError('A02 hold configuration')
        self.connections=connections;self.database=expected_database
    def reserve(self,plan,*,enabled):
        if type(plan)is not A02SourcePlan or enabled is not True:return Decision('stopped')
        try:
            with closing(self.connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
                with db.transaction():
                    db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
                    db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                    db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                    row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                      nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.budget_subject',true),''),
                      rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                      FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if row!=(self.database,ROLE,ROLE,True,None,None,True,True):raise ValueError()
                    acl=db.execute("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
                       AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                       NOT EXISTS(SELECT 1 FROM pg_proc x JOIN pg_namespace n ON n.oid=x.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND x.oid<>p.oid AND has_function_privilege(current_user,x.oid,'EXECUTE')),
                       NOT EXISTS(SELECT 1 FROM pg_class x JOIN pg_namespace n ON n.oid=x.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND x.relkind IN ('r','p','v','m','f') AND
                       (has_any_column_privilege(current_user,x.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,x.oid,'DELETE,TRUNCATE,TRIGGER')))
                       AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=ANY(%s)
                       FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(PINS,SIGNATURE)).fetchone()
                    if acl!=(True,True,True,True):raise ValueError()
                    rows=db.execute('SELECT * FROM snapshot_v1.reserve_a02_operating(%s,%s,%s,%s,%s,%s,%s,%s)',plan._args()).fetchall()
                    if len(rows)!=1 or rows[0] not in (('reserved','HELD'),('replay','HELD'),('stopped',None),('conflict',None),('limit',None),('missing_budget',None),('invalid',None)):raise ValueError()
                    return Decision(*rows[0])
        except Exception:raise StorageError('A02 atomic hold transaction unconfirmed; reconcile exact key') from None
