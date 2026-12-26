"""Default-off normal product planner adapter; existing canonical GM handoff only.

This process must receive an authenticated independent operator's fixed scope.
It does not create approvals, accept artifacts, read raw data, claim work, or
authorize a provider. Canonical planner rechecks current GM/independent review,
original run, owner opt-in and scope atomically, including on idempotent replay.
"""
from contextlib import closing
import re

_ROLE="customer_strategy_specialist_planner"
_SIGNATURE="snapshot_v1.plan_customer_strategy_specialists(text,text)"
_PINS=(
    ("snapshot_v1.specialist_stage_key(text,text)","7b907f8ca1695c1f1967756f2317ce9d5beb47866ad0e8b7725faaaed5e82274","i",False),
    ("snapshot_v1.specialist_scope(text,text)","c2933bc3a82292db00424cfdc77b894853451751bff73abfcda1aac30965f755","v",False),
    ("snapshot_v1.specialist_principal(text)","de2fd250d41ef1287f667a16c37acdc91843f6a42e35ba8b18286ba204e4e134","v",False),
    ("snapshot_v1.specialist_accepted(text,text,text,text,text)","aca115cecdb12748fb82cbeb6cafb5f4a22eda71d21847c0fe92918f7c641a94","v",False),
    ("snapshot_v1.specialist_run_current(text,text,text)","ce4ebaa10f0df9a51c1b7602252d786d935a478fd45a498d7b2f62a948536300","v",False),
    ("snapshot_v1.specialist_policy_current(text,text,text)","d68cfd4666f3e21ec83622b9a59b96461b4715b21cf6cc15fb0ef521fcb92275","v",False),
    ("snapshot_v1.plan_customer_strategy_specialists(text,text)","26e1ac467bc379307d7cd1677454334fbe0f22ecc1e3736ac14105429fb91d59","v",True),
    ("snapshot_v1.customer_strategy_stage_key(text,text)","00ec6c472dc6e2a4e492b46cf113113d4861dd22a79b3119166b9244ef9ec869","i",False),
)
_KEY=re.compile(r"[a-f0-9]{48}")
class CustomerStrategySpecialistPlanner:
    def __init__(self,connect,*,expected_database,subject,enabled=False):
        if type(expected_database) is not str or not expected_database or type(subject) is not str or not 1<=len(subject.encode())<=256:
            raise ValueError("one configured customer subject")
        self._connect=connect;self._db=expected_database;self._subject=subject
        self._enabled=enabled is True

    def plan(self,key):
        """PLANNED/ALREADY/REFUSED/UNCLEAR, never work execution or provider permission.

        After UNCLEAR don't launch any job or infer success; the operator may
        explicitly re-observe the same immutable request and the canonical
        planner's atomic duplicate fence still applies. No implicit retry.
        """
        if not self._enabled or type(key) is not str or not _KEY.fullmatch(key):return "REFUSED"
        try:
            with closing(self._connect()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":return "REFUSED"
                with db.transaction():
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='8s'")
                    db.execute("SET LOCAL jit=off")
                    ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                        rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                        NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
                        NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY')
                        FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if ident!=(self._db,_ROLE,_ROLE,True,True,True,True):return "REFUSED"
                    for signature,digest,volatility,endpoint in _PINS:
                        row=db.execute("""SELECT p.prosecdef=%s AND p.provolatile::text=%s AND
                            pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1
                            AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                            AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s
                            AND has_function_privilege(current_user,p.oid,'EXECUTE')=%s
                            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                              WHERE a.grantee<>p.proowner AND NOT(%s AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=current_user)
                              AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
                            FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(endpoint,volatility,digest,endpoint,endpoint,signature)).fetchone()
                        if row!=(True,):return "REFUSED"
                    acl=db.execute("""SELECT
                      NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                        WHERE n.nspname IN('snapshot_v1','profile_v1') AND p.oid<>to_regprocedure(%s)
                        AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                      NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                        WHERE n.nspname IN('snapshot_v1','profile_v1') AND c.relkind IN('r','p','v','m','f')
                        AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
                        OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(_SIGNATURE,)).fetchone()
                    if acl!=(True,True):return "REFUSED"
                    # No supplied digest or role list. Server canonical policy
                    # and accepted artifact provenance are the only decision.
                    rows=db.execute("SELECT snapshot_v1.plan_customer_strategy_specialists(%s,%s)",(self._subject,key)).fetchall()
                    if rows not in ([("PLANNED",)],[("ALREADY",)],[("REFUSED",)]):return "UNCLEAR"
                    result=rows[0][0]
                return result
        except Exception:return "UNCLEAR"
