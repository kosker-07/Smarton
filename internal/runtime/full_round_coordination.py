"""Bound full-round status and conservative next-action routing.
No claim, provider, raw credentials, publishing or new owner approval. Existing
canonical actor entrypoints are the sole authority for actual work.
"""
from contextlib import closing
from dataclasses import dataclass
import re
_ROLES=frozenset(("GM",*(f"A{i:02}" for i in range(1,16))))
_SIGNATURE="snapshot_v1.full_round_tick()"
@dataclass(frozen=True,slots=True)
class FullRound:
    roles:tuple
    next_actions:tuple
    live_ready:bool=False
    reviewed_count:int=0
    required_reviews:int=15
    materialized_copy_verified:bool=False
    technical_round_complete:bool=False
def classify(data):
    if type(data) is not list or len(data)!=16:return None
    by={}
    for row in data:
        if type(row) is not dict or row.get("role") not in _ROLES or row["role"] in by:return None
        by[row["role"]]=row
    if set(by)!=_ROLES:return None
    states={r:by[r].get("state") for r in _ROLES}
    known={"EXACT_FIXTURE_MEDIA_ACCEPTED","EXACT_DRAFT_ACCEPTED","WAIT_CANONICAL_ADMISSION","WAIT_EXISTING_AUTHORITY","MEDIA_ADMISSION_HOLD","MEDIA_CUSTODY_HOLD","MEDIA_EXECUTION_HOLD","ACCEPTANCE_UNVERIFIED","MAPPING_INVALID","RUNNING","REVIEW_PENDING","FAILED","CANCELLED","CLOSED","EXPIRED","RETRY_WAIT","UNKNOWN_EXTERNAL","INDEPENDENT_REVIEWS"}
    if any(type(s) is not str or s not in known for s in states.values()):return None
    accepted={"EXACT_DRAFT_ACCEPTED","EXACT_FIXTURE_MEDIA_ACCEPTED"}
    roles=_ROLES-{"A15"}
    reviewed=sum(states[r] in accepted for r in roles)
    a15=by["A15"]
    if (states["A15"]!="INDEPENDENT_REVIEWS" or type(a15.get("verified")) is not int or a15["verified"]!=reviewed
        or type(a15.get("required")) is not int or a15["required"]!=15 or type(a15.get("materialized_copy_verified")) is not bool):return None
    copy=a15["materialized_copy_verified"]
    if copy!=(type(a15.get("materialized_copy_review")) is str):return None
    jobs=[by[r].get("job") for r in roles if by[r].get("job") is not None]
    if any(type(j) is not str for j in jobs) or len(jobs)!=len(set(jobs)):return None
    for r in roles:
        row=by[r];done=states[r] in accepted;fixture=states[r]=="EXACT_FIXTURE_MEDIA_ACCEPTED"
        if type(row.get("fixture_only")) is not bool or row["fixture_only"]!=fixture:return None
        if fixture and r not in {"A04","A05"}:return None
        if done and (type(row.get("review")) is not str or type(row.get("digest")) is not str or not re.fullmatch("[a-f0-9]{64}",row["digest"])):return None
        if not done and (row.get("review") is not None or row.get("digest") is not None):return None
    actions=[]
    first=("A01","A02","A13","A14","GM")
    second=("A03","A06","A07","A08","A09","A10","A11","A12")
    if any(states[r]!="EXACT_DRAFT_ACCEPTED" for r in first):actions.append("CHECK_INITIAL_CANONICAL_ROUND")
    elif any(states[r]=="WAIT_CANONICAL_ADMISSION" for r in second):actions.append("CHECK_EXISTING_SPECIALIST_OWNER_PLAN")
    if states["A03"]!="EXACT_DRAFT_ACCEPTED" or not copy:actions.append("CHECK_A06_MATERIALIZED_COPY_BEFORE_A03")
    if any(states[r]=="MEDIA_ADMISSION_HOLD" for r in ("A04","A05")):actions.append("CHECK_EXISTING_MEDIA_OWNER_PLAN")
    if any(states[r] in ("MEDIA_EXECUTION_HOLD","MEDIA_CUSTODY_HOLD") for r in ("A04","A05")):actions.append("CHECK_EXISTING_MEDIA_RIGHTS_AND_CUSTODY_GATES")
    if any(states[r]=="WAIT_EXISTING_AUTHORITY" for r in _ROLES):actions.append("CHECK_EXISTING_QUEUE_AND_SOURCE_GATES")
    if any(states[r]=="REVIEW_PENDING" for r in _ROLES):actions.append("CHECK_INDEPENDENT_A15_REVIEW")
    if any(states[r] in ("ACCEPTANCE_UNVERIFIED","MAPPING_INVALID","UNKNOWN_EXTERNAL") for r in _ROLES):actions.append("REVIEW_CANONICAL_BLOCKER_NO_RETRY")
    complete=reviewed==15 and copy
    if complete:actions.append("CHECK_FINAL_GM_AND_RELEASE_GATES")
    return FullRound(tuple(sorted((r,states[r]) for r in _ROLES)),tuple(actions),False,reviewed,15,copy,complete)
class FullRoundCoordinator:
    def __init__(self,connect,*,expected_database,body_sha256,enabled=False):
        self._connect=connect;self._db=expected_database;self._pin=body_sha256;self._enabled=enabled is True
    def tick(self):
        if not self._enabled or not callable(self._connect) or type(self._pin) is not str or not re.fullmatch("[a-f0-9]{64}",self._pin):return None
        try:
            with closing(self._connect()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":return None
                with db.transaction():
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp");db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                    v=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                     NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication),
                     NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                     FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if v!=(self._db,"customer_strategy_full_round_reader","customer_strategy_full_round_reader",True,True,True):return None
                    pin=db.execute("""SELECT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure(%s) AND p.prosecdef AND p.provolatile='v'
                       AND pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                       AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s AND has_function_privilege(current_user,p.oid,'EXECUTE')
                       AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN(p.proowner,(SELECT oid FROM pg_roles WHERE rolname=current_user)))),
                       NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND p.oid<>to_regprocedure(%s) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                       NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relkind IN('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(_SIGNATURE,self._pin,_SIGNATURE)).fetchone()
                    if pin!=(True,True,True):return None
                    rows=db.execute("SELECT snapshot_v1.full_round_tick()").fetchall()
                    answer=classify(rows[0][0]) if len(rows)==1 and len(rows[0])==1 else None
            return answer
        except Exception:return None
