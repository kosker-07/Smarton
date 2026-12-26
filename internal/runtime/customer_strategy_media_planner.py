"""Default-off media planner for the exact existing reviewed four-RPC profile.

Only the media planning function is invoked. The canonical SQL decides the
current independently accepted A06 materialized child, GM/owner opt-in,
original request window and exact parent lineage. Planning does not reserve
funds, bind rights, authorize a key, claim work, generate assets, or publish.
"""
from contextlib import closing
from internal.runtime.customer_strategy_specialist_planner import _PINS as _SPECIALIST_PINS,_ROLE,_KEY

_SIGNATURE="snapshot_v1.plan_customer_strategy_media(text,text)"
_MEDIA_PINS=(
    ("snapshot_v1.plan_specialist_copy_child(text,text)","d0a110198b11421d7a261b2b8ea4910350cdf0321a3a7747fab4803de5b62cc6","v",True,(_ROLE,)),
    ("snapshot_v1.media_plan_current(text,text,text)","7130a3f74a1d995854815bd1f8ba1e77a8505926bc71b348984c7ae8eaf9cb40","v",False,()),
    ("snapshot_v1.plan_customer_strategy_media(text,text)","beb5620b93572144b221bccea00a701878b7e2c94bce0f4e94da52c58a88c9e7","v",True,(_ROLE,)),
    ("snapshot_v1.media_job_current(text,text,text,text)","93e67b9ef5dda12f8c33f763cfce7fee33b21e283159a71adaaa3ba7750e7bee","v",True,(_ROLE,"customer_strategy_specialist_owner")),
    ("snapshot_v1.media_actual_copy_lineage(text,text,text)","82d667fe3fa8da2d066fbf9e9633dd03309b5be6c9f6a0fdd3d8f1331ed3c43d","v",False,()),
    ("snapshot_v1.specialist_source_rules()","b232e54adbb7f2a086c1bf91ce0dcb5596b254fa2721b46d627a83d6e1e873d0","i",False,()),
    ("snapshot_v1.specialist_source_tuple_sha(jsonb)","b7f7e03a9906c19bd75113a5408e75c8962f147354134912150bf6a7ddb6ea07","i",False,()),
)
_PINS=tuple((sig,digest,vol,endpoint,(_ROLE,) if endpoint else ()) for sig,digest,vol,endpoint in _SPECIALIST_PINS)+_MEDIA_PINS
_RPC=tuple(sig for sig,digest,vol,endpoint,roles in _PINS if _ROLE in roles)
assert len(_RPC)==4

class CustomerStrategyMediaPlanner:
    def __init__(self,connect,*,expected_database,subject,enabled=False):
        if type(expected_database) is not str or not expected_database or type(subject) is not str or not 1<=len(subject.encode())<=256:
            raise ValueError("one configured customer subject")
        self._connect=connect;self._db=expected_database;self._subject=subject
        self._enabled=enabled is True

    def plan(self,key):
        """PLANNED/ALREADY/REFUSED/UNCLEAR; never dispatch or execution.
        No automatic retry, fallback, account check or inferred media approval.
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
                    for signature,digest,volatility,definer,roles in _PINS:
                        row=db.execute("""SELECT p.prosecdef=%s AND p.provolatile::text=%s AND
                            pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1
                            AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                            AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s
                            AND has_function_privilege(current_user,p.oid,'EXECUTE')=%s
                            AND (SELECT coalesce(array_agg(r.rolname::text ORDER BY r.rolname::text),ARRAY[]::text[])
                              FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                              JOIN pg_roles r ON r.oid=a.grantee WHERE a.grantee<>p.proowner)= %s::text[]
                            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                              WHERE a.grantee<>p.proowner AND (a.grantee=0 OR a.privilege_type<>'EXECUTE' OR a.is_grantable))
                            FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(definer,volatility,digest,_ROLE in roles,sorted(roles),signature)).fetchone()
                        if row!=(True,):return "REFUSED"
                    acl=db.execute("""SELECT
                      (SELECT count(*) FROM pg_proc p WHERE p.oid=ANY(ARRAY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) x))
                       AND has_function_privilege(current_user,p.oid,'EXECUTE'))=4,
                      NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                        WHERE n.nspname IN('snapshot_v1','profile_v1','media_v1') AND NOT(p.oid=ANY(ARRAY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) x)))
                        AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                      NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                        WHERE n.nspname IN('snapshot_v1','profile_v1','media_v1') AND c.relkind IN('r','p','v','m','f')
                        AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
                        OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(list(_RPC),list(_RPC))).fetchone()
                    if acl!=(True,True,True):return "REFUSED"
                    rows=db.execute("SELECT snapshot_v1.plan_customer_strategy_media(%s,%s)",(self._subject,key)).fetchall()
                    if rows not in ([("PLANNED",)],[("ALREADY",)],[("REFUSED",)]):return "UNCLEAR"
                    result=rows[0][0]
                return result
        except Exception:return "UNCLEAR"
