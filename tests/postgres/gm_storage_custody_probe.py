"""Actual disposable PG16 custody metadata and same-transaction witness checks.
Called only after exact existing GM metadata gate on actual sealed six-source fixture.
No storage file access, no source materialization or GM hold/attempt/dispatch.
"""
import json,os,secrets,time
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import w07_service_harness as pg
from internal.skills.role_attempts import _digest

APP="customer_strategy_gm_custody_approver"
READ="customer_strategy_gm_custody_reader"
PLAN="gm_plan_projector"
OWNER="gm_plan_owner_approver"
SOURCE="gm_plan_source_approver"

def run(admin,db,repo,authority,sha):
    assert os.getenv("GM_CUSTODY_GATE_ONLY")=="yes"
    assert (pg.HOST,pg.DB,pg.ADMIN_USER)==("127.0.0.1","smarton_w07_service","smarton_ci")
    checks=[]
    def check(name,actual,expected=True):
        if actual!=expected:raise AssertionError((name,actual,expected))
        checks.append(name)
    mig=pg.ROOT/"internal/db"
    up=(mig/"gm_custody_enrollment_v1.proposal.sql").read_text()
    down=(mig/"gm_custody_enrollment_v1_down.proposal.sql").read_text()
    with admin() as c:
        check("actual_pg16",c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone()[0],16)
        for role in (APP,READ):
            pg.ROLES[role]="fixture_"+secrets.token_hex(24)
            c.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.commit()
        c.execute(up,prepare=False);c.commit()
        c.execute(down,prepare=False);c.commit()
        check("empty_rollback",c.execute("SELECT to_regnamespace('gm_custody_v1') IS NULL").fetchone()[0])
        c.execute(up,prepare=False);c.commit()
    def read():
        with db(READ) as c:return c.execute("SELECT * FROM gm_custody_v1.locked_metadata()").fetchall()
    def decide(base,record,action="approve"):
        with db(APP) as c:return c.execute("SELECT gm_custody_v1.decide(%s,%s,%s)",(base,record,action)).fetchone()[0]
    def base_decide(role,base,action="approve"):
        with db(role) as c:return c.execute("SELECT gm_commitment_v1.decide(%s,%s)",(base,action)).fetchone()[0]
    def row_hash():
        with admin() as c:return c.execute("SELECT gm_custody_v1.record_sha(e) FROM gm_custody_v1.enrollment e").fetchone()[0]
    def blocked(role,stmt,args=()):
        try:
            with db(role) as c:
                c.execute("SET LOCAL lock_timeout='200ms'")
                c.execute(stmt,args).fetchall()
        except psycopg.errors.LockNotAvailable:return True
        return False
    def direct_denied(role,stmt):
        try:
            with db(role) as c:c.execute(stmt).fetchall()
        except psycopg.errors.InsufficientPrivilege:return True
        return False
    check("default_off_no_custody_enrollment",read(),[])
    check("no_custody_record_no_approval",decide(sha,"1"*64),False)
    with admin() as c:
        e=c.execute("SELECT tenant,subject,job,worker,generation,scope,expiry,sources FROM gm_commitment_v1.enrollment").fetchone()
        check("exact_existing_gm_sha",c.execute("SELECT gm_commitment_v1.enrollment_sha(e) FROM gm_commitment_v1.enrollment e").fetchone()[0],sha)
        check("two_actual_independent_base_approvals",c.execute("SELECT count(*) FROM gm_commitment_v1.decision WHERE enrollment_sha=%s AND action='approve'",(sha,)).fetchone()[0],2)
        x=sorted([v for v in e[-1] if v[0].startswith("A")],key=lambda v:v[0])
        check("four_exact_source_descriptors",len(x),4)
    def enroll(base,fields,src):
        with db("snapshot_owner") as c:
            c.execute("""INSERT INTO gm_custody_v1.enrollment(gm_enrollment_sha,tenant,subject,job,worker,generation,scope,planner_login,storage_approver_login,storage_reader_login,expiry,private_sources)
              VALUES(%s,%s,%s,%s,%s,%s,%s,'gm_plan_projector','customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader',%s,%s)""",(base,*fields,Jsonb(src)))
    enroll(sha,e[:-1],x)
    cs=row_hash()
    check("custody_enrolled_without_independent_decision_denied",read(),[])
    check("wrong_base_digest_denied",decide("2"*64,cs),False)
    check("wrong_custody_digest_denied",decide(sha,"3"*64),False)
    with admin() as c:
        c.execute("UPDATE gm_custody_v1.enrollment SET private_sources=jsonb_set(private_sources,'{0,1}',to_jsonb('forged-receipt'::text))");c.commit()
    check("exact_four_sources_not_caller_alias",decide(sha,row_hash()),False)
    with admin() as c:
        c.execute("UPDATE gm_custody_v1.enrollment SET private_sources=%s",(Jsonb(x),));c.commit()
    check("fixture_restore_original_record_hash",row_hash(),cs)
    with admin() as c:
        check("custodian_roles_no_broad_or_cross_authority",c.execute("""SELECT
         NOT has_schema_privilege(%s,'snapshot_v1','USAGE'),NOT has_schema_privilege(%s,'profile_v1','USAGE'),
         NOT has_schema_privilege(%s,'gm_commitment_v1','USAGE'),NOT has_schema_privilege(%s,'gm_custody_v1','USAGE'),
         NOT has_table_privilege(%s,'gm_custody_v1.enrollment','SELECT,INSERT,UPDATE,DELETE'),
         NOT has_table_privilege(%s,'gm_custody_v1.decision','SELECT,INSERT,UPDATE,DELETE'),
         NOT has_function_privilege(%s,'gm_custody_v1.decide(text,text,text)','EXECUTE'),
         NOT has_function_privilege(%s,'gm_custody_v1.locked_metadata()','EXECUTE'),
         NOT has_function_privilege(%s,'gm_custody_v1.locked_metadata()','EXECUTE')""",(APP,READ,READ,PLAN,APP,READ,READ,APP,OWNER)).fetchone(),(True,)*9)
        check("no_public_custody_functions",c.execute("""SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='gm_custody_v1' AND EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)""").fetchone()[0],0)
    check("reader_cannot_select_custody_record",direct_denied(READ,"SELECT * FROM gm_custody_v1.enrollment"))
    check("approver_cannot_insert_decision",direct_denied(APP,"INSERT INTO gm_custody_v1.decision(custody_sha,gm_enrollment_sha,custodian,action) VALUES(repeat('a',64),repeat('b',64),'customer_strategy_gm_custody_approver','approve') RETURNING action"))
    check("reader_cannot_call_source_gate",direct_denied(READ,"SELECT * FROM gm_commitment_v1.locked_enrollment()"))
    check("planner_cannot_call_custody_gate",direct_denied(PLAN,"SELECT * FROM gm_custody_v1.locked_metadata()"))
    check("storage_approved_once",decide(sha,cs) and not decide(sha,cs))
    with db(READ) as c:
        rows=c.execute("SELECT * FROM gm_custody_v1.locked_metadata()").fetchall()
        check("approved_current_metadata_once",len(rows),1)
        base,record,source_sha,expiry,pid,xid,raw,file=rows[0]
        check("exact_base_record_expiry",(base,record,expiry),(sha,cs,e[-2]))
        check("both_authority_flags_remain_false",(raw,file),(False,False))
        check("actual_private_source_tuple_hash",source_sha,c.execute("SELECT encode(sha256(convert_to(%s::jsonb::text,'UTF8')),'hex')",(Jsonb(x),)).fetchone()[0])
        check("actual_same_backend_xact",(pid,xid),c.execute("SELECT pg_backend_pid(),pg_current_xact_id()::text").fetchone())
        check("same_transaction_current_witness",c.execute("SELECT gm_custody_v1.witness_current(%s,%s,%s,%s)",(sha,cs,xid,pid)).fetchone()[0])
        check("wrong_witness_hash_denied",c.execute("SELECT gm_custody_v1.witness_current(%s,%s,%s,%s)",(sha,"4"*64,xid,pid)).fetchone()[0],False)
        check("actual_both_advisory_locks",c.execute("SELECT count(*) FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory' AND granted AND classid=0::oid AND objid IN (726485108::oid,726485109::oid) AND objsubid=1").fetchone()[0],2)
        with db(READ) as second:
            check("witness_not_bearer_on_other_session",second.execute("SELECT gm_custody_v1.witness_current(%s,%s,%s,%s)",(sha,cs,xid,pid)).fetchone()[0],False)
        check("storage_revoke_blocked_until_read_tx_ends",blocked(APP,"SELECT gm_custody_v1.decide(%s,%s,'revoke')",(sha,cs)))
        check("source_revoke_blocked_until_read_tx_ends",blocked(SOURCE,"SELECT gm_commitment_v1.decide(%s,'revoke')",(sha,)))
        c.commit()
        check("old_witness_not_valid_in_new_transaction",c.execute("SELECT gm_custody_v1.witness_current(%s,%s,%s,%s)",(sha,cs,xid,pid)).fetchone()[0],False)
        c.rollback()
    with db(PLAN) as c:
        proof=c.execute("SELECT * FROM gm_commitment_v1.locked_enrollment()").fetchall()
        check("actual_locked_gm_metadata_not_source_authority",len(proof)==1 and proof[0][-1] is False)
        check("separate_projector_lock_not_shareable",blocked(READ,"SELECT * FROM gm_custody_v1.locked_metadata()"))
    check("new_custody_tx_after_projector_commit",len(read()),1)
    # Independent base revocation stops current custody. Restore only fixture
    # admin state to continue actual separate storage revocation tests.
    check("actual_independent_base_source_revoke",base_decide(SOURCE,sha,"revoke"))
    check("base_revoke_denies_custody_metadata",read(),[])
    with admin() as c:
        c.execute("DELETE FROM gm_commitment_v1.decision WHERE enrollment_sha=%s AND principal=%s AND action='revoke'",(sha,SOURCE));c.commit()
        c.execute("UPDATE gm_commitment_v1.enrollment SET authority_sha=repeat('c',64)");c.commit()
    check("changed_full_base_record_no_reuse",read(),[])
    with admin() as c:
        c.execute("UPDATE gm_commitment_v1.enrollment SET authority_sha=%s",(_digest(authority),));c.commit()
    check("fixture_restore_original_base_sha",len(read()),1)
    check("actual_independent_storage_revocation",decide(sha,cs,"revoke"))
    check("storage_approval_revocation_terminal",decide(sha,cs,"revoke"),False)
    check("revocation_cannot_reapprove",decide(sha,cs,"approve"),False)
    check("revoked_storage_denied",read(),[])
    # Evidence must survive attempted rollback; no production restoration.
    with admin() as c:
        before=c.execute("SELECT custody_sha,gm_enrollment_sha,action FROM gm_custody_v1.decision ORDER BY action").fetchall()
        try:c.execute(down,prepare=False)
        except psycopg.errors.RaiseException as exc:
            check("populated_rollback_refused",exc.diag.message_primary,"custody authority evidence exists");c.rollback()
        else:raise AssertionError("custody authority evidence lost")
        check("populated_decisions_preserved",c.execute("SELECT custody_sha,gm_enrollment_sha,action FROM gm_custody_v1.decision ORDER BY action").fetchall(),before)
    # Disposable offline replacement for explicit expiry proof. Old approval
    # remains in decision history and cannot bind a new record hash.
    now=int(time.time())
    with admin() as c:
        c.execute("UPDATE gm_commitment_v1.enrollment SET expiry=%s",(now+5,))
        newsha=c.execute("SELECT gm_commitment_v1.enrollment_sha(e) FROM gm_commitment_v1.enrollment e").fetchone()[0]
        c.execute("UPDATE gm_custody_v1.enrollment SET gm_enrollment_sha=%s,expiry=%s",(newsha,now+5));c.commit()
    newcs=row_hash()
    check("different_enrollment_hashes",(newsha!=sha and newcs!=cs))
    check("old_storage_approval_not_reusable",read(),[])
    check("fresh_base_decisions_only",base_decide(OWNER,newsha) and base_decide(SOURCE,newsha))
    check("fresh_storage_approval_only",decide(newsha,newcs))
    check("fresh_metadata_before_expiry",len(read()),1)
    time.sleep(max(0,now+5-time.time())+0.2)
    check("actual_expiry_denies_current_metadata",read(),[])
    check("expired_storage_approval_can_be_revoked",decide(newsha,newcs,"revoke"))
    check("expired_storage_approval_cannot_be_reapproved",decide(newsha,newcs,"approve"),False)
    check("canonical_source_raw_still_denied",repo.resolve(authority.key,authority.scope_grant_id),())
    with admin() as c:
        j=authority.key.job_id
        check("no_GM_hold_attempt_provider_dispatch",c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(j,)*4).fetchone(),(0,0,0,0))
    print(json.dumps(dict(gm_custody_metadata_pg16=True,passed=len(checks),checks=checks,source_access_authorized=False,storage_read_authorized=False,shared_source_transaction=False,external_provider_calls=0)),flush=True)
