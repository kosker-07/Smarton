"""Disposable actual PG16 explicit raw-purpose approval graph. No source bytes."""
import os,json,time,secrets
from hashlib import sha256
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import w07_service_harness as pg
import customer_run_case as customer
from internal.runtime.worker_authority import PrivateDraftStore
from internal.skills.role_execution import ExecutionKey

ROLES=("gm_raw_owner_approver","gm_raw_source_approver","gm_raw_storage_approver")
PLAN="gm_plan_projector"
READ="customer_strategy_gm_custody_reader"
def run(admin,db,authority,base_sha,custody_sha,expiry):
    assert os.getenv("GM_RAW_PURPOSE_ONLY")=="yes" and os.getenv("GITHUB_ACTIONS")=="true"
    assert (pg.HOST,pg.DB,pg.ADMIN_USER)==("127.0.0.1","smarton_w07_service","smarton_ci")
    assert customer.ON and authority.provider=="deepseek"
    k=authority.key;root=customer._run["key"];assert root==k.job_id
    checks=[]
    def check(name,ok):
        if ok is not True:raise AssertionError(name)
        checks.append(name)
    def execute(role,stmt,args=()):
        with db(role) as c:return c.execute(stmt,args).fetchall()
    def denied(role,stmt,args=()):
        try:execute(role,stmt,args);return False
        except psycopg.errors.InsufficientPrivilege:return True
    mig=pg.ROOT/"internal/db"
    def install(name):
        with admin() as c:c.execute((mig/name).read_text(),prepare=False);c.commit()
    with admin() as c:
        customer._logins(c,("customer_strategy_manifest_gate",*ROLES))
    install("customer_strategy_manifest_v1.proposal.sql")
    install("gm_commitment_full_witness_current_v1.proposal.sql")
    with admin() as c:
        generation,key_ref=c.execute("SELECT generation,key_ref FROM snapshot_v1.deepseek_vault WHERE tenant_id=%s AND active",(k.tenant,)).fetchone()
        conf=c.execute("SELECT configuration_sha256 FROM snapshot_v1.deepseek_execution_configuration WHERE tenant_id=%s AND active AND expires_at>clock_timestamp() ORDER BY configuration_sha256 LIMIT 1",(k.tenant,)).fetchone()[0]
        sources=c.execute("SELECT sources FROM gm_commitment_v1.enrollment").fetchone()[0]
    env={s:dict(provider="deepseek",model="deepseek-flash",config_sha=conf,credential_ref=key_ref,credential_generation=generation,source_version_sha=next((x[2] for x in sources if x[0].startswith(s+"_")),base_sha),purpose="strategy-draft:"+s,cap_micro=10000) for s in ("A01","A02","A13","A14","GM")}
    live=os.getenv("GM_RAW_LIVE_WITNESS_ONLY")=="yes"
    source_uid,storage_uid=(42001,42002) if live else (12345,12346)
    till=min(expiry,int(time.time())+180)
    check("actual_independent_managed_manifest_approval",execute("customer_strategy_limit_admin","SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,to_timestamp(%s),50000,%s)",(k.subject,root,till+2,Jsonb(env)))==[(True,)])
    up="gm_raw_purpose_v1.proposal.sql";down="gm_raw_purpose_v1_down.proposal.sql"
    def old_acl():
        with admin() as c:return c.execute("""SELECT n.nspname,p.oid::regprocedure::text,p.proacl::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('gm_commitment_v1','gm_custody_v1','gm_full_witness_v1','gm_projection_v1','profile_v1','snapshot_v1') ORDER BY 1,2""").fetchall()
    before=old_acl()
    install(up);check("existing_functions_acl_unchanged",old_acl()==before)
    install(down)
    with admin() as c:check("empty_reverse_removed_exact_schema",c.execute("SELECT to_regnamespace('gm_raw_purpose_v1') IS NULL").fetchone()==(True,))
    install(up)
    decide="SELECT gm_raw_purpose_v1.decide(%s,%s)"
    for role in ROLES:check(role+"_empty_denied",execute(role,decide,(base_sha,"approve"))==[(False,)])
    with admin() as c:
        c.execute("SET LOCAL TimeZone='UTC'")
        r=c.execute("""SELECT m.owner_actor,m.operator_actor,m.run_policy_version,m.limit_version,encode(sha256(convert_to(to_jsonb(m)::text,'UTF8')),'hex') FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s)""",(k.tenant,k.subject,root)).fetchone()
        files=[[x[0],PrivateDraftStore._name(None,ExecutionKey(k.tenant,k.subject,x[3],x[5],x[4]),x[2]),x[2]] for x in sorted(sources) if x[0].startswith("A")]
        # Fixture deliberately does not provision a raw reader; UID/directory
        # values are only immutable proposed context, not source access.
        c.execute("""INSERT INTO gm_raw_purpose_v1.enrollment
        (purpose,base_sha,custody_sha,tenant,subject,run_key,job,worker,generation,
          owner_actor,operator_actor,source_owner_actor,storage_owner_actor,manifest_sha,policy_version,limit_version,
          gm_descriptor,provider,model,seal,source_tuple,authority_sha,sources,files,source_login,custody_login,
          source_uid,storage_uid,store_device,store_inode,expiry)
        SELECT 'GM_PRECLAIM_DIGEST_ONLY',%s,%s,e.tenant,e.subject,%s,e.job,e.worker,e.generation,
          %s,%s,'fixture-independent-source-owner','fixture-independent-storage-owner',%s,%s,%s,
          %s,e.provider,e.model,e.seal,e.source_tuple,e.authority_sha,e.sources,%s,'gm_plan_projector','customer_strategy_gm_custody_reader',%s,%s,1,2,%s
        FROM gm_commitment_v1.enrollment e""",(base_sha,custody_sha,root,r[0],r[1],r[4],r[2],r[3],Jsonb(env["GM"]),Jsonb(files),source_uid,storage_uid,till))
        digest=c.execute("SELECT gm_raw_purpose_v1.record_sha(e) FROM gm_raw_purpose_v1.enrollment e").fetchone()[0];c.commit()
    check("metadata_projector_cannot_approve_raw",denied(PLAN,decide,(digest,"approve")))
    check("metadata_custodian_cannot_approve_raw",denied(READ,decide,(digest,"approve")))
    for role in ROLES:
        check(role+"_wrong_digest_denied",execute(role,decide,("0"*64,"approve"))==[(False,)])
        check(role+"_no_direct_scope",denied(role,"SELECT * FROM gm_raw_purpose_v1.enrollment"))
    with admin() as c:
        c.execute("UPDATE gm_raw_purpose_v1.enrollment SET files=jsonb_set(files,'{0,1}',to_jsonb('wrong.json'::text))")
        forged_digest=c.execute("SELECT gm_raw_purpose_v1.record_sha(e) FROM gm_raw_purpose_v1.enrollment e").fetchone()[0];c.commit()
    check("forged_path_even_exact_new_hash_denied",execute(ROLES[2],decide,(forged_digest,"approve"))==[(False,)])
    with admin() as c:
        c.execute("UPDATE gm_raw_purpose_v1.enrollment SET files=%s",(Jsonb(files),));c.commit()
    def count():
        with admin() as c:return c.execute("SELECT count(*) FROM gm_raw_purpose_v1.decision WHERE action='approve'").fetchone()[0]
    def complete():
        with admin() as c:return c.execute("SELECT gm_raw_purpose_v1.record_approved(e) FROM gm_raw_purpose_v1.enrollment e").fetchone()[0]
    check("private_quorum_default_deny",complete() is False)
    if live:
        from gm_raw_live_witness_probe import prepare as prepare_live
        marker=prepare_live(admin,db,authority,digest,base_sha,custody_sha,expiry,till,check)
    for i,role in enumerate(ROLES,1):
        check(role+"_explicit_independent_exact_approval",execute(role,decide,(digest,"approve"))==[(True,)])
        check(role+"_distinct_append_only_decision",count()==i)
        check(role+"_quorum_exact",complete() is (i==3))
        check(role+"_replay_denied",execute(role,decide,(digest,"approve"))==[(False,)])
    if live:
        from gm_raw_live_witness_probe import run as live_probe
        result=live_probe(admin,db,authority,marker,check)
        print(json.dumps(dict(result,checks=checks,passed=len(checks))))
        return
    # Existing canonical proof remains false/false even all THREE new approvals.
    with db(PLAN) as c:
        rows=c.execute("SELECT * FROM gm_full_witness_v1.publish()").fetchall()
        check("existing_full_witness_still_metadata_only",len(rows)==1 and rows[0][-2:]==(False,False))
        with db(ROLES[0]) as d:
            d.execute("SET LOCAL lock_timeout='200ms'")
            try:d.execute(decide,(digest,"revoke"))
            except psycopg.errors.LockNotAvailable:d.rollback();blocked=True
            else:blocked=False
            check("raw_purpose_revoke_waits_on_actual_source_tx",blocked)
    check("actual_independent_source_revoke",execute(ROLES[1],decide,(digest,"revoke"))==[(True,)])
    check("revoked_quorum_default_deny",complete() is False)
    check("revocation_cannot_reapprove",execute(ROLES[1],decide,(digest,"approve"))==[(False,)])
    with admin() as c:
        try:c.execute((mig/down).read_text(),prepare=False)
        except psycopg.errors.RaiseException as exc:c.rollback();check("populated_raw_rollback_refused",exc.diag.message_primary=="nonempty independent raw purpose history")
        else:raise AssertionError("populated rollback unexpectedly accepted")
        check("no_gm_hold_attempt_dispatch",c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(k.job_id,)*3).fetchone()==(0,0,0))
    check("existing_acl_still_unchanged",old_acl()==before)
    print(json.dumps({"gm_raw_purpose_pg16":True,"passed":len(checks),"checks":checks,"explicit_independent_raw_purpose_approvals_only":True,"actual_source_access":False,"storage_read_authorized":False,"execution_authorized":False,"external_provider_calls":0}))
